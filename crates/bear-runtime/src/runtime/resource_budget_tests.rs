#[cfg(test)]
mod tests {
    use crate::runtime::machine_profile::{
        BatteryInfo, CpuInfo, DisplayInfo, GpuInfo, HardwareFingerprint, MachineProfile,
        MemoryInfo, NetworkAdapter, PlatformInfo, ProfileSection, StorageDevice,
    };
    use crate::runtime::resource_budget::{
        BudgetResource, ResourceCapacities, ceil_percent, propose_resource_budget,
    };

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    fn machine_with_resources(
        cpu_units: u32,
        memory_bytes: u64,
        gpu_memory_bytes: Option<u64>,
        storage_bytes: u64,
        network_mbps: Option<u64>,
    ) -> MachineProfile {
        MachineProfile {
            schema_version: 1,
            captured_at_unix_seconds: 42,
            fingerprint: HardwareFingerprint::from_identifiers(["budget-fixture"]),
            platform: ProfileSection::available(PlatformInfo {
                os_name: "Kubuntu".to_string(),
                os_version: None,
                kernel_release: "fixture".to_string(),
                architecture: "x86_64".to_string(),
                desktop_environment: None,
                session_type: None,
            }),
            cpu: ProfileSection::available(CpuInfo {
                model: "fixture".to_string(),
                physical_packages: Some(1),
                physical_cores: None,
                logical_processors: cpu_units,
                max_mhz: None,
            }),
            memory: ProfileSection::available(MemoryInfo {
                total_bytes: memory_bytes,
                available_bytes: memory_bytes,
            }),
            gpus: ProfileSection::available(vec![GpuInfo {
                name: "fixture GPU".to_string(),
                vendor_id: None,
                device_id: None,
                driver: Some("fixture".to_string()),
                dedicated_memory_bytes: gpu_memory_bytes,
            }]),
            storage: ProfileSection::available(vec![StorageDevice {
                kernel_name: "fixture0".to_string(),
                model: None,
                transport: None,
                size_bytes: storage_bytes,
                rotational: Some(false),
                removable: false,
                mount_points: vec!["/private/path".to_string()],
            }]),
            batteries: ProfileSection::<Vec<BatteryInfo>>::unavailable("not needed"),
            displays: ProfileSection::<Vec<DisplayInfo>>::unavailable("not needed"),
            network: ProfileSection::available(vec![NetworkAdapter {
                name: "eth0".to_string(),
                kind: "ethernet".to_string(),
                operational_state: "up".to_string(),
                speed_mbps: network_mbps,
            }]),
        }
    }

    #[test]
    fn eight_thread_cpu_proposes_six_units() {
        let machine = machine_with_resources(8, 16 * GIB, Some(8 * GIB), 512 * GIB, Some(1_000));

        assert_eq!(
            propose_resource_budget(&machine, 100).recommended.cpu_units,
            Some(6)
        );
    }

    #[test]
    fn small_memory_system_preserves_four_gib_for_the_host() {
        let machine = machine_with_resources(4, 8 * GIB, None, 128 * GIB, None);

        assert_eq!(
            propose_resource_budget(&machine, 100)
                .recommended
                .memory_bytes,
            Some(4 * GIB)
        );
    }

    #[test]
    fn four_gib_memory_system_proposes_zero_executable_memory_authority() {
        let machine = machine_with_resources(4, 4 * GIB, None, 128 * GIB, None);

        assert_eq!(
            propose_resource_budget(&machine, 100)
                .recommended
                .memory_bytes,
            Some(0)
        );
    }

    #[test]
    fn unknown_gpu_and_network_do_not_receive_automatic_authority() {
        let machine = machine_with_resources(8, 16 * GIB, None, 512 * GIB, None);
        let proposal = propose_resource_budget(&machine, 100);

        assert_eq!(proposal.recommended.gpu_memory_bytes, None);
        assert_eq!(proposal.recommended.network_mbps, None);
    }

    #[test]
    fn storage_working_space_is_ten_percent_but_preserves_host_reserve() {
        let machine = machine_with_resources(8, 16 * GIB, None, 512 * GIB, None);

        assert_eq!(
            propose_resource_budget(&machine, 100)
                .recommended
                .storage_bytes,
            Some(ceil_percent(512 * GIB, 10).unwrap())
        );
    }

    #[test]
    fn override_changes_pending_effective_value_but_not_existing_approval() {
        let machine = machine_with_resources(8, 16 * GIB, Some(8 * GIB), 512 * GIB, Some(1_000));
        let mut proposal = propose_resource_budget(&machine, 100);
        let original = proposal.approve(101, "initial approval").unwrap();

        proposal.set_override(BudgetResource::Cpu, 4).unwrap();

        assert_eq!(original.approved.cpu_units, Some(6));
        assert_eq!(proposal.effective_values().cpu_units, Some(4));
    }

    #[test]
    fn override_cannot_exceed_physical_capacity() {
        let mut proposal = propose_resource_budget(
            &machine_with_resources(8, 16 * GIB, Some(8 * GIB), 512 * GIB, Some(1_000)),
            100,
        );

        assert!(proposal.set_override(BudgetResource::Cpu, 9).is_err());
    }

    #[test]
    fn unavailable_physical_measurement_cannot_be_overridden() {
        let mut proposal = propose_resource_budget(
            &machine_with_resources(8, 16 * GIB, None, 512 * GIB, None),
            100,
        );

        assert!(proposal.set_override(BudgetResource::Gpu, 1 * GIB).is_err());
        assert!(proposal.set_override(BudgetResource::Network, 100).is_err());
    }

    #[test]
    fn clearing_override_restores_recommendation_without_mutating_prior_approval() {
        let machine = machine_with_resources(8, 16 * GIB, Some(8 * GIB), 512 * GIB, Some(1_000));
        let mut proposal = propose_resource_budget(&machine, 100);
        proposal.set_override(BudgetResource::Cpu, 4).unwrap();
        let approved_override = proposal.approve(101, "override").unwrap();

        assert!(proposal.clear_override(BudgetResource::Cpu));
        assert_eq!(proposal.effective_values().cpu_units, Some(6));
        assert_eq!(approved_override.approved.cpu_units, Some(4));
    }

    #[test]
    fn evidence_is_bounded_during_approval() {
        let proposal = propose_resource_budget(
            &machine_with_resources(8, 16 * GIB, Some(8 * GIB), 512 * GIB, Some(1_000)),
            100,
        );
        let approved = proposal.approve(101, &"x".repeat(4_000)).unwrap();

        assert!(approved.evidence.len() <= 512);
    }

    #[test]
    fn model_memory_is_bounded_by_the_smaller_memory_authority() {
        let capacities = ResourceCapacities {
            cpu_units: None,
            memory_bytes: Some(12 * GIB),
            gpu_memory_bytes: Some(8 * GIB),
            storage_bytes: None,
            network_mbps: None,
        };

        assert_eq!(capacities.derived_model_memory_bytes(), Some(8 * GIB));
    }

    #[test]
    fn percentage_rounding_uses_ceiling_arithmetic() {
        assert_eq!(ceil_percent(5, 25).unwrap(), 2);
        assert_eq!(ceil_percent(100, 30).unwrap(), 30);
    }

    #[test]
    fn serialized_budget_does_not_retain_mount_paths() {
        let proposal = propose_resource_budget(
            &machine_with_resources(8, 16 * GIB, Some(8 * GIB), 512 * GIB, Some(1_000)),
            100,
        );
        let json = serde_json::to_string(&proposal).unwrap();

        assert!(!json.contains("/private/path"));
    }
}
