#[cfg(test)]
mod tests {
    use crate::runtime::hardware_capability::{CapabilityTier, derive_hardware_capability};
    use crate::runtime::machine_profile::{
        BatteryInfo, CpuInfo, DisplayInfo, GpuInfo, HardwareFingerprint, MachineProfile,
        MemoryInfo, NetworkAdapter, PlatformInfo, ProfileSection, StorageDevice,
    };

    const GIB: u64 = 1024 * 1024 * 1024;

    fn fixture_profile() -> MachineProfile {
        MachineProfile {
            schema_version: 1,
            captured_at_unix_seconds: 100,
            fingerprint: HardwareFingerprint::from_identifiers(["fixture-machine"]),
            platform: ProfileSection::available(PlatformInfo {
                os_name: "Kubuntu".to_string(),
                os_version: Some("26.04".to_string()),
                kernel_release: "fixture-kernel".to_string(),
                architecture: "x86_64".to_string(),
                desktop_environment: Some("KDE".to_string()),
                session_type: Some("wayland".to_string()),
            }),
            cpu: ProfileSection::unavailable("fixture CPU omitted"),
            memory: ProfileSection::unavailable("fixture memory omitted"),
            gpus: ProfileSection::unavailable("fixture GPUs omitted"),
            storage: ProfileSection::unavailable("fixture storage omitted"),
            batteries: ProfileSection::<Vec<BatteryInfo>>::unavailable("fixture battery omitted"),
            displays: ProfileSection::<Vec<DisplayInfo>>::unavailable("fixture displays omitted"),
            network: ProfileSection::unavailable("fixture network omitted"),
        }
    }

    fn cpu_profile(logical_processors: u32, physical_cores: Option<u32>) -> MachineProfile {
        let mut profile = fixture_profile();
        profile.cpu = ProfileSection::available(CpuInfo {
            model: "fixture CPU".to_string(),
            physical_packages: Some(1),
            physical_cores,
            logical_processors,
            max_mhz: Some(4_000),
        });
        profile
    }

    fn memory_profile(total_gib: u64) -> MachineProfile {
        let mut profile = fixture_profile();
        profile.memory = ProfileSection::available(MemoryInfo {
            total_bytes: total_gib * GIB,
            available_bytes: total_gib.saturating_sub(1) * GIB,
        });
        profile
    }

    fn gpu_profile(driver: Option<&str>, dedicated_gib: Option<u64>) -> MachineProfile {
        let mut profile = fixture_profile();
        profile.gpus = ProfileSection::available(vec![GpuInfo {
            name: "Powerful Marketing Name".to_string(),
            vendor_id: Some("ffff".to_string()),
            device_id: Some("eeee".to_string()),
            driver: driver.map(str::to_string),
            dedicated_memory_bytes: dedicated_gib.map(|value| value * GIB),
        }]);
        profile
    }

    fn storage_profile(size_gib: u64, rotational: Option<bool>) -> MachineProfile {
        let mut profile = fixture_profile();
        profile.storage = ProfileSection::available(vec![StorageDevice {
            kernel_name: "fixture0".to_string(),
            model: Some("fixture storage".to_string()),
            transport: Some("nvme".to_string()),
            size_bytes: size_gib * GIB,
            rotational,
            removable: false,
            mount_points: vec!["/home/bear/private".to_string()],
        }]);
        profile
    }

    fn network_profile(speed_mbps: Option<u64>) -> MachineProfile {
        let mut profile = fixture_profile();
        profile.network = ProfileSection::available(vec![NetworkAdapter {
            name: "eth0".to_string(),
            kind: "ethernet".to_string(),
            operational_state: "up".to_string(),
            speed_mbps,
        }]);
        profile
    }

    #[test]
    fn unavailable_sections_produce_unavailable_capabilities() {
        let result = derive_hardware_capability(&fixture_profile());

        assert_eq!(result.cpu.tier, CapabilityTier::Unavailable);
        assert_eq!(result.memory.tier, CapabilityTier::Unavailable);
        assert_eq!(result.gpu.tier, CapabilityTier::Unavailable);
        assert_eq!(result.storage.tier, CapabilityTier::Unavailable);
        assert_eq!(result.network.tier, CapabilityTier::Unavailable);
    }

    #[test]
    fn cpu_uses_logical_processors_when_physical_cores_are_unknown() {
        assert_eq!(
            derive_hardware_capability(&cpu_profile(12, None)).cpu.tier,
            CapabilityTier::Strong
        );
    }

    #[test]
    fn cpu_tier_boundaries_are_deterministic() {
        let cases = [
            (1, CapabilityTier::Limited),
            (4, CapabilityTier::Basic),
            (8, CapabilityTier::Capable),
            (12, CapabilityTier::Strong),
            (24, CapabilityTier::HighEnd),
        ];

        for (logical_processors, expected) in cases {
            assert_eq!(
                derive_hardware_capability(&cpu_profile(logical_processors, None))
                    .cpu
                    .tier,
                expected,
                "logical processor boundary {logical_processors}"
            );
        }
    }

    #[test]
    fn physical_core_evidence_can_raise_cpu_tier() {
        assert_eq!(
            derive_hardware_capability(&cpu_profile(2, Some(6)))
                .cpu
                .tier,
            CapabilityTier::Strong
        );
    }

    #[test]
    fn memory_tier_boundaries_are_deterministic() {
        let cases = [
            (4, CapabilityTier::Limited),
            (8, CapabilityTier::Basic),
            (16, CapabilityTier::Capable),
            (32, CapabilityTier::Strong),
            (64, CapabilityTier::HighEnd),
        ];

        for (total_gib, expected) in cases {
            assert_eq!(
                derive_hardware_capability(&memory_profile(total_gib))
                    .memory
                    .tier,
                expected,
                "memory boundary {total_gib} GiB"
            );
        }
    }

    #[test]
    fn gpu_name_never_infers_unknown_vram() {
        let result = derive_hardware_capability(&gpu_profile(Some("fixture-driver"), None));

        assert_eq!(result.gpu.tier, CapabilityTier::Limited);
        assert!(
            result
                .gpu
                .missing
                .iter()
                .any(|value| value == "dedicated GPU memory")
        );
    }

    #[test]
    fn missing_driver_keeps_gpu_limited_even_with_large_vram() {
        assert_eq!(
            derive_hardware_capability(&gpu_profile(None, Some(16)))
                .gpu
                .tier,
            CapabilityTier::Limited
        );
    }

    #[test]
    fn gpu_tier_boundaries_are_deterministic() {
        let cases = [
            (1, CapabilityTier::Limited),
            (2, CapabilityTier::Basic),
            (4, CapabilityTier::Capable),
            (8, CapabilityTier::Strong),
            (16, CapabilityTier::HighEnd),
        ];

        for (dedicated_gib, expected) in cases {
            assert_eq!(
                derive_hardware_capability(&gpu_profile(
                    Some("fixture-driver"),
                    Some(dedicated_gib),
                ))
                .gpu
                .tier,
                expected,
                "GPU memory boundary {dedicated_gib} GiB"
            );
        }
    }

    #[test]
    fn multiple_gpu_memory_is_not_aggregated() {
        let mut profile = fixture_profile();
        profile.gpus = ProfileSection::available(vec![
            GpuInfo {
                name: "GPU A".to_string(),
                vendor_id: None,
                device_id: None,
                driver: Some("fixture".to_string()),
                dedicated_memory_bytes: Some(4 * GIB),
            },
            GpuInfo {
                name: "GPU B".to_string(),
                vendor_id: None,
                device_id: None,
                driver: Some("fixture".to_string()),
                dedicated_memory_bytes: Some(4 * GIB),
            },
        ]);

        assert_eq!(
            derive_hardware_capability(&profile).gpu.tier,
            CapabilityTier::Capable
        );
    }

    #[test]
    fn empty_gpu_list_is_unavailable() {
        let mut profile = fixture_profile();
        profile.gpus = ProfileSection::available(Vec::new());

        assert_eq!(
            derive_hardware_capability(&profile).gpu.tier,
            CapabilityTier::Unavailable
        );
    }

    #[test]
    fn storage_tier_boundaries_are_deterministic() {
        let cases = [
            (64, Some(false), CapabilityTier::Limited),
            (128, Some(true), CapabilityTier::Basic),
            (256, Some(false), CapabilityTier::Capable),
            (512, Some(false), CapabilityTier::Strong),
            (1024, Some(false), CapabilityTier::HighEnd),
        ];

        for (size_gib, rotational, expected) in cases {
            assert_eq!(
                derive_hardware_capability(&storage_profile(size_gib, rotational))
                    .storage
                    .tier,
                expected,
                "storage boundary {size_gib} GiB"
            );
        }
    }

    #[test]
    fn removable_storage_does_not_grant_capability() {
        let mut profile = storage_profile(2_048, Some(false));
        let ProfileSection::Available { value } = &mut profile.storage else {
            panic!("fixture storage should be available");
        };
        value[0].removable = true;

        assert_eq!(
            derive_hardware_capability(&profile).storage.tier,
            CapabilityTier::Unavailable
        );
    }

    #[test]
    fn capability_output_does_not_retain_mount_paths() {
        let result = derive_hardware_capability(&storage_profile(512, Some(false)));
        let json = serde_json::to_string(&result).expect("capability profile serializes");

        assert!(!json.contains("/home/bear/private"));
    }

    #[test]
    fn network_tier_boundaries_are_deterministic() {
        let cases = [
            (None, CapabilityTier::Limited),
            (Some(99), CapabilityTier::Limited),
            (Some(100), CapabilityTier::Basic),
            (Some(1_000), CapabilityTier::Capable),
            (Some(2_500), CapabilityTier::Strong),
            (Some(10_000), CapabilityTier::HighEnd),
        ];

        for (speed_mbps, expected) in cases {
            assert_eq!(
                derive_hardware_capability(&network_profile(speed_mbps))
                    .network
                    .tier,
                expected,
                "network boundary {speed_mbps:?}"
            );
        }
    }

    #[test]
    fn network_explanation_does_not_claim_internet_speed() {
        let result = derive_hardware_capability(&network_profile(Some(1_000)));

        assert!(result.network.explanation.contains("adapter link"));
        assert!(
            !result
                .network
                .explanation
                .to_ascii_lowercase()
                .contains("internet speed")
        );
    }
}
