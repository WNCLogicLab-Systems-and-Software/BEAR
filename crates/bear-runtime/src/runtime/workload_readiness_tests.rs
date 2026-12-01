#[cfg(test)]
mod tests {
    use crate::runtime::hardware_capability::{
        CapabilityTier, HardwareCapabilityProfile, ResourceCapability,
    };
    use crate::runtime::machine_profile::{
        BatteryInfo, HardwareFingerprint, MachineProfile, PlatformInfo, ProfileSection,
    };
    use crate::runtime::workload_readiness::{WorkloadReadiness, assess_workloads};

    fn resource(tier: CapabilityTier) -> ResourceCapability {
        ResourceCapability {
            tier,
            proven: Vec::new(),
            missing: Vec::new(),
            explanation: format!("fixture {}", tier.label()),
            ruleset_version: 1,
        }
    }

    fn capability_fixture(
        cpu: CapabilityTier,
        memory: CapabilityTier,
        gpu: CapabilityTier,
        storage: CapabilityTier,
    ) -> HardwareCapabilityProfile {
        HardwareCapabilityProfile {
            schema_version: 1,
            source_fingerprint: "fixture".to_string(),
            source_captured_at_unix_seconds: 1,
            cpu: resource(cpu),
            memory: resource(memory),
            gpu: resource(gpu),
            storage: resource(storage),
            network: resource(CapabilityTier::Capable),
        }
    }

    fn machine_fixture(with_battery: bool) -> MachineProfile {
        MachineProfile {
            schema_version: 1,
            captured_at_unix_seconds: 1,
            fingerprint: HardwareFingerprint::from_identifiers(["fixture"]),
            platform: ProfileSection::available(PlatformInfo {
                os_name: "Kubuntu".to_string(),
                os_version: None,
                kernel_release: "fixture".to_string(),
                architecture: "x86_64".to_string(),
                desktop_environment: None,
                session_type: None,
            }),
            cpu: ProfileSection::unavailable("not needed"),
            memory: ProfileSection::unavailable("not needed"),
            gpus: ProfileSection::unavailable("not needed"),
            storage: ProfileSection::unavailable("not needed"),
            batteries: if with_battery {
                ProfileSection::available(vec![BatteryInfo {
                    model: None,
                    status: "Discharging".to_string(),
                    charge_percent: Some(80),
                    energy_full_mwh: None,
                    energy_design_mwh: None,
                }])
            } else {
                ProfileSection::available(Vec::new())
            },
            displays: ProfileSection::unavailable("not needed"),
            network: ProfileSection::unavailable("not needed"),
        }
    }

    #[test]
    fn present_but_limited_gaming_gpu_is_constrained_not_unsupported() {
        let capability = capability_fixture(
            CapabilityTier::Capable,
            CapabilityTier::Capable,
            CapabilityTier::Limited,
            CapabilityTier::Capable,
        );
        let result = assess_workloads(&capability, &machine_fixture(false));

        assert_eq!(result.gaming.readiness, WorkloadReadiness::Constrained);
        assert!(
            result
                .gaming
                .limits
                .iter()
                .any(|value| value.contains("GPU"))
        );
    }

    #[test]
    fn physically_absent_gaming_gpu_is_unsupported() {
        let capability = capability_fixture(
            CapabilityTier::Capable,
            CapabilityTier::Capable,
            CapabilityTier::Unavailable,
            CapabilityTier::Capable,
        );

        assert_eq!(
            assess_workloads(&capability, &machine_fixture(false))
                .gaming
                .readiness,
            WorkloadReadiness::Unsupported
        );
    }

    #[test]
    fn strong_balanced_gaming_machine_is_well_suited() {
        let capability = capability_fixture(
            CapabilityTier::Strong,
            CapabilityTier::Capable,
            CapabilityTier::Strong,
            CapabilityTier::Capable,
        );

        assert_eq!(
            assess_workloads(&capability, &machine_fixture(false))
                .gaming
                .readiness,
            WorkloadReadiness::WellSuited
        );
    }

    #[test]
    fn development_does_not_require_a_gpu() {
        let capability = capability_fixture(
            CapabilityTier::Strong,
            CapabilityTier::Capable,
            CapabilityTier::Unavailable,
            CapabilityTier::Capable,
        );

        assert_eq!(
            assess_workloads(&capability, &machine_fixture(false))
                .development
                .readiness,
            WorkloadReadiness::WellSuited
        );
    }

    #[test]
    fn research_records_gpu_acceleration_as_support_not_a_universal_requirement() {
        let capability = capability_fixture(
            CapabilityTier::Strong,
            CapabilityTier::Strong,
            CapabilityTier::Strong,
            CapabilityTier::Capable,
        );
        let result = assess_workloads(&capability, &machine_fixture(false));

        assert_eq!(result.research.readiness, WorkloadReadiness::WellSuited);
        assert!(
            result
                .research
                .supports
                .iter()
                .any(|value| value.contains("accelerator"))
        );
    }

    #[test]
    fn media_without_gpu_is_capped_at_ready() {
        let capability = capability_fixture(
            CapabilityTier::Strong,
            CapabilityTier::Strong,
            CapabilityTier::Unavailable,
            CapabilityTier::Strong,
        );
        let result = assess_workloads(&capability, &machine_fixture(false));

        assert_eq!(result.media.readiness, WorkloadReadiness::Ready);
        assert!(
            result
                .media
                .limits
                .iter()
                .any(|value| value.contains("GPU"))
        );
    }

    #[test]
    fn battery_evidence_makes_low_power_well_suited() {
        let capability = capability_fixture(
            CapabilityTier::Basic,
            CapabilityTier::Basic,
            CapabilityTier::Unavailable,
            CapabilityTier::Unavailable,
        );

        assert_eq!(
            assess_workloads(&capability, &machine_fixture(true))
                .low_power
                .readiness,
            WorkloadReadiness::WellSuited
        );
    }

    #[test]
    fn readiness_explanation_rejects_universal_score_language() {
        let capability = capability_fixture(
            CapabilityTier::Capable,
            CapabilityTier::Capable,
            CapabilityTier::Basic,
            CapabilityTier::Capable,
        );
        let json = serde_json::to_string(&assess_workloads(&capability, &machine_fixture(false)))
            .expect("assessments serialize");

        assert!(!json.contains("overall_score"));
        assert!(!json.contains("computer score"));
    }
}
