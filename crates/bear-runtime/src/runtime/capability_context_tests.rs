#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::runtime::capability_context::{
        MAX_CAPABILITY_CONTEXT_BYTES, render_capability_context,
    };
    use crate::runtime::hardware_capability::{
        CapabilityTier, HardwareCapabilityProfile, ResourceCapability,
    };
    use crate::runtime::operating_profile::OperatingProfile;
    use crate::runtime::profile_automation::{ProfileAutomationSettings, ProfileAutonomy};
    use crate::runtime::profile_recommendation::{PressureLevel, PressureSnapshot};
    use crate::runtime::resource_budget::{
        ApprovedResourceBudget, RESOURCE_BUDGET_RULESET_VERSION, RESOURCE_BUDGET_SCHEMA_VERSION,
        ResourceCapacities,
    };
    use crate::runtime::workload_readiness::{
        WorkloadAssessment, WorkloadAssessments, WorkloadKind, WorkloadReadiness,
    };

    fn resource(tier: CapabilityTier, private: &str) -> ResourceCapability {
        ResourceCapability {
            tier,
            proven: Vec::new(),
            missing: Vec::new(),
            explanation: private.to_string(),
            ruleset_version: 1,
        }
    }

    fn assessment(kind: WorkloadKind, private: &str) -> WorkloadAssessment {
        WorkloadAssessment {
            workload: kind,
            readiness: WorkloadReadiness::Ready,
            supports: vec![private.to_string()],
            limits: vec!["Memory capability is limited.".to_string()],
            uncertain: vec!["GPU memory is unknown.".to_string()],
            explanation: private.to_string(),
            ruleset_version: 1,
        }
    }

    #[test]
    fn context_is_bounded_and_excludes_private_source_material() {
        let private = "/home/bear/private/project --secret argument window-title";
        let capability = HardwareCapabilityProfile {
            schema_version: 1,
            source_fingerprint: "secret-hardware-fingerprint".to_string(),
            source_captured_at_unix_seconds: 1,
            cpu: resource(CapabilityTier::Capable, private),
            memory: resource(CapabilityTier::Basic, private),
            gpu: resource(CapabilityTier::Limited, private),
            storage: resource(CapabilityTier::Capable, private),
            network: resource(CapabilityTier::Basic, private),
        };
        let workloads = WorkloadAssessments {
            gaming: assessment(WorkloadKind::Gaming, private),
            development: assessment(WorkloadKind::Development, private),
            research: assessment(WorkloadKind::Research, private),
            media: assessment(WorkloadKind::Media, private),
            low_power: assessment(WorkloadKind::LowPower, private),
        };
        let approved = ApprovedResourceBudget {
            schema_version: RESOURCE_BUDGET_SCHEMA_VERSION,
            ruleset_version: RESOURCE_BUDGET_RULESET_VERSION,
            source_fingerprint: "approved-secret-fingerprint".to_string(),
            source_captured_at_unix_seconds: 1,
            recommended: ResourceCapacities::default(),
            approved: ResourceCapacities {
                cpu_units: Some(4),
                memory_bytes: Some(8 * 1024 * 1024 * 1024),
                gpu_memory_bytes: None,
                storage_bytes: Some(20 * 1024 * 1024 * 1024),
                network_mbps: Some(750),
            },
            overridden: BTreeSet::new(),
            approved_at_unix_seconds: 2,
            evidence: private.to_string(),
        };
        let settings = ProfileAutomationSettings {
            autonomy: ProfileAutonomy::Recommend,
            active_profile: OperatingProfile::Research,
            ..ProfileAutomationSettings::default()
        };

        let output = render_capability_context(
            &capability,
            Some(&workloads),
            true,
            Some(&approved),
            &settings,
            &PressureSnapshot {
                cpu: PressureLevel::Elevated,
                memory: PressureLevel::Normal,
                gpu: PressureLevel::Unavailable,
            },
        );

        assert!(output.len() <= MAX_CAPABILITY_CONTEXT_BYTES);
        assert!(output.contains("CAPABILITY"));
        assert!(output.contains("Research: ready"));
        assert!(output.contains("Memory capability is limited"));
        assert!(!output.contains("secret-hardware-fingerprint"));
        assert!(!output.contains("approved-secret-fingerprint"));
        assert!(!output.contains("/home/bear"));
        assert!(!output.contains("--secret"));
        assert!(!output.contains("window-title"));
        assert!(!output.contains("private/project"));
    }

    #[test]
    fn no_approval_explicitly_reports_zero_executable_authority() {
        let capability = HardwareCapabilityProfile {
            schema_version: 1,
            source_fingerprint: "not-rendered".to_string(),
            source_captured_at_unix_seconds: 1,
            cpu: resource(CapabilityTier::Basic, "unused"),
            memory: resource(CapabilityTier::Basic, "unused"),
            gpu: resource(CapabilityTier::Unavailable, "unused"),
            storage: resource(CapabilityTier::Basic, "unused"),
            network: resource(CapabilityTier::Unavailable, "unused"),
        };

        let output = render_capability_context(
            &capability,
            None,
            true,
            None,
            &ProfileAutomationSettings::default(),
            &PressureSnapshot::default(),
        );

        assert!(output.contains("Approved machine ceiling: none"));
        assert!(output.contains("executable authority: zero"));
    }
}
