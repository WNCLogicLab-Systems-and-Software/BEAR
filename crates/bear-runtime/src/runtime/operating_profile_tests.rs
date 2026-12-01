#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use crate::runtime::operating_profile::{
        OperatingProfile, activate_profile, allocation_for, live_allowance,
    };
    use crate::runtime::profile_recommendation::{PressureLevel, PressureSnapshot};
    use crate::runtime::resource_budget::{
        ApprovedResourceBudget, RESOURCE_BUDGET_RULESET_VERSION, RESOURCE_BUDGET_SCHEMA_VERSION,
        ResourceCapacities,
    };
    use crate::runtime::resource_manager::ResourceManager;
    use crate::runtime::resources::ResourceType;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn approved() -> ApprovedResourceBudget {
        let capacities = ResourceCapacities {
            cpu_units: Some(10),
            memory_bytes: Some(20 * GIB),
            gpu_memory_bytes: Some(10 * GIB),
            storage_bytes: Some(100 * GIB),
            network_mbps: Some(1_000),
        };
        ApprovedResourceBudget {
            schema_version: RESOURCE_BUDGET_SCHEMA_VERSION,
            ruleset_version: RESOURCE_BUDGET_RULESET_VERSION,
            source_fingerprint: "fixture".to_string(),
            source_captured_at_unix_seconds: 1,
            recommended: capacities.clone(),
            approved: capacities,
            overridden: BTreeSet::new(),
            approved_at_unix_seconds: 2,
            evidence: "fixture".to_string(),
        }
    }

    #[test]
    fn gaming_percentages_round_down_below_the_machine_ceiling() {
        let allocation = allocation_for(OperatingProfile::Gaming, &approved());

        assert_eq!(allocation.ceilings.cpu_units, Some(7));
        assert_eq!(allocation.ceilings.memory_bytes, Some(12 * GIB));
        assert_eq!(allocation.ceilings.gpu_memory_bytes, Some(9 * GIB));
        assert_eq!(allocation.ceilings.storage_bytes, Some(50 * GIB));
        assert_eq!(allocation.ceilings.network_mbps, Some(800));
    }

    #[test]
    fn low_power_is_smaller_than_research_for_every_known_resource() {
        let research = allocation_for(OperatingProfile::Research, &approved());
        let low_power = allocation_for(OperatingProfile::LowPower, &approved());

        assert!(low_power.ceilings.cpu_units < research.ceilings.cpu_units);
        assert!(low_power.ceilings.memory_bytes < research.ceilings.memory_bytes);
        assert!(low_power.ceilings.gpu_memory_bytes < research.ceilings.gpu_memory_bytes);
        assert!(low_power.ceilings.storage_bytes < research.ceilings.storage_bytes);
        assert!(low_power.ceilings.network_mbps < research.ceilings.network_mbps);
    }

    #[test]
    fn unknown_resource_stays_unknown() {
        let mut budget = approved();
        budget.approved.gpu_memory_bytes = None;

        assert_eq!(
            allocation_for(OperatingProfile::Gaming, &budget)
                .ceilings
                .gpu_memory_bytes,
            None
        );
    }

    #[test]
    fn high_pressure_reduces_only_the_affected_live_resources() {
        let allocation = allocation_for(OperatingProfile::Research, &approved());
        let physical = approved().approved;
        let allowance = live_allowance(
            &allocation,
            &PressureSnapshot {
                cpu: PressureLevel::High,
                memory: PressureLevel::Elevated,
                gpu: PressureLevel::Normal,
            },
            &physical,
        );

        assert!(allowance.capacities.cpu_units < allocation.ceilings.cpu_units);
        assert!(allowance.capacities.memory_bytes < allocation.ceilings.memory_bytes);
        assert_eq!(
            allowance.capacities.gpu_memory_bytes,
            allocation.ceilings.gpu_memory_bytes
        );
    }

    #[test]
    fn newly_proven_physical_capacity_clamps_old_approval() {
        let allocation = allocation_for(OperatingProfile::Research, &approved());
        let physical = ResourceCapacities {
            cpu_units: Some(4),
            memory_bytes: Some(8 * GIB),
            gpu_memory_bytes: Some(4 * GIB),
            storage_bytes: Some(20 * GIB),
            network_mbps: Some(100),
        };
        let allowance = live_allowance(
            &allocation,
            &PressureSnapshot {
                cpu: PressureLevel::Normal,
                memory: PressureLevel::Normal,
                gpu: PressureLevel::Normal,
            },
            &physical,
        );

        assert_eq!(allowance.capacities.cpu_units, Some(4));
        assert_eq!(allowance.capacities.memory_bytes, Some(8 * GIB));
        assert_eq!(allowance.capacities.gpu_memory_bytes, Some(4 * GIB));
    }

    #[test]
    fn activation_updates_manager_from_live_allowance() {
        let allocation = allocation_for(OperatingProfile::Development, &approved());
        let allowance = live_allowance(
            &allocation,
            &PressureSnapshot {
                cpu: PressureLevel::Normal,
                memory: PressureLevel::Normal,
                gpu: PressureLevel::Normal,
            },
            &approved().approved,
        );
        let mut manager = ResourceManager::new();

        activate_profile(&mut manager, &allowance).unwrap();

        assert_eq!(
            manager
                .get_state(ResourceType::CPU)
                .unwrap()
                .total_capacity(),
            7
        );
        assert_eq!(
            manager
                .get_state(ResourceType::Memory)
                .unwrap()
                .total_capacity(),
            15 * 1024
        );
    }
}
