#[cfg(test)]
mod tests {
    use crate::cli::ai_command::AICommand;
    use crate::cli::input::{CliInput, parse_cli_input};
    use crate::runtime::operating_profile::OperatingProfile;
    use crate::runtime::profile_automation::ProfileAutonomy;
    use crate::runtime::resource_budget::BudgetResource;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    const TIB: u64 = 1024 * GIB;

    #[test]
    fn read_only_capability_commands_require_exact_matches() {
        assert_eq!(
            parse_cli_input("capability.status"),
            CliInput::CapabilityStatus
        );
        assert_eq!(parse_cli_input("capability.show"), CliInput::CapabilityShow);
        assert_eq!(
            parse_cli_input("capability.workloads"),
            CliInput::CapabilityWorkloads
        );
        assert_eq!(
            parse_cli_input("resources.status"),
            CliInput::ResourcesStatus
        );
        assert_eq!(
            parse_cli_input("resources.proposal.show"),
            CliInput::ResourcesProposalShow
        );
        assert_eq!(parse_cli_input("profile.status"), CliInput::ProfileStatus);
        assert_eq!(
            parse_cli_input("profile.recommend"),
            CliInput::ProfileRecommend
        );

        for input in [
            "capability.status now",
            "capability.show all",
            "capability.workloads gaming",
            "resources.status now",
            "resources.proposal.show all",
            "profile.status now",
            "profile.recommend now",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "{input}"
            );
        }
    }

    #[test]
    fn read_typos_enter_adaptive_resolution() {
        for input in [
            "capability.statsu",
            "capability.shwo",
            "resources.statsu",
            "profile.recomend",
        ] {
            assert_eq!(parse_cli_input(input), CliInput::Ai(AICommand::new(input)));
        }
    }

    #[test]
    fn approval_commands_are_exact_only() {
        assert_eq!(
            parse_cli_input("resources.proposal.approve"),
            CliInput::ResourcesProposalApprove
        );
        assert_eq!(
            parse_cli_input("resources.proposal.reject"),
            CliInput::ResourcesProposalReject
        );

        for input in [
            "resources.proposal.approve yes",
            "resources.proposal.reject no",
            "resources.proposal.apprvoe",
            "resources.proposal.rejcet",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "{input}"
            );
        }
    }

    #[test]
    fn cpu_override_uses_logical_processor_units() {
        assert_eq!(
            parse_cli_input("resources.override cpu 6"),
            CliInput::ResourcesOverride {
                resource: BudgetResource::Cpu,
                value: 6,
            }
        );
        assert_eq!(
            parse_cli_input("resources.override CPU 0"),
            CliInput::ResourcesOverride {
                resource: BudgetResource::Cpu,
                value: 0,
            }
        );
    }

    #[test]
    fn binary_capacity_units_are_canonicalized_to_bytes() {
        assert_eq!(
            parse_cli_input("resources.override memory 512MiB"),
            CliInput::ResourcesOverride {
                resource: BudgetResource::Memory,
                value: 512 * MIB,
            }
        );
        assert_eq!(
            parse_cli_input("resources.override gpu 8gib"),
            CliInput::ResourcesOverride {
                resource: BudgetResource::Gpu,
                value: 8 * GIB,
            }
        );
        assert_eq!(
            parse_cli_input("resources.override storage 1TiB"),
            CliInput::ResourcesOverride {
                resource: BudgetResource::Storage,
                value: TIB,
            }
        );
    }

    #[test]
    fn network_units_are_canonicalized_to_mbps() {
        assert_eq!(
            parse_cli_input("resources.override network 750Mbps"),
            CliInput::ResourcesOverride {
                resource: BudgetResource::Network,
                value: 750,
            }
        );
        assert_eq!(
            parse_cli_input("resources.override network 2Gbps"),
            CliInput::ResourcesOverride {
                resource: BudgetResource::Network,
                value: 2_000,
            }
        );
    }

    #[test]
    fn malformed_or_overflowing_overrides_are_rejected() {
        for input in [
            "resources.override",
            "resources.override cpu",
            "resources.override memory 8",
            "resources.override memory GiB",
            "resources.override network 1TB",
            "resources.override cpu 4 extra",
            "resources.override storage 18446744073709551615TiB",
            "resources.override unknown 1",
            "resources.overide cpu 4",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "{input}"
            );
        }
    }

    #[test]
    fn override_clear_requires_one_known_resource() {
        assert_eq!(
            parse_cli_input("resources.override.clear memory"),
            CliInput::ResourcesOverrideClear {
                resource: BudgetResource::Memory,
            }
        );
        for input in [
            "resources.override.clear",
            "resources.override.clear memory extra",
            "resources.override.clear model-memory",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "{input}"
            );
        }
    }

    #[test]
    fn profile_activation_accepts_built_in_names_only() {
        for (name, expected) in [
            ("gaming", OperatingProfile::Gaming),
            ("development", OperatingProfile::Development),
            ("research", OperatingProfile::Research),
            ("media", OperatingProfile::Media),
            ("low-power", OperatingProfile::LowPower),
            ("LOW_POWER", OperatingProfile::LowPower),
        ] {
            assert_eq!(
                parse_cli_input(&format!("profile.activate {name}")),
                CliInput::ProfileActivate(expected)
            );
        }
    }

    #[test]
    fn profile_lock_is_bounded_from_five_minutes_through_twenty_four_hours() {
        assert_eq!(parse_cli_input("profile.lock 5"), CliInput::ProfileLock(5));
        assert_eq!(
            parse_cli_input("profile.lock 1440"),
            CliInput::ProfileLock(1_440)
        );
        for input in [
            "profile.lock",
            "profile.lock 4",
            "profile.lock 1441",
            "profile.lock 30 extra",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "{input}"
            );
        }
        assert_eq!(parse_cli_input("profile.unlock"), CliInput::ProfileUnlock);
    }

    #[test]
    fn autonomy_levels_are_global_and_exact() {
        assert_eq!(
            parse_cli_input("profile.autonomy.set manual"),
            CliInput::ProfileAutonomySet(ProfileAutonomy::Manual)
        );
        assert_eq!(
            parse_cli_input("profile.autonomy.set recommend"),
            CliInput::ProfileAutonomySet(ProfileAutonomy::Recommend)
        );
        assert_eq!(
            parse_cli_input("profile.autonomy.set automatic"),
            CliInput::ProfileAutonomySet(ProfileAutonomy::Automatic)
        );
        for input in [
            "profile.autonomy.set",
            "profile.autonomy.set full",
            "profile.autonomy.set automatic extra",
            "profile.autonmy.set automatic",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "{input}"
            );
        }
    }
}
