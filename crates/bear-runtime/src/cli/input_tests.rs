#[cfg(test)]
mod tests {
    use crate::cli::ai_command::AICommand;
    use crate::cli::input::{CliInput, parse_cli_input};
    use crate::runtime::project_memory::ProjectMemoryKind;
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;

    #[test]
    fn cli_input_routing_prioritizes_exact_commands() {
        assert_eq!(parse_cli_input(""), CliInput::Empty);
        assert_eq!(parse_cli_input("exit"), CliInput::Exit);
        assert_eq!(parse_cli_input("hello"), CliInput::Hello);
        assert_eq!(parse_cli_input("tools.list"), CliInput::ToolsList);
        assert_eq!(parse_cli_input("system.check"), CliInput::SystemCheck);
        assert_eq!(
            parse_cli_input("conversation.new"),
            CliInput::ConversationNew
        );
        assert_eq!(
            parse_cli_input("conversation.status"),
            CliInput::ConversationStatus
        );
        assert_eq!(parse_cli_input("plan.show"), CliInput::PlanShow);
        assert_eq!(parse_cli_input("plan.clear"), CliInput::PlanClear);
        assert_eq!(
            parse_cli_input("system.status"),
            CliInput::ReadOnlyQuery(ReadOnlyRuntimeQuery::SystemStatus)
        );
    }

    #[test]
    fn machine_profile_commands_require_exact_matches() {
        assert_eq!(parse_cli_input("machine.status"), CliInput::MachineStatus);
        assert_eq!(parse_cli_input("hardware.show"), CliInput::HardwareShow);
        assert_eq!(
            parse_cli_input("hardware.refresh"),
            CliInput::HardwareRefresh
        );
        assert_eq!(
            parse_cli_input("hardware.change.show"),
            CliInput::HardwareChangeShow
        );
        assert_eq!(
            parse_cli_input("hardware.change.approve"),
            CliInput::HardwareChangeApprove
        );
        assert_eq!(
            parse_cli_input("hardware.change.reject"),
            CliInput::HardwareChangeReject
        );

        for input in [
            "machine.status now",
            "hardware.show all",
            "hardware.refresh now",
            "hardware.change.show now",
            "hardware.change.approve yes",
            "hardware.change.reject no",
            "hardware.change.unknown",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "reserved hardware command escaped exact parsing: {input}"
            );
        }
    }

    #[test]
    fn software_inventory_commands_require_exact_matches() {
        assert_eq!(parse_cli_input("software.status"), CliInput::SoftwareStatus);
        assert_eq!(parse_cli_input("software.show"), CliInput::SoftwareShow);
        assert_eq!(
            parse_cli_input("software.refresh"),
            CliInput::SoftwareRefresh
        );

        for input in [
            "software.status now",
            "software.show all",
            "software.refresh now",
            "software.refresh please",
            "software.show.extra",
            "software.unknown",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "reserved software command escaped exact parsing: {input}"
            );
        }
    }

    #[test]
    fn software_read_typos_use_adaptive_resolution_but_refresh_typo_is_invalid() {
        for input in ["softwre.status", "software.shwo"] {
            assert_eq!(
                parse_cli_input(input),
                CliInput::Ai(AICommand::new(input)),
                "read typo did not enter adaptive resolution: {input}"
            );
        }

        assert!(
            matches!(parse_cli_input("software.refesh"), CliInput::Invalid(_)),
            "software refresh typo escaped exact-command enforcement"
        );
    }

    #[test]
    fn machine_read_typos_use_adaptive_resolution_but_mutation_typos_do_not() {
        for input in ["machine.statsu", "hardware.shwo", "hardware.change.shwo"] {
            assert_eq!(
                parse_cli_input(input),
                CliInput::Ai(AICommand::new(input)),
                "read typo did not enter adaptive resolution: {input}"
            );
        }

        for input in [
            "hardware.refersh",
            "hardware.change.apprvoe",
            "hardware.change.rejcet",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "state-changing typo escaped exact-command enforcement: {input}"
            );
        }
    }

    #[test]
    fn project_memory_read_commands_require_exact_matches() {
        assert_eq!(
            parse_cli_input("memory.project.status"),
            CliInput::MemoryProjectStatus
        );
        assert_eq!(
            parse_cli_input("memory.project.show"),
            CliInput::MemoryProjectShow
        );
        assert_eq!(
            parse_cli_input("memory.project.archive"),
            CliInput::MemoryProjectArchive
        );
        assert_eq!(
            parse_cli_input("memory.project.root"),
            CliInput::MemoryProjectRoot
        );
    }

    #[test]
    fn project_memory_mutation_commands_parse_exact_arguments() {
        assert_eq!(
            parse_cli_input("memory.project.remember architecture Use central storage"),
            CliInput::MemoryProjectRemember {
                kind: ProjectMemoryKind::ArchitectureDecision,
                content: "Use central storage".to_string(),
            }
        );
        assert_eq!(
            parse_cli_input("memory.project.remember milestone Inspectable plan engine completed"),
            CliInput::MemoryProjectRemember {
                kind: ProjectMemoryKind::CompletedMilestone,
                content: "Inspectable plan engine completed".to_string(),
            }
        );
        assert_eq!(
            parse_cli_input("memory.project.remember blocker Root detection is not implemented"),
            CliInput::MemoryProjectRemember {
                kind: ProjectMemoryKind::Blocker,
                content: "Root detection is not implemented".to_string(),
            }
        );
        assert_eq!(
            parse_cli_input("memory.project.remember next-task Add typed memory models"),
            CliInput::MemoryProjectRemember {
                kind: ProjectMemoryKind::NextTask,
                content: "Add typed memory models".to_string(),
            }
        );
        assert_eq!(
            parse_cli_input(
                "memory.project.supersede memory-000001 architecture Use versioned central storage"
            ),
            CliInput::MemoryProjectSupersede {
                memory_id: "memory-000001".to_string(),
                kind: ProjectMemoryKind::ArchitectureDecision,
                content: "Use versioned central storage".to_string(),
            }
        );
        assert_eq!(
            parse_cli_input("memory.project.forget memory-000001"),
            CliInput::MemoryProjectForget {
                memory_id: "memory-000001".to_string(),
            }
        );
    }

    #[test]
    fn malformed_project_memory_commands_never_fall_through_to_ai() {
        for input in [
            "memory.project.status now",
            "memory.project.remember",
            "memory.project.remember architecture",
            "memory.project.remember personal-profile Remember me",
            "memory.project.supersede",
            "memory.project.supersede memory-000001 architecture",
            "memory.project.forget",
            "memory.project.forget memory-000001 extra",
            "memory.project.unknown",
            "memory.project.shwo now",
            "memory.project.froget",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "malformed memory command became another input type: {input}"
            );
        }
    }

    #[test]
    fn high_confidence_reserved_command_typos_enter_the_adaptive_lane() {
        assert_eq!(
            parse_cli_input("memory.project.shwo"),
            CliInput::Ai(AICommand::new("memory.project.shwo"))
        );
        assert_eq!(
            parse_cli_input("memory.project.forgt memory-000001"),
            CliInput::Ai(AICommand::new("memory.project.forgt memory-000001"))
        );
    }

    #[test]
    fn plan_commands_require_an_exact_match() {
        assert_eq!(
            parse_cli_input("plan.show now"),
            CliInput::Ai(AICommand::new("plan.show now"))
        );
        assert_eq!(
            parse_cli_input("plan.clear all"),
            CliInput::Ai(AICommand::new("plan.clear all"))
        );
    }

    #[test]
    fn workspace_commands_consume_the_remaining_line() {
        assert_eq!(
            parse_cli_input("project.set WorkbenchOS"),
            CliInput::ProjectSet("WorkbenchOS".to_string())
        );
        assert_eq!(
            parse_cli_input("project.set \"Workbench OS\""),
            CliInput::ProjectSet("Workbench OS".to_string())
        );
        assert_eq!(parse_cli_input("project.show"), CliInput::ProjectShow);
        assert_eq!(parse_cli_input("project.clear"), CliInput::ProjectClear);
        assert_eq!(
            parse_cli_input("task.set Implement Phase 4.4 runtime context"),
            CliInput::TaskSet("Implement Phase 4.4 runtime context".to_string())
        );
        assert_eq!(parse_cli_input("task.show"), CliInput::TaskShow);
        assert_eq!(parse_cli_input("task.clear"), CliInput::TaskClear);
    }

    #[test]
    fn empty_workspace_set_is_still_an_explicit_command_for_validation() {
        assert_eq!(
            parse_cli_input("project.set"),
            CliInput::ProjectSet(String::new())
        );
        assert_eq!(
            parse_cli_input("task.set   "),
            CliInput::TaskSet(String::new())
        );
    }

    #[test]
    fn similar_prefixes_are_not_mistaken_for_workspace_commands() {
        assert_eq!(
            parse_cli_input("project.setter value"),
            CliInput::Ai(AICommand::new("project.setter value"))
        );
        assert_eq!(
            parse_cli_input("task.settings"),
            CliInput::Ai(AICommand::new("task.settings"))
        );
    }

    #[test]
    fn cli_input_routing_preserves_ai_compatibility_and_plain_language() {
        assert_eq!(
            parse_cli_input("ai \"hello\""),
            CliInput::Ai(AICommand::new("hello"))
        );
        assert_eq!(
            parse_cli_input("what system am I running?"),
            CliInput::Ai(AICommand::new("what system am I running?"))
        );
        assert_eq!(parse_cli_input("yes"), CliInput::Ai(AICommand::new("yes")));
        assert_eq!(parse_cli_input("no"), CliInput::Ai(AICommand::new("no")));
    }

    #[test]
    fn developer_preview_commands_parse_correctly() {
        assert_eq!(parse_cli_input("help"), CliInput::Help(None));
        assert_eq!(parse_cli_input("?"), CliInput::Help(None));
        assert_eq!(parse_cli_input("--help"), CliInput::Help(None));
        assert_eq!(
            parse_cli_input("help system"),
            CliInput::Help(Some("system".to_string()))
        );
        assert_eq!(parse_cli_input("version"), CliInput::Version);
        assert_eq!(parse_cli_input("--version"), CliInput::Version);
        assert_eq!(parse_cli_input("host.check"), CliInput::HostCheck);
        assert_eq!(parse_cli_input("doctor"), CliInput::HostCheck);
        assert_eq!(parse_cli_input("capsule.demo"), CliInput::CapsuleDemo);
        assert_eq!(parse_cli_input("agent.list"), CliInput::AgentList);
        assert_eq!(
            parse_cli_input("agent.hermes.status"),
            CliInput::AgentHermesStatus
        );
        assert_eq!(
            parse_cli_input("worker.propose \"build release\""),
            CliInput::WorkerPropose("build release".to_string())
        );
        assert_eq!(parse_cli_input("worker.status"), CliInput::WorkerStatus);
        assert_eq!(parse_cli_input("worker.report"), CliInput::WorkerReport);
        assert_eq!(parse_cli_input("worker.stop"), CliInput::WorkerStop);
        assert_eq!(
            parse_cli_input("worker.quarantine"),
            CliInput::WorkerQuarantine
        );
    }
}
