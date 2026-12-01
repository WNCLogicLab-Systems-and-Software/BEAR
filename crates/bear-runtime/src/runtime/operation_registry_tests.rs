#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use crate::runtime::operation_registry::{
        OperationId, OperationParameterPolicy, OperationSafety, REGISTERED_OPERATIONS,
        operation_by_command_head, operation_by_id, operation_by_name,
    };

    #[test]
    fn registry_inventory_and_safety_are_closed_and_stable() {
        let commands = REGISTERED_OPERATIONS
            .iter()
            .map(|operation| (operation.command, operation.safety))
            .collect::<Vec<_>>();

        assert_eq!(
            commands,
            vec![
                ("system.status", OperationSafety::ReadOnly),
                ("resource.status", OperationSafety::ReadOnly),
                ("scheduler.status", OperationSafety::ReadOnly),
                ("capabilities.list", OperationSafety::ReadOnly),
                ("state.status", OperationSafety::ReadOnly),
                ("configuration.show", OperationSafety::ReadOnly),
                ("recovery.status", OperationSafety::ReadOnly),
                ("machine.status", OperationSafety::ReadOnly),
                ("hardware.show", OperationSafety::ReadOnly),
                ("hardware.change.show", OperationSafety::ReadOnly),
                ("software.status", OperationSafety::ReadOnly),
                ("software.show", OperationSafety::ReadOnly),
                ("application.status <name>", OperationSafety::ReadOnly),
                (
                    "application.launch <name>",
                    OperationSafety::UserInitiatedAction,
                ),
                ("steam.status", OperationSafety::ReadOnly),
                ("steam.libraries", OperationSafety::ReadOnly),
                ("game.status <name>", OperationSafety::ReadOnly),
                ("game.launch <name>", OperationSafety::UserInitiatedAction),
                ("capability.status", OperationSafety::ReadOnly),
                ("capability.show", OperationSafety::ReadOnly),
                ("capability.workloads", OperationSafety::ReadOnly),
                ("resources.status", OperationSafety::ReadOnly),
                ("resources.proposal.show", OperationSafety::ReadOnly),
                ("profile.status", OperationSafety::ReadOnly),
                ("profile.recommend", OperationSafety::ReadOnly),
                ("memory.project.status", OperationSafety::ReadOnly),
                ("memory.project.show", OperationSafety::ReadOnly),
                ("memory.project.archive", OperationSafety::ReadOnly),
                ("memory.project.root", OperationSafety::ReadOnly),
                ("project.show", OperationSafety::ReadOnly),
                ("task.show", OperationSafety::ReadOnly),
                ("plan.show", OperationSafety::ReadOnly),
                ("conversation.status", OperationSafety::ReadOnly),
                ("tools.list", OperationSafety::ReadOnly),
                ("system.check", OperationSafety::ReadOnly),
                ("project.set <value>", OperationSafety::Mutation),
                ("project.clear", OperationSafety::Mutation),
                ("task.set <value>", OperationSafety::Mutation),
                ("task.clear", OperationSafety::Mutation),
                ("plan.clear", OperationSafety::Mutation),
                ("conversation.new", OperationSafety::Mutation),
                (
                    "memory.project.remember <kind> <content>",
                    OperationSafety::Mutation,
                ),
                (
                    "memory.project.supersede <memory-id> <kind> <content>",
                    OperationSafety::Mutation,
                ),
                (
                    "memory.project.forget <memory-id>",
                    OperationSafety::Mutation,
                ),
                ("statememory.status", OperationSafety::ReadOnly),
                ("models.list", OperationSafety::ReadOnly),
                ("help", OperationSafety::ReadOnly),
            ]
        );
    }

    #[test]
    fn every_registered_operation_has_unique_complete_metadata() {
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        let mut command_heads = HashSet::new();

        for operation in REGISTERED_OPERATIONS {
            assert!(ids.insert(operation.id));
            assert!(names.insert(operation.id.as_str()));
            assert!(command_heads.insert(operation.command_head));
            assert!(!operation.command.trim().is_empty());
            assert!(!operation.command_head.trim().is_empty());
            assert!(!operation.description.trim().is_empty());
            assert_eq!(operation_by_id(operation.id), operation);
            assert_eq!(operation_by_name(operation.id.as_str()), Some(operation));
            assert_eq!(
                operation_by_command_head(operation.command_head),
                Some(operation)
            );
        }
    }

    #[test]
    fn consumer_operations_freeze_safety_and_parameter_policy() {
        for (name, safety, policy) in [
            (
                "application_status",
                OperationSafety::ReadOnly,
                OperationParameterPolicy::GroundedTargetRequired,
            ),
            (
                "application_launch",
                OperationSafety::UserInitiatedAction,
                OperationParameterPolicy::GroundedTargetRequired,
            ),
            (
                "steam_status",
                OperationSafety::ReadOnly,
                OperationParameterPolicy::None,
            ),
            (
                "steam_libraries",
                OperationSafety::ReadOnly,
                OperationParameterPolicy::None,
            ),
            (
                "game_status",
                OperationSafety::ReadOnly,
                OperationParameterPolicy::GroundedTargetRequired,
            ),
            (
                "game_launch",
                OperationSafety::UserInitiatedAction,
                OperationParameterPolicy::GroundedTargetRequired,
            ),
        ] {
            let operation = operation_by_name(name).expect("consumer operation must be registered");
            assert_eq!(operation.safety, safety, "{name}");
            assert_eq!(operation.parameter_policy(), policy, "{name}");
        }
    }

    #[test]
    fn existing_parameter_contract_remains_closed() {
        for operation in REGISTERED_OPERATIONS {
            let expected = match operation.id {
                OperationId::ApplicationStatus
                | OperationId::ApplicationLaunch
                | OperationId::GameStatus
                | OperationId::GameLaunch => OperationParameterPolicy::GroundedTargetRequired,
                _ => OperationParameterPolicy::None,
            };
            assert_eq!(
                operation.parameter_policy(),
                expected,
                "{}",
                operation.command
            );
        }
    }

    #[test]
    fn operation_ids_have_stable_model_facing_names() {
        assert_eq!(OperationId::SystemStatus.as_str(), "system_status");
        assert_eq!(OperationId::MachineStatus.as_str(), "machine_status");
        assert_eq!(OperationId::HardwareShow.as_str(), "hardware_show");
        assert_eq!(OperationId::SoftwareStatus.as_str(), "software_status");
        assert_eq!(OperationId::SoftwareShow.as_str(), "software_show");
        assert_eq!(
            OperationId::ApplicationStatus.as_str(),
            "application_status"
        );
        assert_eq!(
            OperationId::ApplicationLaunch.as_str(),
            "application_launch"
        );
        assert_eq!(OperationId::SteamStatus.as_str(), "steam_status");
        assert_eq!(OperationId::SteamLibraries.as_str(), "steam_libraries");
        assert_eq!(OperationId::GameStatus.as_str(), "game_status");
        assert_eq!(OperationId::GameLaunch.as_str(), "game_launch");
        assert_eq!(OperationId::CapabilityStatus.as_str(), "capability_status");
        assert_eq!(OperationId::CapabilityShow.as_str(), "capability_show");
        assert_eq!(OperationId::ResourcesStatus.as_str(), "resources_status");
        assert_eq!(OperationId::ProfileStatus.as_str(), "profile_status");
        assert_eq!(
            OperationId::ProjectMemoryShow.as_str(),
            "project_memory_show"
        );
        assert_eq!(
            OperationId::ProjectMemoryRemember.as_str(),
            "project_memory_remember"
        );
        assert_eq!(
            OperationId::ProjectMemoryForget.as_str(),
            "project_memory_forget"
        );
    }

    #[test]
    fn software_registry_exposes_reads_but_not_refresh() {
        let status = operation_by_name("software_status").unwrap();
        assert_eq!(status.command, "software.status");
        assert!(status.is_read_only());

        let show = operation_by_name("software_show").unwrap();
        assert_eq!(show.command, "software.show");
        assert!(show.is_read_only());

        assert_eq!(operation_by_name("software_refresh"), None);
        assert_eq!(operation_by_command_head("software.refresh"), None);
    }

    #[test]
    fn capability_registry_exposes_only_read_operations() {
        for name in [
            "capability_status",
            "capability_show",
            "capability_workloads",
            "resources_status",
            "resources_proposal",
            "profile_status",
            "profile_recommend",
        ] {
            assert!(operation_by_name(name).unwrap().is_read_only(), "{name}");
        }

        for command in [
            "resources.proposal.approve",
            "resources.proposal.reject",
            "resources.override",
            "resources.override.clear",
            "profile.activate",
            "profile.lock",
            "profile.unlock",
            "profile.autonomy.set",
        ] {
            assert_eq!(operation_by_command_head(command), None, "{command}");
        }
    }

    #[test]
    fn adaptive_registry_does_not_expose_machine_profile_mutations() {
        for command in [
            "hardware.refresh",
            "hardware.change.approve",
            "hardware.change.reject",
        ] {
            assert_eq!(operation_by_command_head(command), None);
        }
    }

    #[test]
    fn registry_lookup_rejects_unknown_or_template_text() {
        assert_eq!(operation_by_name("invented_operation"), None);
        assert_eq!(operation_by_command_head("memory.project.unknown"), None);
        assert_eq!(
            operation_by_command_head("memory.project.forget <memory-id>"),
            None
        );
    }
}
