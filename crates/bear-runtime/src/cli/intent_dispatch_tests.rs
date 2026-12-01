#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::ai::provider::MockAIProvider;
    use crate::ai::service::AIService;
    use crate::cli::intent_dispatch::dispatch_intent_decision;
    use crate::runtime::database::FileStateStorage;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::intent_resolution::{IntentDecision, ReadConfidence, ResolutionSource};
    use crate::runtime::machine_profile_runtime::MachineProfileRuntimeService;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::operation_registry::OperationId;
    use crate::runtime::service::RuntimeService;
    use crate::runtime::software_inventory::{
        InstalledPackage, PackageManagerInventory, PackageManagerKind, ProtonInstallation,
        SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection, SoftwareTool,
        SoftwareToolId,
    };
    use crate::runtime::software_inventory_runtime::SoftwareInventoryRuntimeService;
    use crate::runtime::software_inventory_service::{
        SoftwareClock, SoftwareInventoryService, SoftwareProbe,
    };
    use crate::runtime::software_inventory_store::SoftwareInventoryStore;

    #[test]
    fn high_confidence_read_uses_real_runtime_handler_and_footer() {
        let mut runtime = RuntimeManager::new();

        let output = dispatch_intent_decision(
            read_decision(OperationId::SystemStatus, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();

        assert!(output.starts_with("I understood this as: system.status\n\n"));
        assert!(output.contains("System status:"));
        assert!(output.ends_with("Were you looking for something else?"));
    }

    #[test]
    fn interpreted_read_uses_distinct_wording() {
        let (mut runtime, storage_root) = isolated_runtime("interpreted-read");

        let output = dispatch_intent_decision(
            read_decision(OperationId::ProjectShow, ReadConfidence::Interpreted),
            &mut runtime,
        )
        .unwrap()
        .unwrap();

        assert!(output.starts_with("I interpreted your request as: project.show\n\n"));
        assert!(output.contains("Active project: not set"));

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn all_runtime_snapshot_operations_reuse_read_only_query_handlers() {
        let cases = [
            (OperationId::SystemStatus, "System status:"),
            (OperationId::ResourceStatus, "RESOURCE STATUS"),
            (OperationId::SchedulerStatus, "SCHEDULER STATUS"),
            (OperationId::CapabilitiesList, "AVAILABLE CAPABILITIES"),
            (OperationId::StateStatus, "WORKBENCH STATE"),
            (OperationId::ConfigurationShow, "RUNTIME CONFIGURATION"),
            (OperationId::RecoveryStatus, "RECOVERY STATUS"),
        ];

        for (operation, expected) in cases {
            let mut runtime = RuntimeManager::new();
            let output = dispatch_intent_decision(
                read_decision(operation, ReadConfidence::High),
                &mut runtime,
            )
            .unwrap()
            .unwrap();
            assert!(
                output.contains(expected),
                "{operation:?} did not contain {expected:?}: {output}"
            );
        }
    }

    #[test]
    fn machine_profile_reads_use_the_registered_runtime_service() {
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(MachineProfileRuntimeService::new_default()));

        let status = dispatch_intent_decision(
            read_decision(OperationId::MachineStatus, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();
        let details = dispatch_intent_decision(
            read_decision(OperationId::HardwareShow, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();

        assert!(status.contains("MACHINE PROFILE STATUS"));
        assert!(details.contains("No authoritative machine profile is available."));
    }

    #[test]
    fn software_reads_use_the_registered_runtime_service() {
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(initialized_software_runtime_service()));

        let status = dispatch_intent_decision(
            read_decision(OperationId::SoftwareStatus, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();
        let details = dispatch_intent_decision(
            read_decision(OperationId::SoftwareShow, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();

        assert!(status.contains("SOFTWARE INVENTORY STATUS"));
        assert!(details.contains("SOFTWARE INVENTORY"));
        assert!(details.contains("Git: 2.45.2"));
    }

    #[test]
    fn missing_software_service_propagates_the_real_runtime_error() {
        let mut runtime = RuntimeManager::new();

        let error = dispatch_intent_decision(
            read_decision(OperationId::SoftwareStatus, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("Software inventory service is not registered")
        );
    }

    #[test]
    fn missing_pending_hardware_diff_propagates_the_real_runtime_error() {
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(MachineProfileRuntimeService::new_default()));

        let error = dispatch_intent_decision(
            read_decision(OperationId::HardwareChangeShow, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("No hardware profile change is pending approval")
        );
    }

    #[test]
    fn project_memory_reads_do_not_create_an_approval() {
        let cases = [
            (OperationId::ProjectMemoryStatus, "Project memory:"),
            (
                OperationId::ProjectMemoryShow,
                "No approved project memory for the current project.",
            ),
            (
                OperationId::ProjectMemoryArchive,
                "No approved project memory archive for the current project.",
            ),
            (OperationId::ProjectMemoryRoot, "Project root"),
        ];

        for (index, (operation, expected)) in cases.into_iter().enumerate() {
            let label = format!("memory-read-{index}");
            let (mut runtime, storage_root) = isolated_runtime(&label);
            let output = dispatch_intent_decision(
                read_decision(operation, ReadConfidence::High),
                &mut runtime,
            )
            .unwrap()
            .unwrap();

            assert!(output.contains(expected));
            assert!(runtime.pending_approval().is_none());
            fs::remove_dir_all(storage_root).unwrap();
        }
    }

    #[test]
    fn workspace_read_leaves_workspace_state_unchanged() {
        let (mut runtime, storage_root) = isolated_runtime("workspace-read");
        runtime.set_active_project("WorkbenchOS").unwrap();
        runtime.set_current_task("Implement resolver").unwrap();
        let before = runtime.workspace_context().clone();

        let project = dispatch_intent_decision(
            read_decision(OperationId::ProjectShow, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();
        let task = dispatch_intent_decision(
            read_decision(OperationId::TaskShow, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();

        assert!(project.contains("Active project: WorkbenchOS"));
        assert!(task.contains("Current task: Implement resolver"));
        assert_eq!(runtime.workspace_context(), &before);
        assert!(runtime.pending_approval().is_none());

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn tool_reads_use_pure_existing_renderers() {
        let mut runtime = RuntimeManager::new();
        let tools = dispatch_intent_decision(
            read_decision(OperationId::ToolsList, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();
        let system = dispatch_intent_decision(
            read_decision(OperationId::SystemCheck, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();

        assert!(tools.contains("Available tools:\n- system"));
        assert!(system.contains("System tool online."));
    }

    #[test]
    fn conversation_status_uses_the_registered_ai_service() {
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(MockAIProvider::new(
            "ok",
        )))));

        let output = dispatch_intent_decision(
            read_decision(OperationId::ConversationStatus, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap()
        .unwrap();

        assert!(output.contains("CONVERSATION STATUS"));
        assert!(output.contains("Model:            mock-model"));
        assert!(output.contains("User Turns:       0"));
    }

    #[test]
    fn real_handler_error_is_propagated_instead_of_replaced() {
        let mut runtime = RuntimeManager::new();

        let error = dispatch_intent_decision(
            read_decision(OperationId::ConversationStatus, ReadConfidence::High),
            &mut runtime,
        )
        .unwrap_err();

        assert!(error.to_string().contains("AI service is not registered"));
    }

    #[test]
    fn inferred_mutation_is_refused_with_grounded_suggestion() {
        let mut runtime = RuntimeManager::new();

        let output = dispatch_intent_decision(
            IntentDecision::RefuseMutation {
                operation: OperationId::ProjectMemoryForget,
                suggested_command: Some("memory.project.forget memory-000001".to_string()),
                source: ResolutionSource::AiClassifier,
            },
            &mut runtime,
        )
        .unwrap()
        .unwrap();

        assert!(output.contains("does not automatically execute"));
        assert!(output.contains("Suggested exact command:"));
        assert!(output.ends_with("memory.project.forget memory-000001"));
        assert!(runtime.pending_approval().is_none());
    }

    #[test]
    fn invalid_mutation_arguments_are_refused_without_inventing_a_command() {
        let mut runtime = RuntimeManager::new();

        let output = dispatch_intent_decision(
            IntentDecision::RefuseMutation {
                operation: OperationId::ProjectMemoryForget,
                suggested_command: None,
                source: ResolutionSource::AiClassifier,
            },
            &mut runtime,
        )
        .unwrap()
        .unwrap();

        assert!(output.contains("does not automatically execute"));
        assert!(!output.contains("Suggested exact command:"));
        assert!(runtime.pending_approval().is_none());
    }

    #[test]
    fn conversation_decision_is_not_handled() {
        let mut runtime = RuntimeManager::new();
        assert_eq!(
            dispatch_intent_decision(IntentDecision::Conversation, &mut runtime).unwrap(),
            None
        );
    }

    struct StaticSoftwareProbe {
        inventory: SoftwareInventory,
    }

    impl SoftwareProbe for StaticSoftwareProbe {
        fn probe(&self, _captured_at_unix_seconds: u64) -> Result<SoftwareInventory, RuntimeError> {
            Ok(self.inventory.clone())
        }
    }

    #[derive(Clone, Default)]
    struct MemorySoftwareStore {
        inventory: Arc<Mutex<Option<SoftwareInventory>>>,
    }

    impl SoftwareInventoryStore for MemorySoftwareStore {
        fn load(&self) -> Result<Option<SoftwareInventory>, RuntimeError> {
            Ok(self.inventory.lock().unwrap().clone())
        }

        fn save(&self, inventory: &SoftwareInventory) -> Result<(), RuntimeError> {
            *self.inventory.lock().unwrap() = Some(inventory.clone());
            Ok(())
        }
    }

    struct FixedSoftwareClock;

    impl SoftwareClock for FixedSoftwareClock {
        fn now_unix_seconds(&self) -> u64 {
            10_000
        }
    }

    fn initialized_software_runtime_service() -> SoftwareInventoryRuntimeService {
        let inventory = SoftwareInventory {
            schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
            captured_at_unix_seconds: 10_000,
            package_managers: SoftwareSection::available(vec![PackageManagerInventory {
                kind: PackageManagerKind::Dpkg,
                manager_version: Some("1.22.15".to_string()),
                installed_count: 1,
                packages: vec![InstalledPackage::new("git", Some("2.45.2")).unwrap()],
                truncated: false,
            }]),
            tools: SoftwareSection::available(vec![
                SoftwareTool::new(SoftwareToolId::Git, "Git", Some("2.45.2"), true).unwrap(),
            ]),
            proton: SoftwareSection::available(vec![
                ProtonInstallation::new("Proton 9.0").unwrap(),
            ]),
        };
        let service = SoftwareInventoryService::new(
            Box::new(StaticSoftwareProbe { inventory }),
            Box::new(MemorySoftwareStore::default()),
            Box::new(FixedSoftwareClock),
        );
        let mut runtime_service = SoftwareInventoryRuntimeService::with_service(service);
        runtime_service.initialize().unwrap();
        runtime_service
    }

    fn isolated_runtime(label: &str) -> (RuntimeManager, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "workbenchos-intent-dispatch-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        (
            RuntimeManager::with_storage(Box::new(FileStateStorage::new(&root))),
            root,
        )
    }

    fn read_decision(operation: OperationId, confidence: ReadConfidence) -> IntentDecision {
        IntentDecision::ExecuteRead {
            operation,
            confidence,
            source: ResolutionSource::AiClassifier,
        }
    }
}
