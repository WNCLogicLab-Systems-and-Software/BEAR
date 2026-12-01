#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::super::configuration::RuntimeConfiguration;
    use super::super::database::{FileStateStorage, StateStorage};
    use super::super::error::RuntimeError;
    use super::super::state::RuntimeState;
    use super::super::state_manager::StateManager;
    use super::super::workspace_context::{
        WorkspaceContextState, WorkspaceField, WorkspaceSuggestion, validate_workspace_value,
    };

    #[derive(Clone, Default)]
    struct MemoryWorkspaceStorage {
        state: Arc<Mutex<Option<RuntimeState>>>,
        configuration: Arc<Mutex<Option<RuntimeConfiguration>>>,
        workspace: Arc<Mutex<Option<WorkspaceContextState>>>,
        fail_workspace_saves: Arc<AtomicBool>,
    }

    impl MemoryWorkspaceStorage {
        fn with_workspace(workspace: WorkspaceContextState) -> Self {
            Self {
                workspace: Arc::new(Mutex::new(Some(workspace))),
                ..Self::default()
            }
        }

        fn fail_workspace_saves(&self) {
            self.fail_workspace_saves.store(true, Ordering::SeqCst);
        }
    }

    impl StateStorage for MemoryWorkspaceStorage {
        fn save_state(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
            *self.state.lock().unwrap() = Some(state.clone());
            Ok(())
        }

        fn load_state(&self) -> Result<Option<RuntimeState>, RuntimeError> {
            Ok(self.state.lock().unwrap().clone())
        }

        fn save_configuration(
            &self,
            configuration: &RuntimeConfiguration,
        ) -> Result<(), RuntimeError> {
            *self.configuration.lock().unwrap() = Some(configuration.clone());
            Ok(())
        }

        fn load_configuration(&self) -> Result<Option<RuntimeConfiguration>, RuntimeError> {
            Ok(self.configuration.lock().unwrap().clone())
        }

        fn save_workspace_context(
            &self,
            workspace: &WorkspaceContextState,
        ) -> Result<(), RuntimeError> {
            if self.fail_workspace_saves.load(Ordering::SeqCst) {
                return Err(RuntimeError::IOError(
                    "workspace persistence failed".to_string(),
                ));
            }
            *self.workspace.lock().unwrap() = Some(workspace.clone());
            Ok(())
        }

        fn load_workspace_context(&self) -> Result<Option<WorkspaceContextState>, RuntimeError> {
            Ok(self.workspace.lock().unwrap().clone())
        }

        fn clear_state(&self) -> Result<(), RuntimeError> {
            *self.state.lock().unwrap() = None;
            *self.configuration.lock().unwrap() = None;
            *self.workspace.lock().unwrap() = None;
            Ok(())
        }
    }

    #[test]
    fn project_values_are_trimmed_and_bounded() {
        assert_eq!(
            validate_workspace_value(WorkspaceField::Project, "  WorkbenchOS  ").unwrap(),
            "WorkbenchOS"
        );
        assert!(validate_workspace_value(WorkspaceField::Project, "").is_err());
        assert!(validate_workspace_value(WorkspaceField::Project, "   ").is_err());
        assert!(validate_workspace_value(WorkspaceField::Project, &"x".repeat(121)).is_err());
    }

    #[test]
    fn task_values_reject_multiline_control_and_oversized_input() {
        assert!(validate_workspace_value(WorkspaceField::Task, "line one\nline two").is_err());
        assert!(validate_workspace_value(WorkspaceField::Task, "bad\u{0007}value").is_err());
        assert!(validate_workspace_value(WorkspaceField::Task, &"x".repeat(241)).is_err());
        assert_eq!(
            validate_workspace_value(
                WorkspaceField::Task,
                "  Implement Phase 4.4 runtime context  "
            )
            .unwrap(),
            "Implement Phase 4.4 runtime context"
        );
    }

    #[test]
    fn workspace_state_defaults_to_no_project_or_task() {
        let state = WorkspaceContextState::default();
        assert_eq!(state.active_project, None);
        assert_eq!(state.current_task, None);
    }

    #[test]
    fn workspace_suggestion_preserves_validated_field_and_value() {
        let suggestion =
            WorkspaceSuggestion::new(WorkspaceField::Task, "Implement Phase 4.4 runtime context")
                .unwrap();
        assert_eq!(suggestion.field, WorkspaceField::Task);
        assert_eq!(suggestion.value, "Implement Phase 4.4 runtime context");
    }

    #[test]
    fn workspace_suggestion_rejects_invalid_values() {
        let error = WorkspaceSuggestion::new(WorkspaceField::Project, "\n").unwrap_err();
        assert!(matches!(error, RuntimeError::InvalidConfiguration(_)));
    }

    #[test]
    fn file_storage_round_trips_workspace_context_json() {
        let directory = unique_temp_directory("round_trip");
        let storage = FileStateStorage::new(&directory);
        let expected = WorkspaceContextState {
            active_project: Some("WorkbenchOS".to_string()),
            current_task: Some("Implement Phase 4.4 runtime context".to_string()),
        };

        storage.save_workspace_context(&expected).unwrap();
        assert_eq!(storage.load_workspace_context().unwrap(), Some(expected));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn malformed_workspace_json_returns_typed_io_error() {
        let directory = unique_temp_directory("malformed");
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("workspace_context.json"), "{not valid json").unwrap();
        let storage = FileStateStorage::new(&directory);

        let error = storage.load_workspace_context().unwrap_err();
        assert!(matches!(error, RuntimeError::IOError(_)));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn workspace_updates_persist_and_survive_manager_restart() {
        let storage = MemoryWorkspaceStorage::default();
        let mut manager = StateManager::new(Box::new(storage.clone()));
        manager.initialize().unwrap();

        manager.set_active_project("  WorkbenchOS  ").unwrap();
        manager
            .set_current_task("Implement Phase 4.4 runtime context")
            .unwrap();
        assert_eq!(
            manager.workspace_context(),
            &WorkspaceContextState {
                active_project: Some("WorkbenchOS".to_string()),
                current_task: Some("Implement Phase 4.4 runtime context".to_string()),
            }
        );

        let mut restarted = StateManager::new(Box::new(storage));
        restarted.initialize().unwrap();
        assert_eq!(restarted.workspace_context(), manager.workspace_context());
    }

    #[test]
    fn failed_save_preserves_workspace_and_pending_suggestion() {
        let storage = MemoryWorkspaceStorage::with_workspace(WorkspaceContextState {
            active_project: Some("WorkbenchOS".to_string()),
            current_task: None,
        });
        let mut manager = StateManager::new(Box::new(storage.clone()));
        manager.initialize().unwrap();
        let suggestion = WorkspaceSuggestion::new(WorkspaceField::Task, "Phase 4.4").unwrap();
        manager.set_pending_workspace_suggestion(suggestion.clone());
        storage.fail_workspace_saves();

        let error = manager.set_current_task("Different task").unwrap_err();
        assert!(matches!(error, RuntimeError::IOError(_)));
        assert_eq!(
            manager.workspace_context(),
            &WorkspaceContextState {
                active_project: Some("WorkbenchOS".to_string()),
                current_task: None,
            }
        );
        assert_eq!(manager.pending_workspace_suggestion(), Some(&suggestion));
    }

    #[test]
    fn accepting_and_rejecting_suggestions_are_explicit_transactions() {
        let storage = MemoryWorkspaceStorage::default();
        let mut manager = StateManager::new(Box::new(storage.clone()));
        manager.initialize().unwrap();

        let accepted = WorkspaceSuggestion::new(WorkspaceField::Task, "Phase 4.4").unwrap();
        manager.set_pending_workspace_suggestion(accepted.clone());
        assert_eq!(
            manager.accept_workspace_suggestion().unwrap(),
            Some(accepted)
        );
        assert_eq!(
            manager.workspace_context().current_task.as_deref(),
            Some("Phase 4.4")
        );
        assert_eq!(manager.pending_workspace_suggestion(), None);

        let rejected = WorkspaceSuggestion::new(WorkspaceField::Project, "OtherOS").unwrap();
        manager.set_pending_workspace_suggestion(rejected.clone());
        assert_eq!(manager.reject_workspace_suggestion(), Some(rejected));
        assert_eq!(manager.workspace_context().active_project, None);

        let mut restarted = StateManager::new(Box::new(storage));
        restarted.initialize().unwrap();
        assert_eq!(
            restarted.workspace_context().current_task.as_deref(),
            Some("Phase 4.4")
        );
        assert_eq!(restarted.workspace_context().active_project, None);
    }

    #[test]
    fn successful_explicit_mutation_clears_any_pending_suggestion() {
        let storage = MemoryWorkspaceStorage::default();
        let mut manager = StateManager::new(Box::new(storage));
        manager.initialize().unwrap();
        manager.set_pending_workspace_suggestion(
            WorkspaceSuggestion::new(WorkspaceField::Project, "OtherOS").unwrap(),
        );

        manager.set_current_task("Phase 4.4").unwrap();

        assert_eq!(manager.pending_workspace_suggestion(), None);
    }

    fn unique_temp_directory(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "workbenchos-{label}-{}-{nonce}",
            std::process::id()
        ))
    }
}
