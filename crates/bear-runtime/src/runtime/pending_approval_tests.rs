#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::runtime::configuration::RuntimeConfiguration;
    use crate::runtime::database::StateStorage;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::pending_approval::{
        ApprovalOutcome, PendingApproval, PendingProjectRootApproval,
    };
    use crate::runtime::project_identity::detect_current_project_root;
    use crate::runtime::project_memory::{
        MemorySource, ProjectIdentity, ProjectMemory, ProjectMemoryChange, ProjectMemoryIndex,
        ProjectMemoryKind, ProjectMemoryMutation, ProjectMemoryProposal,
    };
    use crate::runtime::state::RuntimeState;
    use crate::runtime::state_manager::StateManager;
    use crate::runtime::workspace_context::{
        WorkspaceContextState, WorkspaceField, WorkspaceSuggestion,
    };

    #[derive(Clone, Default)]
    struct ApprovalStorage {
        state: Arc<Mutex<Option<RuntimeState>>>,
        configuration: Arc<Mutex<Option<RuntimeConfiguration>>>,
        workspace: Arc<Mutex<Option<WorkspaceContextState>>>,
        index: Arc<Mutex<Option<ProjectMemoryIndex>>>,
        projects: Arc<Mutex<BTreeMap<String, ProjectMemory>>>,
        save_log: Arc<Mutex<Vec<String>>>,
        fail_workspace_saves: Arc<AtomicBool>,
        fail_project_saves: Arc<AtomicBool>,
        fail_index_saves: Arc<AtomicBool>,
    }

    impl ApprovalStorage {
        fn with_project_for_current_root() -> Self {
            let storage = Self::default();
            let root = detect_current_project_root().unwrap();
            let identity = ProjectIdentity {
                id: "project-000001".to_string(),
                name: root.name,
                root_path: root.root_path.clone(),
                approved_at: 10,
            };
            let memory = ProjectMemory {
                schema_version: 1,
                project: identity,
                next_memory_sequence: 1,
                active: vec![],
                archived: vec![],
            };
            let mut projects = BTreeMap::new();
            projects.insert(root.root_path, "project-000001".to_string());
            *storage.index.lock().unwrap() = Some(ProjectMemoryIndex {
                schema_version: 1,
                next_project_sequence: 2,
                projects,
            });
            storage
                .projects
                .lock()
                .unwrap()
                .insert("project-000001".to_string(), memory);
            storage
        }

        fn set_fail_workspace_saves(&self, value: bool) {
            self.fail_workspace_saves.store(value, Ordering::SeqCst);
        }

        fn set_fail_project_saves(&self, value: bool) {
            self.fail_project_saves.store(value, Ordering::SeqCst);
        }

        fn project(&self, project_id: &str) -> Option<ProjectMemory> {
            self.projects.lock().unwrap().get(project_id).cloned()
        }

        fn save_log(&self) -> Vec<String> {
            self.save_log.lock().unwrap().clone()
        }
    }

    impl StateStorage for ApprovalStorage {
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
            self.save_log.lock().unwrap().push("workspace".to_string());
            *self.workspace.lock().unwrap() = Some(workspace.clone());
            Ok(())
        }

        fn load_workspace_context(&self) -> Result<Option<WorkspaceContextState>, RuntimeError> {
            Ok(self.workspace.lock().unwrap().clone())
        }

        fn save_project_memory_index(
            &self,
            index: &ProjectMemoryIndex,
        ) -> Result<(), RuntimeError> {
            if self.fail_index_saves.load(Ordering::SeqCst) {
                return Err(RuntimeError::IOError(
                    "index persistence failed".to_string(),
                ));
            }
            self.save_log.lock().unwrap().push("index".to_string());
            *self.index.lock().unwrap() = Some(index.clone());
            Ok(())
        }

        fn load_project_memory_index(&self) -> Result<Option<ProjectMemoryIndex>, RuntimeError> {
            Ok(self.index.lock().unwrap().clone())
        }

        fn save_project_memory(&self, memory: &ProjectMemory) -> Result<(), RuntimeError> {
            if self.fail_project_saves.load(Ordering::SeqCst) {
                return Err(RuntimeError::IOError(
                    "project persistence failed".to_string(),
                ));
            }
            self.save_log
                .lock()
                .unwrap()
                .push(format!("project:{}", memory.project.id));
            self.projects
                .lock()
                .unwrap()
                .insert(memory.project.id.clone(), memory.clone());
            Ok(())
        }

        fn load_project_memory(
            &self,
            project_id: &str,
        ) -> Result<Option<ProjectMemory>, RuntimeError> {
            Ok(self.projects.lock().unwrap().get(project_id).cloned())
        }

        fn clear_state(&self) -> Result<(), RuntimeError> {
            *self.state.lock().unwrap() = None;
            *self.configuration.lock().unwrap() = None;
            *self.workspace.lock().unwrap() = None;
            Ok(())
        }
    }

    fn memory_proposal(content: &str) -> ProjectMemoryProposal {
        ProjectMemoryProposal {
            mutation: ProjectMemoryMutation::Remember {
                kind: ProjectMemoryKind::ArchitectureDecision,
                content: content.to_string(),
            },
            source: MemorySource::ExplicitUserCommand,
        }
    }

    #[test]
    fn pending_approval_is_exclusive_and_rejection_is_session_only() {
        let storage = ApprovalStorage::default();
        let mut manager = StateManager::new(Box::new(storage));
        manager.initialize().unwrap();
        let workspace = WorkspaceSuggestion::new(WorkspaceField::Task, "Phase 5.1").unwrap();
        let first = PendingApproval::WorkspaceSuggestion(workspace.clone());

        manager.set_pending_approval(first.clone()).unwrap();
        let second = PendingApproval::ProjectRoot(PendingProjectRootApproval {
            candidate: detect_current_project_root().unwrap(),
            follow_up_memory: None,
        });

        assert!(manager.set_pending_approval(second).is_err());
        assert_eq!(manager.pending_approval(), Some(&first));
        assert_eq!(manager.reject_pending_approval(), Some(first));
        assert_eq!(manager.pending_approval(), None);
        assert_eq!(
            manager.workspace_context(),
            &WorkspaceContextState::default()
        );
    }

    #[test]
    fn workspace_approval_persists_before_swapping_and_failure_keeps_pending() {
        let storage = ApprovalStorage::default();
        let mut manager = StateManager::new(Box::new(storage.clone()));
        manager.initialize().unwrap();
        let suggestion = WorkspaceSuggestion::new(WorkspaceField::Task, "Phase 5.1").unwrap();
        let pending = PendingApproval::WorkspaceSuggestion(suggestion.clone());
        manager.set_pending_approval(pending.clone()).unwrap();
        storage.set_fail_workspace_saves(true);

        assert!(manager.accept_pending_approval().is_err());
        assert_eq!(
            manager.workspace_context(),
            &WorkspaceContextState::default()
        );
        assert_eq!(manager.pending_approval(), Some(&pending));

        storage.set_fail_workspace_saves(false);
        assert_eq!(
            manager.accept_pending_approval().unwrap(),
            Some(ApprovalOutcome::WorkspaceApplied(suggestion))
        );
        assert_eq!(
            manager.workspace_context().current_task.as_deref(),
            Some("Phase 5.1")
        );
        assert_eq!(manager.pending_approval(), None);
    }

    #[test]
    fn unknown_root_requires_root_approval_then_memory_approval() {
        let storage = ApprovalStorage::default();
        let mut manager = StateManager::new(Box::new(storage.clone()));
        manager.initialize().unwrap();
        let proposal = memory_proposal("Use central JSON storage");
        let root = detect_current_project_root().unwrap();

        let prepared = manager
            .prepare_project_memory_proposal(proposal.clone())
            .unwrap();
        assert_eq!(manager.pending_approval(), Some(&prepared));
        match &prepared {
            PendingApproval::ProjectRoot(value) => {
                assert_eq!(value.candidate, root);
                assert_eq!(value.follow_up_memory, Some(proposal));
            }
            other => panic!("expected project-root approval, got {other:?}"),
        }

        let identity = match manager.accept_pending_approval().unwrap() {
            Some(ApprovalOutcome::ProjectIdentityApproved(identity)) => identity,
            other => panic!("expected project identity approval, got {other:?}"),
        };
        assert_eq!(identity.id, "project-000001");
        assert_eq!(identity.root_path, root.root_path);
        assert_eq!(storage.save_log(), vec!["project:project-000001", "index"]);
        match manager.pending_approval() {
            Some(PendingApproval::ProjectMemory(candidate)) => {
                assert_eq!(candidate.project_id, identity.id);
            }
            other => panic!("expected follow-up memory approval, got {other:?}"),
        }
        assert!(storage.project("project-000001").unwrap().active.is_empty());

        assert_eq!(
            manager.accept_pending_approval().unwrap(),
            Some(ApprovalOutcome::ProjectMemoryChanged(
                ProjectMemoryChange::Remembered {
                    memory_id: "memory-000001".to_string(),
                    kind: ProjectMemoryKind::ArchitectureDecision,
                }
            ))
        );
        let saved = storage.project("project-000001").unwrap();
        assert_eq!(saved.active.len(), 1);
        assert_eq!(saved.active[0].content, "Use central JSON storage");
        assert_eq!(manager.pending_approval(), None);
    }

    #[test]
    fn approved_root_binds_proposal_directly_to_existing_project() {
        let storage = ApprovalStorage::with_project_for_current_root();
        let mut manager = StateManager::new(Box::new(storage.clone()));
        manager.initialize().unwrap();

        let prepared = manager
            .prepare_project_memory_proposal(memory_proposal("Keep memory local"))
            .unwrap();

        match &prepared {
            PendingApproval::ProjectMemory(candidate) => {
                assert_eq!(candidate.project_id, "project-000001");
            }
            other => panic!("expected project-memory approval, got {other:?}"),
        }
        assert_eq!(manager.pending_approval(), Some(&prepared));
        manager.accept_pending_approval().unwrap();
        assert_eq!(
            storage.project("project-000001").unwrap().active[0].content,
            "Keep memory local"
        );
    }

    #[test]
    fn failed_memory_save_preserves_live_state_and_pending_candidate() {
        let storage = ApprovalStorage::with_project_for_current_root();
        let mut manager = StateManager::new(Box::new(storage.clone()));
        manager.initialize().unwrap();
        let pending = manager
            .prepare_project_memory_proposal(memory_proposal("Keep approvals explicit"))
            .unwrap();
        storage.set_fail_project_saves(true);

        assert!(manager.accept_pending_approval().is_err());
        assert_eq!(manager.pending_approval(), Some(&pending));
        assert!(storage.project("project-000001").unwrap().active.is_empty());

        storage.set_fail_project_saves(false);
        manager.accept_pending_approval().unwrap();
        assert_eq!(manager.pending_approval(), None);
        assert_eq!(storage.project("project-000001").unwrap().active.len(), 1);
    }
}
