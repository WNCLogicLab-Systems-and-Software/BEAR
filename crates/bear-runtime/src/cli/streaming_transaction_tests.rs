#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{self, Write};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::ai::chat::ChatMessage;
    use crate::ai::provider::{AIProvider, AITurnPreflight};
    use crate::ai::service::AIService;
    use crate::cli::ai_command::AICommand;
    use crate::cli::commands::process_streaming_ai_turn;
    use crate::runtime::database::FileStateStorage;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::pending_approval::PendingApproval;
    use crate::runtime::plan::{PermissionLevel, PlanCandidate, PlanStep};
    use crate::runtime::project_memory::{
        MemorySource, ProjectMemoryKind, ProjectMemoryMutation, ProjectMemoryProposal,
    };
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
    use crate::runtime::workspace_context::{WorkspaceField, WorkspaceSuggestion};

    fn remember(
        source: MemorySource,
        kind: ProjectMemoryKind,
        content: &str,
    ) -> ProjectMemoryProposal {
        ProjectMemoryProposal {
            mutation: ProjectMemoryMutation::Remember {
                kind,
                content: content.to_string(),
            },
            source,
        }
    }

    fn plan(goal: &str, step: &str) -> PlanCandidate {
        PlanCandidate::minimal(
            goal,
            vec![PlanStep::new(1, step, None, PermissionLevel::Safe).unwrap()],
        )
        .unwrap()
    }

    fn test_storage(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "workbenchos-streaming-memory-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn successful_stream_installs_memory_as_root_approval_after_output_succeeds() {
        let content = "Project memory uses central JSON storage";
        let proposal = remember(
            MemorySource::AiSuggestedAndApproved,
            ProjectMemoryKind::ArchitectureDecision,
            content,
        );
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: None,
                memory_proposal: Some(proposal.clone()),
            },
            false,
        );
        let calls = provider.calls.clone();
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));
        let mut output = Vec::new();

        process_streaming_ai_turn(
            &AICommand::new(format!("Remember that {content}")),
            &mut runtime,
            &mut output,
        )
        .unwrap();

        assert_eq!(
            String::from_utf8(output).unwrap(),
            "AIResponse[recording-model]: healthy system"
        );
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(runtime.ai_conversation_status().unwrap().user_turns, 1);
        assert_eq!(runtime.ai_conversation_status().unwrap().assistant_turns, 1);
        match runtime.pending_approval() {
            Some(PendingApproval::ProjectRoot(root)) => {
                assert_eq!(root.follow_up_memory, Some(proposal));
            }
            other => panic!("expected project-root approval, got {other:?}"),
        }
    }

    #[test]
    fn existing_approval_is_preserved_while_independent_plan_commits() {
        let existing =
            WorkspaceSuggestion::new(WorkspaceField::Task, "Keep the current task").unwrap();
        let plan_candidate = plan("Prepare verification", "Run the focused tests");
        let content = "Use central JSON storage for project memory";
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: Some(plan_candidate.clone()),
                memory_proposal: Some(remember(
                    MemorySource::AiSuggestedAndApproved,
                    ProjectMemoryKind::ArchitectureDecision,
                    content,
                )),
            },
            false,
        );
        let mut runtime = RuntimeManager::new();
        runtime.set_pending_workspace_suggestion(existing.clone());
        runtime.register(Box::new(AIService::new(Arc::new(provider))));

        process_streaming_ai_turn(
            &AICommand::new(format!(
                "Remember to {content}. Prepare verification by running the focused tests"
            )),
            &mut runtime,
            &mut Vec::new(),
        )
        .unwrap();

        assert_eq!(
            runtime.pending_approval(),
            Some(&PendingApproval::WorkspaceSuggestion(existing))
        );
        assert_eq!(runtime.active_plan().unwrap().goal(), plan_candidate.goal());
    }

    #[test]
    fn workspace_suggestion_wins_over_memory_and_plan_still_commits() {
        let suggestion =
            WorkspaceSuggestion::new(WorkspaceField::Task, "Run Phase 5 verification").unwrap();
        let plan_candidate = plan("Verify Phase 5", "Run Phase 5 verification");
        let content = "Project memory uses central JSON storage";
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: None,
                suggestion: Some(suggestion.clone()),
                plan_candidate: Some(plan_candidate.clone()),
                memory_proposal: Some(remember(
                    MemorySource::AiSuggestedAndApproved,
                    ProjectMemoryKind::ArchitectureDecision,
                    content,
                )),
            },
            false,
        );
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));

        process_streaming_ai_turn(
            &AICommand::new(format!(
                "Change my task to Run Phase 5 verification. Remember that {content}. Verify Phase 5 by running Phase 5 verification"
            )),
            &mut runtime,
            &mut Vec::new(),
        )
        .unwrap();

        assert_eq!(
            runtime.pending_approval(),
            Some(&PendingApproval::WorkspaceSuggestion(suggestion))
        );
        assert_eq!(runtime.active_plan().unwrap().goal(), plan_candidate.goal());
    }

    #[test]
    fn writer_failure_after_provider_stream_rolls_back_history_and_runtime_state() {
        let storage_root = test_storage("writer-failure");
        let mut runtime =
            RuntimeManager::with_storage(Box::new(FileStateStorage::new(&storage_root)));
        runtime
            .propose_project_memory(remember(
                MemorySource::ExplicitUserCommand,
                ProjectMemoryKind::ArchitectureDecision,
                "Keep the existing project memory",
            ))
            .unwrap();
        runtime.accept_pending_approval().unwrap();
        runtime.accept_pending_approval().unwrap();
        let original_memory = runtime.project_memory().unwrap().clone();

        let existing =
            WorkspaceSuggestion::new(WorkspaceField::Task, "Keep the pending task").unwrap();
        runtime.set_pending_workspace_suggestion(existing.clone());

        let content = "Add another project memory after streaming";
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: Some(plan("Do not commit this plan", "Do not commit this step")),
                memory_proposal: Some(remember(
                    MemorySource::AiSuggestedAndApproved,
                    ProjectMemoryKind::NextTask,
                    content,
                )),
            },
            false,
        );
        let calls = provider.calls.clone();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));
        let mut writer = FailAfterPrefixWriter::new("AIResponse[recording-model]: ".len());

        let error = process_streaming_ai_turn(
            &AICommand::new(format!("Remember to {content}")),
            &mut runtime,
            &mut writer,
        )
        .unwrap_err();

        assert!(error.to_string().contains("scripted writer failure"));
        assert_eq!(
            calls.lock().unwrap().len(),
            1,
            "provider must have streamed"
        );
        assert_eq!(runtime.ai_conversation_status().unwrap().user_turns, 0);
        assert_eq!(runtime.ai_conversation_status().unwrap().assistant_turns, 0);
        assert_eq!(runtime.project_memory(), Some(&original_memory));
        assert_eq!(
            runtime.pending_approval(),
            Some(&PendingApproval::WorkspaceSuggestion(existing))
        );
        assert!(runtime.active_plan().is_none());

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn provider_failure_does_not_install_memory_or_plan_or_change_history() {
        let content = "Do not save this failed-turn memory";
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: Some(plan("Do not commit", "Provider fails first")),
                memory_proposal: Some(remember(
                    MemorySource::AiSuggestedAndApproved,
                    ProjectMemoryKind::Blocker,
                    content,
                )),
            },
            true,
        );
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));

        let error = process_streaming_ai_turn(
            &AICommand::new(format!("Remember that {content}")),
            &mut runtime,
            &mut Vec::new(),
        )
        .unwrap_err();

        assert!(error.to_string().contains("scripted stream failure"));
        assert!(runtime.pending_approval().is_none());
        assert!(runtime.active_plan().is_none());
        assert_eq!(runtime.ai_conversation_status().unwrap().user_turns, 0);
        assert_eq!(runtime.ai_conversation_status().unwrap().assistant_turns, 0);
    }

    struct FailAfterPrefixWriter {
        remaining_successful_bytes: usize,
    }

    impl FailAfterPrefixWriter {
        fn new(remaining_successful_bytes: usize) -> Self {
            Self {
                remaining_successful_bytes,
            }
        }
    }

    impl Write for FailAfterPrefixWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if self.remaining_successful_bytes == 0 {
                return Err(io::Error::other("scripted writer failure"));
            }

            let written = self.remaining_successful_bytes.min(buffer.len());
            self.remaining_successful_bytes -= written;
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct RecordingProvider {
        preflight: AITurnPreflight,
        fail_stream: bool,
        calls: Arc<Mutex<Vec<Vec<ChatMessage>>>>,
    }

    impl RecordingProvider {
        fn new(preflight: AITurnPreflight, fail_stream: bool) -> Self {
            Self {
                preflight,
                fail_stream,
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl AIProvider for RecordingProvider {
        fn generate(&self, _prompt: &str) -> Result<String, RuntimeError> {
            Ok("healthy system".to_string())
        }

        fn model_name(&self) -> &str {
            "recording-model"
        }

        fn health_check(&self) -> bool {
            true
        }

        fn preflight(&self, _prompt: &str) -> Result<AITurnPreflight, RuntimeError> {
            Ok(self.preflight.clone())
        }

        fn select_runtime_query(
            &self,
            _prompt: &str,
        ) -> Result<Option<ReadOnlyRuntimeQuery>, RuntimeError> {
            Ok(self.preflight.query)
        }

        fn stream_chat(
            &self,
            messages: &[ChatMessage],
            on_chunk: &mut dyn FnMut(&str),
        ) -> Result<String, RuntimeError> {
            self.calls.lock().unwrap().push(messages.to_vec());
            if self.fail_stream {
                return Err(RuntimeError::IOError("scripted stream failure".to_string()));
            }
            on_chunk("healthy ");
            on_chunk("system");
            Ok("healthy system".to_string())
        }
    }
}
