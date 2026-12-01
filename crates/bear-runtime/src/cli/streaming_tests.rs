#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use crate::ai::chat::{ChatMessage, ChatRole};
    use crate::ai::provider::{AIProvider, AITurnPreflight};
    use crate::ai::service::AIService;
    use crate::cli::ai_command::AICommand;
    use crate::cli::commands::process_streaming_ai_turn;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::plan::{PermissionLevel, PlanCandidate, PlanStep};
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
    use crate::runtime::workspace_context::{WorkspaceField, WorkspaceSuggestion};

    fn candidate(goal: &str, step: &str) -> PlanCandidate {
        PlanCandidate::minimal(
            goal,
            vec![PlanStep::new(1, step, None, PermissionLevel::Safe).unwrap()],
        )
        .unwrap()
    }

    #[test]
    fn streamed_cli_turn_writes_prefix_and_injects_context_before_observation() {
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: Some(ReadOnlyRuntimeQuery::SystemStatus),
                suggestion: None,
                plan_candidate: None,
                memory_proposal: None,
            },
            false,
        );
        let calls = provider.calls.clone();
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));
        let mut output = Vec::new();

        let response = process_streaming_ai_turn(
            &AICommand::new("is the system healthy?"),
            &mut runtime,
            &mut output,
        )
        .unwrap();

        assert_eq!(response.content, "healthy system");
        let rendered = String::from_utf8(output).unwrap();
        assert_eq!(rendered, "AIResponse[recording-model]: healthy system");
        assert_eq!(rendered.matches("AIResponse[").count(), 1);
        assert_eq!(rendered.matches("healthy system").count(), 1);

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].last(),
            Some(&ChatMessage::user("is the system healthy?"))
        );
        assert_eq!(calls[0][0].role, ChatRole::System);
        assert!(calls[0][0].content.contains("B.E.A.R. / WorkbenchOS"));
        assert!(calls[0][0].content.contains("CAPABILITIES"));
        assert_eq!(calls[0][1].role, ChatRole::System);
        assert!(calls[0][1].content.contains("`system.status`"));
        assert!(calls[0][1].content.contains("System status:"));
    }

    #[test]
    fn streamed_cli_turn_always_injects_context_and_skips_unneeded_observation() {
        let provider = RecordingProvider::new(AITurnPreflight::default(), false);
        let calls = provider.calls.clone();
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));
        let mut output = Vec::new();

        process_streaming_ai_turn(
            &AICommand::new("explain Rust traits"),
            &mut runtime,
            &mut output,
        )
        .unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].len(), 2);
        assert_eq!(calls[0][0].role, ChatRole::System);
        assert!(calls[0][0].content.contains("IDENTITY"));
        assert_eq!(calls[0][1], ChatMessage::user("explain Rust traits"));
    }

    #[test]
    fn successful_stream_records_the_preflight_suggestion_as_pending() {
        let suggestion =
            WorkspaceSuggestion::new(WorkspaceField::Task, "Implement Phase 4.4").unwrap();
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: None,
                suggestion: Some(suggestion.clone()),
                plan_candidate: None,
                memory_proposal: None,
            },
            false,
        );
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));
        let mut output = Vec::new();

        process_streaming_ai_turn(
            &AICommand::new("suggest changing my task to Implement Phase 4.4"),
            &mut runtime,
            &mut output,
        )
        .unwrap();

        assert_eq!(runtime.pending_workspace_suggestion(), Some(&suggestion));
    }

    #[test]
    fn successful_stream_records_grounded_plan_candidate_after_completion() {
        let plan_candidate = candidate("Prepare Phase 5", "Inspect the repository");
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: Some(plan_candidate.clone()),
                memory_proposal: None,
            },
            false,
        );
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));

        process_streaming_ai_turn(
            &AICommand::new("Prepare Phase 5 by inspecting the repository"),
            &mut runtime,
            &mut Vec::new(),
        )
        .unwrap();

        assert_eq!(runtime.active_plan().unwrap().goal(), plan_candidate.goal());
    }

    #[test]
    fn failed_stream_does_not_commit_history_or_unseen_suggestion() {
        let suggestion = WorkspaceSuggestion::new(WorkspaceField::Project, "OtherOS").unwrap();
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: None,
                suggestion: Some(suggestion),
                plan_candidate: None,
                memory_proposal: None,
            },
            true,
        );
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));
        let mut output = Vec::new();

        let error = process_streaming_ai_turn(
            &AICommand::new("fail this request"),
            &mut runtime,
            &mut output,
        )
        .unwrap_err();

        assert!(error.to_string().contains("scripted stream failure"));
        assert_eq!(runtime.ai_conversation_status().unwrap().user_turns, 0);
        assert_eq!(runtime.ai_conversation_status().unwrap().assistant_turns, 0);
        assert_eq!(runtime.pending_workspace_suggestion(), None);
    }

    #[test]
    fn failed_stream_does_not_replace_existing_plan() {
        let original_candidate = candidate("Keep existing plan", "Review current state");
        let replacement_candidate = candidate("Prepare Phase 5", "Inspect the repository");
        let provider = RecordingProvider::new(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: Some(replacement_candidate),
                memory_proposal: None,
            },
            true,
        );
        let mut runtime = RuntimeManager::new();
        let original = runtime.propose_plan(original_candidate).unwrap().clone();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));

        let result = process_streaming_ai_turn(
            &AICommand::new("Prepare Phase 5 by inspecting the repository"),
            &mut runtime,
            &mut Vec::new(),
        );

        assert!(result.is_err());
        assert_eq!(runtime.active_plan(), Some(&original));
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
