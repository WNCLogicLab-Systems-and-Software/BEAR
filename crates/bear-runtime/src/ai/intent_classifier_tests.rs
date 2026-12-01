#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use crate::ai::chat::ChatMessage;
    use crate::ai::intent_classifier::classify_registered_intent;
    use crate::ai::provider::{AIProvider, MockAIProvider};
    use crate::runtime::error::RuntimeError;
    use crate::runtime::intent_resolution::ResolutionSource;
    use crate::runtime::operation_registry::{OperationId, REGISTERED_OPERATIONS};

    #[test]
    fn valid_registered_read_is_parsed_from_provider_json() {
        let provider = MockAIProvider::new(
            r#"{"operation":"project_memory_show","confidence":91,"arguments":null}"#,
        );
        let candidate = classify_registered_intent(&provider, "what does this project remember?")
            .unwrap()
            .unwrap();
        assert_eq!(candidate.operation, OperationId::ProjectMemoryShow);
        assert_eq!(candidate.confidence, 91);
        assert_eq!(candidate.source, ResolutionSource::AiClassifier);
        assert_eq!(candidate.arguments, None);
    }

    #[test]
    fn grounded_consumer_targets_are_copied_verbatim() {
        for (response, prompt, operation) in [
            (
                r#"{"operation":"application_status","confidence":96,"arguments":"Steam"}"#,
                "Do I have Steam?",
                OperationId::ApplicationStatus,
            ),
            (
                r#"{"operation":"application_launch","confidence":96,"arguments":"Steam"}"#,
                "Open Steam for me.",
                OperationId::ApplicationLaunch,
            ),
            (
                r#"{"operation":"game_status","confidence":96,"arguments":"Skyrim"}"#,
                "Is Skyrim installed?",
                OperationId::GameStatus,
            ),
            (
                r#"{"operation":"game_launch","confidence":96,"arguments":"Skyrim"}"#,
                "Launch Skyrim.",
                OperationId::GameLaunch,
            ),
        ] {
            let provider = MockAIProvider::new(response);
            let candidate = classify_registered_intent(&provider, prompt)
                .unwrap()
                .unwrap();
            assert_eq!(candidate.operation, operation);
            assert!(candidate.arguments.is_some());
        }
    }

    #[test]
    fn consumer_target_must_be_grounded_in_original_human_prompt() {
        for response in [
            r#"{"operation":"application_launch","confidence":100,"arguments":"/usr/bin/steam"}"#,
            r#"{"operation":"game_launch","confidence":100,"arguments":"489830"}"#,
            r#"{"operation":"game_status","confidence":100,"arguments":"Fallout 4"}"#,
        ] {
            let provider = MockAIProvider::new(response);
            assert_eq!(
                classify_registered_intent(&provider, "Launch Skyrim").unwrap(),
                None
            );
        }
    }

    #[test]
    fn parameterless_consumer_operations_reject_model_arguments() {
        for response in [
            r#"{"operation":"steam_status","confidence":95,"arguments":"Steam"}"#,
            r#"{"operation":"steam_libraries","confidence":95,"arguments":"/home/user/.steam"}"#,
        ] {
            let provider = MockAIProvider::new(response);
            assert_eq!(
                classify_registered_intent(&provider, "show steam status").unwrap(),
                None
            );
        }
    }

    #[test]
    fn required_consumer_targets_reject_null_arguments() {
        for operation in [
            "application_status",
            "application_launch",
            "game_status",
            "game_launch",
        ] {
            let response =
                format!("{{\"operation\":\"{operation}\",\"confidence\":95,\"arguments\":null}}");
            let provider = MockAIProvider::new(response);
            assert_eq!(
                classify_registered_intent(&provider, "Steam Skyrim").unwrap(),
                None
            );
        }
    }

    #[test]
    fn grounded_mutation_arguments_are_copied_but_not_interpreted_as_authority() {
        let provider = MockAIProvider::new(
            r#"{"operation":"project_memory_forget","confidence":96,"arguments":" memory-000001 "}"#,
        );
        let candidate = classify_registered_intent(&provider, "forget memory-000001")
            .unwrap()
            .unwrap();
        assert_eq!(candidate.operation, OperationId::ProjectMemoryForget);
        assert_eq!(candidate.arguments.as_deref(), Some("memory-000001"));
    }

    #[test]
    fn invented_mutation_arguments_are_removed_before_policy() {
        let provider = MockAIProvider::new(
            r#"{"operation":"project_memory_forget","confidence":96,"arguments":"memory-999999"}"#,
        );
        let candidate = classify_registered_intent(&provider, "forget memory-000001")
            .unwrap()
            .unwrap();
        assert_eq!(candidate.operation, OperationId::ProjectMemoryForget);
        assert_eq!(candidate.arguments, None);
    }

    #[test]
    fn ungrounded_parameterless_read_arguments_discard_the_classification() {
        let provider = MockAIProvider::new(
            r#"{"operation":"project_memory_show","confidence":96,"arguments":"invented"}"#,
        );
        assert_eq!(
            classify_registered_intent(&provider, "show project memory").unwrap(),
            None
        );
    }

    #[test]
    fn optional_json_fence_is_accepted_without_accepting_surrounding_prose() {
        let provider = MockAIProvider::new(
            "```json\n{\"operation\":\"system_status\",\"confidence\":88,\"arguments\":null}\n```",
        );
        assert_eq!(
            classify_registered_intent(&provider, "show status")
                .unwrap()
                .unwrap()
                .operation,
            OperationId::SystemStatus
        );
        let prose = MockAIProvider::new(
            "Here is the result: {\"operation\":\"system_status\",\"confidence\":88,\"arguments\":null}",
        );
        assert_eq!(
            classify_registered_intent(&prose, "show status").unwrap(),
            None
        );
    }

    #[test]
    fn malformed_incomplete_unknown_or_out_of_range_results_are_discarded() {
        for response in [
            "not json",
            r#"{"operation":"invented_operation","confidence":100,"arguments":null}"#,
            r#"{"operation":"system_status","confidence":101,"arguments":null}"#,
            r#"{"operation":"system_status","confidence":-1,"arguments":null}"#,
            r#"{"operation":"system_status","arguments":null}"#,
            r#"{"operation":"system_status","confidence":90}"#,
            r#"{"confidence":90,"arguments":null}"#,
            r#"{"operation":1,"confidence":90,"arguments":null}"#,
            r#"{"operation":"system_status","confidence":90,"arguments":false}"#,
            r#"{"operation":null,"confidence":0,"arguments":null}"#,
            r#"{"operation":"system_status","confidence":100,"arguments":null,"execute":true}"#,
            r#"{"operation":"system_status","confidence":100,"arguments":null,"safety":"read_only"}"#,
        ] {
            let provider = MockAIProvider::new(response);
            assert_eq!(
                classify_registered_intent(&provider, "anything").unwrap(),
                None
            );
        }
    }

    #[test]
    fn multiline_or_control_arguments_are_rejected() {
        let provider = MockAIProvider::new(
            r#"{"operation":"project_set","confidence":95,"arguments":"first\nsecond"}"#,
        );
        assert_eq!(
            classify_registered_intent(&provider, "set project").unwrap(),
            None
        );
    }

    #[test]
    fn oversized_prompts_skip_classification_without_provider_access() {
        let provider = CapturingProvider::new(
            r#"{"operation":"system_status","confidence":95,"arguments":null}"#,
            false,
        );
        let prompt = "x".repeat(8_193);
        assert_eq!(
            classify_registered_intent(&provider, &prompt).unwrap(),
            None
        );
        assert!(provider.messages.lock().unwrap().is_empty());
    }

    #[test]
    fn readiness_is_checked_before_starting_classification() {
        let provider = CapturingProvider::new("{}", false);
        let error = classify_registered_intent(&provider, "show status").unwrap_err();
        assert!(matches!(error, RuntimeError::ResourceUnavailable(_)));
        assert!(provider.messages.lock().unwrap().is_empty());
    }

    #[test]
    fn classifier_prompt_lists_closed_registry_and_denies_execution_material() {
        let provider = CapturingProvider::new(
            r#"{"operation":null,"confidence":0,"arguments":null}"#,
            true,
        );
        assert_eq!(
            classify_registered_intent(&provider, "hello").unwrap(),
            None
        );
        let messages = provider.messages.lock().unwrap();
        assert_eq!(messages.len(), 2);
        let system = &messages[0].content;
        assert!(system.contains("classification only"));
        assert!(system.contains("never execute an operation"));
        assert!(system.contains("Copy arguments verbatim"));
        assert!(system.contains("For operations with no parameters, arguments must be null"));
        assert!(system.contains("Use only the exact registered operation ID"));
        assert!(!system.contains("resources.proposal.show"));
        assert!(system.contains("hardware_show is machine facts; capability_show is derived hardware capability classifications"));
        assert!(system.contains("Never provide executable paths"));
        assert!(system.contains("Never provide AppIDs"));
        for operation in REGISTERED_OPERATIONS {
            assert!(system.contains(operation.id.as_str()));
        }
        assert_eq!(messages[1].content, "hello");
    }

    struct CapturingProvider {
        response: String,
        available: bool,
        messages: Mutex<Vec<ChatMessage>>,
    }

    impl CapturingProvider {
        fn new(response: impl Into<String>, available: bool) -> Self {
            Self {
                response: response.into(),
                available,
                messages: Mutex::new(Vec::new()),
            }
        }
    }

    impl AIProvider for CapturingProvider {
        fn generate(&self, _prompt: &str) -> Result<String, RuntimeError> {
            Ok(self.response.clone())
        }
        fn model_name(&self) -> &str {
            "capturing-provider"
        }
        fn health_check(&self) -> bool {
            self.available
        }
        fn stream_chat(
            &self,
            messages: &[ChatMessage],
            on_chunk: &mut dyn FnMut(&str),
        ) -> Result<String, RuntimeError> {
            *self.messages.lock().unwrap() = messages.to_vec();
            on_chunk(&self.response);
            Ok(self.response.clone())
        }
    }
}
