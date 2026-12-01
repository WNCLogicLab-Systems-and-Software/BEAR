#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::ai::provider::MockAIProvider;
    use crate::ai::request::AIRequest;
    use crate::ai::service::AIService;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
    use crate::runtime::statememory_protocol::parse_snapshot;
    use crate::runtime::statememory_service::StateMemoryRuntimeService;

    const SNAPSHOT_VALID: &[u8] =
        include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");

    #[test]
    fn ai_runtime_context_survives_missing_optional_statememory_service() {
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(MockAIProvider::new(
            "ok",
        )))));

        let context = runtime.build_ai_runtime_context().unwrap();

        assert!(context.contains("STATEMEMORY EVIDENCE"));
        assert!(context.contains("Connection: unavailable"));
    }

    #[test]
    fn ai_runtime_context_contains_registered_statememory_health() {
        let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
        let mut statememory = StateMemoryRuntimeService::new();
        statememory.reconcile_snapshot(snapshot, 1_787_166_600);

        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(MockAIProvider::new(
            "ok",
        )))));
        runtime.register(Box::new(statememory));

        let context = runtime.build_ai_runtime_context().unwrap();

        assert!(context.contains("STATEMEMORY EVIDENCE"));
        assert!(context.contains("Connection: connected"));
        assert!(context.contains("Revision: 42"));
    }

    #[test]
    fn runtime_manager_orchestrates_read_only_conversation_turn() {
        let provider = MockAIProvider::scripted(
            Some(ReadOnlyRuntimeQuery::SystemStatus),
            vec!["healthy ".to_string(), "system".to_string()],
        );
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(provider))));

        assert_eq!(
            runtime
                .classify_ai_runtime_query("is the system healthy?")
                .unwrap(),
            Some(ReadOnlyRuntimeQuery::SystemStatus)
        );
        let observation = runtime.execute_read_only_query(ReadOnlyRuntimeQuery::SystemStatus);
        assert!(observation.contains("System status:"));

        let mut chunks = Vec::new();
        let response = runtime
            .stream_ai_conversation(
                AIRequest::new("runtime-1", "is the system healthy?"),
                Some(observation),
                &mut |chunk| chunks.push(chunk.to_string()),
            )
            .unwrap();

        assert_eq!(chunks, vec!["healthy ", "system"]);
        assert_eq!(response.content, "healthy system");
        assert_eq!(runtime.ai_model_name().unwrap(), "mock-model");
        assert_eq!(runtime.ai_conversation_status().unwrap().user_turns, 1);
    }

    #[test]
    fn runtime_manager_resets_active_conversation() {
        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(AIService::new(Arc::new(MockAIProvider::new(
            "ok",
        )))));
        runtime
            .stream_ai_conversation(
                AIRequest::new("runtime-2", "remember this"),
                None,
                &mut |_| {},
            )
            .unwrap();
        let first = runtime.ai_conversation_status().unwrap();

        let second = runtime.new_ai_conversation().unwrap();

        assert_ne!(first.session_id, second.session_id);
        assert_eq!(second.user_turns, 0);
        assert_eq!(second.assistant_turns, 0);
    }

    #[test]
    fn runtime_manager_reports_missing_ai_service_consistently() {
        let mut runtime = RuntimeManager::new();

        let classify = runtime.classify_ai_runtime_query("hello").unwrap_err();
        let stream = runtime
            .stream_ai_conversation(AIRequest::new("runtime-3", "hello"), None, &mut |_| {})
            .unwrap_err();
        let status = runtime.ai_conversation_status().unwrap_err();
        let reset = runtime.new_ai_conversation().unwrap_err();
        let model = runtime.ai_model_name().unwrap_err();

        for error in [classify, stream, status, reset, model] {
            assert!(matches!(error, RuntimeError::ResourceUnavailable(_)));
            assert!(error.to_string().contains("AI service is not registered"));
        }
    }
}
