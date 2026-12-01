#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use crate::ai::provider::{AIProvider, MockAIProvider};
    use crate::ai::request::AIRequest;
    use crate::ai::service::AIService;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::events::{EventListener, RuntimeEvent};
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;

    #[test]
    fn successful_conversation_turn_emits_exactly_one_terminal_event() {
        let listener = Arc::new(TestListener::default());
        let provider = MockAIProvider::scripted(
            Some(ReadOnlyRuntimeQuery::SystemStatus),
            vec!["healthy".to_string()],
        );
        let mut runtime = RuntimeManager::new();
        runtime.event_bus().subscribe(listener.clone());
        runtime.register(Box::new(AIService::new(Arc::new(provider))));

        runtime
            .classify_ai_runtime_query("is the system healthy?")
            .unwrap();
        runtime.execute_read_only_query(ReadOnlyRuntimeQuery::SystemStatus);
        runtime
            .stream_ai_conversation(
                AIRequest::new("events-1", "is the system healthy?"),
                None,
                &mut |_| {},
            )
            .unwrap();

        let events = listener.events.lock().unwrap();
        assert_eq!(count(&events, EventKind::Submitted), 1);
        assert_eq!(count(&events, EventKind::Received), 1);
        assert_eq!(count(&events, EventKind::Failed), 0);
    }

    #[test]
    fn failed_conversation_turn_emits_one_failure_and_no_response() {
        let listener = Arc::new(TestListener::default());
        let mut runtime = RuntimeManager::new();
        runtime.event_bus().subscribe(listener.clone());
        runtime.register(Box::new(AIService::new(Arc::new(FailingStreamProvider))));

        let error = runtime
            .stream_ai_conversation(AIRequest::new("events-2", "fail"), None, &mut |_| {})
            .unwrap_err();
        assert!(matches!(error, RuntimeError::IOError(_)));

        let events = listener.events.lock().unwrap();
        assert_eq!(count(&events, EventKind::Submitted), 1);
        assert_eq!(count(&events, EventKind::Received), 0);
        assert_eq!(count(&events, EventKind::Failed), 1);
    }

    #[derive(Default)]
    struct TestListener {
        events: Arc<Mutex<Vec<RuntimeEvent>>>,
    }

    impl EventListener for TestListener {
        fn on_event(&self, event: &RuntimeEvent) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    #[derive(Clone, Copy)]
    enum EventKind {
        Submitted,
        Received,
        Failed,
    }

    fn count(events: &[RuntimeEvent], kind: EventKind) -> usize {
        events
            .iter()
            .filter(|event| match kind {
                EventKind::Submitted => {
                    matches!(event, RuntimeEvent::AIRequestSubmitted { .. })
                }
                EventKind::Received => {
                    matches!(event, RuntimeEvent::AIResponseReceived { .. })
                }
                EventKind::Failed => matches!(event, RuntimeEvent::AIRequestFailed { .. }),
            })
            .count()
    }

    struct FailingStreamProvider;

    impl AIProvider for FailingStreamProvider {
        fn generate(&self, _prompt: &str) -> Result<String, RuntimeError> {
            Err(RuntimeError::IOError("scripted stream failure".to_string()))
        }

        fn model_name(&self) -> &str {
            "failing-stream-model"
        }

        fn health_check(&self) -> bool {
            true
        }

        fn stream_chat(
            &self,
            _messages: &[crate::ai::chat::ChatMessage],
            _on_chunk: &mut dyn FnMut(&str),
        ) -> Result<String, RuntimeError> {
            Err(RuntimeError::IOError("scripted stream failure".to_string()))
        }
    }
}
