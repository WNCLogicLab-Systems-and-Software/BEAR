#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use crate::ai::chat::ChatMessage;
    use crate::ai::context::AIContext;
    use crate::ai::provider::AIProvider;
    use crate::ai::request::AIRequest;
    use crate::ai::service::AIService;
    use crate::ai::session::{AIMessage, AISession, AssistantMessage, UserMessage};
    use crate::runtime::error::RuntimeError;
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;

    #[test]
    fn session_history_converts_to_chat_messages_in_order() {
        let mut session = AISession::new("session-1", AIContext::new());
        session.add_message(AIMessage::User(UserMessage::new("first")));
        session.add_message(AIMessage::Assistant(AssistantMessage::new("reply")));

        assert_eq!(
            session.chat_history(),
            vec![ChatMessage::user("first"), ChatMessage::assistant("reply"),]
        );
        assert_eq!(session.completed_turn_counts(), (1, 1));
    }

    #[test]
    fn successful_turn_commits_user_and_assistant_messages() {
        let provider = RecordingProvider::new(false);
        let calls = provider.calls.clone();
        let mut service = AIService::new(Arc::new(provider));
        let mut chunks = Vec::new();

        let response = service
            .stream_conversation_turn(AIRequest::new("req-1", "hello"), None, &mut |chunk| {
                chunks.push(chunk.to_string())
            })
            .unwrap();

        assert_eq!(response.content, "streamed response");
        assert_eq!(chunks, vec!["streamed ", "response"]);
        assert_eq!(service.conversation_status().user_turns, 1);
        assert_eq!(service.conversation_status().assistant_turns, 1);
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn failed_turn_does_not_change_conversation_history() {
        let mut service = AIService::new(Arc::new(RecordingProvider::new(true)));

        let error = service
            .stream_conversation_turn(AIRequest::new("req-2", "fail"), None, &mut |_| {})
            .unwrap_err();

        assert!(matches!(error, RuntimeError::IOError(_)));
        assert_eq!(service.conversation_status().user_turns, 0);
        assert_eq!(service.conversation_status().assistant_turns, 0);
    }

    #[test]
    fn runtime_observation_is_transient_but_prior_turns_are_preserved() {
        let provider = RecordingProvider::new(false);
        let calls = provider.calls.clone();
        let mut service = AIService::new(Arc::new(provider));

        service
            .stream_conversation_turn(
                AIRequest::new("req-3", "is it healthy?"),
                Some("approved runtime observation".to_string()),
                &mut |_| {},
            )
            .unwrap();
        service
            .stream_conversation_turn(
                AIRequest::new("req-4", "what did I ask?"),
                None,
                &mut |_| {},
            )
            .unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(
            calls[0]
                .iter()
                .any(|message| { message.content.contains("approved runtime observation") })
        );
        assert!(
            !calls[1]
                .iter()
                .any(|message| { message.content.contains("approved runtime observation") })
        );
        assert_eq!(calls[1][0], ChatMessage::user("is it healthy?"));
        assert_eq!(calls[1][1], ChatMessage::assistant("streamed response"));
        assert_eq!(calls[1][2], ChatMessage::user("what did I ask?"));
    }

    #[test]
    fn runtime_context_is_first_before_prior_history_and_observation() {
        let provider = RecordingProvider::new(false);
        let calls = provider.calls.clone();
        let mut service = AIService::new(Arc::new(provider));

        service
            .stream_conversation_turn(
                AIRequest::new("req-context-1", "first question"),
                None,
                &mut |_| {},
            )
            .unwrap();
        service
            .stream_conversation_turn_with_context(
                AIRequest::new("req-context-2", "follow up"),
                Some("IDENTITY\n- System: B.E.A.R. / WorkbenchOS".to_string()),
                Some("approved runtime observation".to_string()),
                &mut |_| {},
            )
            .unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[1],
            vec![
                ChatMessage::system("IDENTITY\n- System: B.E.A.R. / WorkbenchOS"),
                ChatMessage::user("first question"),
                ChatMessage::assistant("streamed response"),
                ChatMessage::system("approved runtime observation"),
                ChatMessage::user("follow up"),
            ]
        );
    }

    #[test]
    fn conversation_reset_creates_new_empty_session() {
        let mut service = AIService::new(Arc::new(RecordingProvider::new(false)));
        service
            .stream_conversation_turn(AIRequest::new("req-5", "remember this"), None, &mut |_| {})
            .unwrap();
        let first = service.conversation_status();

        let second = service.new_conversation();

        assert_ne!(first.session_id, second.session_id);
        assert_eq!(second.user_turns, 0);
        assert_eq!(second.assistant_turns, 0);
        assert!(second.in_memory_only);
    }

    #[test]
    fn classification_does_not_change_history() {
        let service = AIService::new(Arc::new(RecordingProvider::new(false)));

        let selected = service
            .classify_runtime_query("what system am I running?")
            .unwrap();

        assert_eq!(selected, Some(ReadOnlyRuntimeQuery::SystemStatus));
        assert_eq!(service.conversation_status().user_turns, 0);
        assert_eq!(service.conversation_status().assistant_turns, 0);
    }

    struct RecordingProvider {
        fail_stream: bool,
        calls: Arc<Mutex<Vec<Vec<ChatMessage>>>>,
    }

    impl RecordingProvider {
        fn new(fail_stream: bool) -> Self {
            Self {
                fail_stream,
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl AIProvider for RecordingProvider {
        fn generate(&self, _prompt: &str) -> Result<String, RuntimeError> {
            Ok("streamed response".to_string())
        }

        fn model_name(&self) -> &str {
            "recording-model"
        }

        fn health_check(&self) -> bool {
            true
        }

        fn select_runtime_query(
            &self,
            _prompt: &str,
        ) -> Result<Option<ReadOnlyRuntimeQuery>, RuntimeError> {
            Ok(Some(ReadOnlyRuntimeQuery::SystemStatus))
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
            on_chunk("streamed ");
            on_chunk("response");
            Ok("streamed response".to_string())
        }
    }
}
