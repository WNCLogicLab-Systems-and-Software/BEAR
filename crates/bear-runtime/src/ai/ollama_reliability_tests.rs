#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use serde_json::Value;

    use crate::ai::chat::{ChatMessage, ChatRole};
    use crate::ai::provider::{AIProvider, OllamaProvider};
    use crate::ai::request::AIRequest;
    use crate::ai::service::AIService;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::event_bus::EventBus;
    use crate::runtime::events::{EventListener, RuntimeEvent};

    const QWEN_35_MODEL: &str = "qwen3.5:9b-q4_K_M";
    const HIDDEN_REASONING: &str = "PRIVATE-THINKING-MUST-NEVER-SURFACE";

    #[test]
    fn qwen35_chat_request_disables_thinking_at_top_level() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            "{\"message\":{\"role\":\"assistant\",\"content\":\"visible\"},\"done\":true}\n",
        )]);
        let provider = qwen_provider_for(&server, Duration::from_secs(1));

        assert_eq!(
            provider
                .stream_chat(&[ChatMessage::user("hello")], &mut |_| {})
                .unwrap(),
            "visible"
        );

        let request = server.requests().remove(0);
        let json: Value = serde_json::from_str(request_body(&request)).unwrap();
        assert_eq!(json["think"], false);
        assert!(
            json.get("options")
                .and_then(|value| value.get("think"))
                .is_none()
        );
    }

    #[test]
    fn qwen35_generate_request_disables_thinking_at_top_level() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            r#"{"model":"qwen3.5:9b-q4_K_M","response":"visible","done":true}"#,
        )]);
        let provider = qwen_provider_for(&server, Duration::from_secs(1));

        assert_eq!(provider.generate("hello").unwrap(), "visible");

        let request = server.requests().remove(0);
        let json: Value = serde_json::from_str(request_body(&request)).unwrap();
        assert_eq!(json["think"], false);
        assert!(
            json.get("options")
                .and_then(|value| value.get("think"))
                .is_none()
        );
    }

    #[test]
    fn qwen35_structured_preflight_keeps_format_and_disables_thinking() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            r#"{"message":{"role":"assistant","content":"{\"command\":\"system.status\"}"},"done":true}"#,
        )]);
        let provider = qwen_provider_for(&server, Duration::from_secs(1));

        let result = provider.preflight("what system am I running?").unwrap();
        assert!(result.query.is_some());

        let request = server.requests().remove(0);
        let json: Value = serde_json::from_str(request_body(&request)).unwrap();
        assert_eq!(json["stream"], false);
        assert_eq!(json["format"], "json");
        assert_eq!(json["think"], false);
        assert!(
            json.get("options")
                .and_then(|value| value.get("think"))
                .is_none()
        );
    }

    #[test]
    fn non_qwen35_profile_leaves_thinking_at_provider_default() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            "{\"message\":{\"role\":\"assistant\",\"content\":\"visible\"},\"done\":true}\n",
        )]);
        let provider = OllamaProvider::with_endpoint(
            "qwen2.5-coder:3b",
            server.base_url(),
            Duration::from_secs(1),
        )
        .unwrap();

        provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |_| {})
            .unwrap();

        let request = server.requests().remove(0);
        let json: Value = serde_json::from_str(request_body(&request)).unwrap();
        assert!(json.get("think").is_none());
    }

    #[test]
    fn thinking_only_done_completion_has_safe_diagnostics_and_distinct_error() {
        let body = format!(
            "{{\"message\":{{\"role\":\"assistant\",\"content\":\"\",\"thinking\":{}}},\"done\":true,\"done_reason\":\"length\",\"prompt_eval_count\":3900,\"eval_count\":196}}\n",
            serde_json::to_string(HIDDEN_REASONING).unwrap()
        );
        let server = TestHttpServer::spawn(vec![TestHttpResponse::owned_ok(body)]);
        let provider = qwen_provider_for(&server, Duration::from_secs(1));
        let mut chunks = Vec::new();

        let error = provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |chunk| {
                chunks.push(chunk.to_string())
            })
            .unwrap_err();

        assert!(matches!(
            error,
            RuntimeError::ProviderCompletedWithoutContent(_)
        ));
        assert!(chunks.is_empty());
        let rendered = error.to_string();
        assert!(rendered.contains("completed without visible assistant content"));
        assert!(rendered.contains("done_reason=length"));
        assert!(rendered.contains("prompt_eval_count=3900"));
        assert!(rendered.contains("eval_count=196"));
        assert!(rendered.contains(&format!("thinking_bytes={}", HIDDEN_REASONING.len())));
        assert!(!rendered.contains(HIDDEN_REASONING));

        let diagnostics = provider.last_completion_diagnostics().unwrap();
        assert_eq!(diagnostics.done_reason.as_deref(), Some("length"));
        assert_eq!(diagnostics.prompt_eval_count, Some(3900));
        assert_eq!(diagnostics.eval_count, Some(196));
        assert_eq!(diagnostics.thinking_bytes, HIDDEN_REASONING.len());
        assert!(!format!("{diagnostics:?}").contains(HIDDEN_REASONING));
    }

    #[test]
    fn visible_content_with_done_reason_length_is_rejected() {
        let body = concat!(
            "{\"message\":{\"role\":\"assistant\",\"content\":\"partial visible answer\",\"thinking\":\"\"},\"done\":false}\n",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"\",\"thinking\":\"\"},\"done\":true,\"done_reason\":\"length\",\"prompt_eval_count\":3900,\"eval_count\":32}\n"
        );
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(body)]);
        let provider = qwen_provider_for(&server, Duration::from_secs(1));

        let error = provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |_| {})
            .expect_err(
                "length-limited visible content must not be accepted as a complete response",
            );

        let rendered = error.to_string();
        assert!(rendered.contains("done_reason=length"));
        assert!(rendered.contains("prompt_eval_count=3900"));
        assert!(rendered.contains("eval_count=32"));

        let diagnostics = provider.last_completion_diagnostics().unwrap();
        assert_eq!(diagnostics.done_reason.as_deref(), Some("length"));
        assert_eq!(diagnostics.prompt_eval_count, Some(3900));
        assert_eq!(diagnostics.eval_count, Some(32));
    }

    #[test]
    fn thinking_before_visible_content_is_never_streamed_or_returned() {
        let body = format!(
            concat!(
                "{{\"message\":{{\"role\":\"assistant\",\"content\":\"\",\"thinking\":{}}},\"done\":false}}\n",
                "{{\"message\":{{\"role\":\"assistant\",\"content\":\"Visible answer\",\"thinking\":\"\"}},\"done\":true,\"done_reason\":\"stop\",\"prompt_eval_count\":120,\"eval_count\":12}}\n"
            ),
            serde_json::to_string(HIDDEN_REASONING).unwrap()
        );
        let server = TestHttpServer::spawn(vec![TestHttpResponse::owned_ok(body)]);
        let provider = qwen_provider_for(&server, Duration::from_secs(1));
        let mut chunks = Vec::new();

        let response = provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |chunk| {
                chunks.push(chunk.to_string())
            })
            .unwrap();

        assert_eq!(chunks, vec!["Visible answer"]);
        assert_eq!(response, "Visible answer");
        assert!(!response.contains(HIDDEN_REASONING));
        assert!(chunks.iter().all(|chunk| !chunk.contains(HIDDEN_REASONING)));
        let diagnostics = provider.last_completion_diagnostics().unwrap();
        assert_eq!(diagnostics.thinking_bytes, HIDDEN_REASONING.len());
        assert_eq!(diagnostics.done_reason.as_deref(), Some("stop"));
    }

    #[test]
    fn thinking_only_failure_never_commits_history_or_failure_event_text() {
        let stream = format!(
            "{{\"message\":{{\"role\":\"assistant\",\"content\":\"\",\"thinking\":{}}},\"done\":true,\"done_reason\":\"length\",\"prompt_eval_count\":4000,\"eval_count\":96}}\n",
            serde_json::to_string(HIDDEN_REASONING).unwrap()
        );
        let server = TestHttpServer::spawn(vec![
            TestHttpResponse::ok(
                r#"{"models":[{"name":"qwen3.5:9b-q4_K_M","model":"qwen3.5:9b-q4_K_M"}]}"#,
            ),
            TestHttpResponse::owned_ok(stream),
        ]);
        let provider = qwen_provider_for(&server, Duration::from_secs(1));
        let event_bus = Arc::new(EventBus::new());
        let listener = Arc::new(RecordingListener::default());
        event_bus.subscribe(listener.clone());
        let mut service = AIService::new(Arc::new(provider));
        service.set_event_bus(event_bus);

        let error = service
            .stream_conversation_turn(
                AIRequest::new("thinking-failure", "do not commit this"),
                None,
                &mut |_| {},
            )
            .unwrap_err();

        assert!(matches!(
            error,
            RuntimeError::ProviderCompletedWithoutContent(_)
        ));
        let checkpoint = service.conversation_checkpoint();
        assert!(checkpoint.history.is_empty());
        assert_eq!(service.conversation_status().user_turns, 0);
        assert_eq!(service.conversation_status().assistant_turns, 0);

        let events = listener.events.lock().unwrap();
        let failure_text = events
            .iter()
            .find_map(|event| match event {
                RuntimeEvent::AIRequestFailed { error, .. } => Some(error.as_str()),
                _ => None,
            })
            .unwrap();
        assert!(!failure_text.contains(HIDDEN_REASONING));
        assert!(failure_text.contains("thinking_bytes="));
        assert!(
            events
                .iter()
                .all(|event| !format!("{event:?}").contains(HIDDEN_REASONING))
        );
    }

    #[test]
    fn visible_length_failure_never_commits_history_or_failure_event_text() {
        let stream = concat!(
            "{\"message\":{\"role\":\"assistant\",\"content\":\"partial visible answer\",\"thinking\":\"\"},\"done\":false}\n",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"\",\"thinking\":\"\"},\"done\":true,\"done_reason\":\"length\",\"prompt_eval_count\":3900,\"eval_count\":32}\n"
        );

        let server = TestHttpServer::spawn(vec![
            TestHttpResponse::ok(
                r#"{"models":[{"name":"qwen3.5:9b-q4_K_M","model":"qwen3.5:9b-q4_K_M"}]}"#,
            ),
            TestHttpResponse::ok(stream),
        ]);

        let provider = qwen_provider_for(&server, Duration::from_secs(1));
        let event_bus = Arc::new(EventBus::new());
        let listener = Arc::new(RecordingListener::default());
        event_bus.subscribe(listener.clone());

        let mut service = AIService::new(Arc::new(provider));
        service.set_event_bus(event_bus);

        let error = service
            .stream_conversation_turn(
                AIRequest::new(
                    "visible-length-failure",
                    "this failed turn must not enter history",
                ),
                None,
                &mut |_| {},
            )
            .unwrap_err();

        assert!(matches!(
            error,
            RuntimeError::ProviderCompletedWithoutContent(_)
        ));

        let rendered = error.to_string();
        assert!(rendered.contains("completion was truncated"));
        assert!(rendered.contains("done_reason=length"));
        assert!(rendered.contains("prompt_eval_count=3900"));
        assert!(rendered.contains("eval_count=32"));
        assert!(!rendered.contains("partial visible answer"));

        let checkpoint = service.conversation_checkpoint();
        assert!(checkpoint.history.is_empty());
        assert_eq!(service.conversation_status().user_turns, 0);
        assert_eq!(service.conversation_status().assistant_turns, 0);

        let events = listener.events.lock().unwrap();

        let failure_text = events
            .iter()
            .find_map(|event| match event {
                RuntimeEvent::AIRequestFailed { error, .. } => Some(error.as_str()),
                _ => None,
            })
            .expect("failed truncated completion should publish AIRequestFailed");

        assert!(failure_text.contains("completion was truncated"));
        assert!(failure_text.contains("done_reason=length"));
        assert!(!failure_text.contains("partial visible answer"));

        assert!(
            events
                .iter()
                .all(|event| !format!("{event:?}").contains("partial visible answer"))
        );
    }

    #[test]
    fn provider_history_view_keeps_newest_complete_pairs_and_full_session_history() {
        let provider = RecordingProvider::default();
        let calls = provider.calls.clone();
        let mut service = AIService::new(Arc::new(provider));

        for turn in 1..=7 {
            service
                .stream_conversation_turn(
                    AIRequest::new(format!("req-{turn}"), format!("turn-{turn}")),
                    None,
                    &mut |_| {},
                )
                .unwrap();
        }
        service
            .stream_conversation_turn_with_context(
                AIRequest::new("req-8", "turn-8"),
                Some("runtime context stays first".to_string()),
                None,
                &mut |_| {},
            )
            .unwrap();

        let checkpoint = service.conversation_checkpoint();
        assert_eq!(checkpoint.completed_turn_counts(), (8, 8));
        assert_eq!(checkpoint.history.len(), 16);

        let calls = calls.lock().unwrap();
        let final_call = &calls[7];
        assert_eq!(
            final_call.first(),
            Some(&ChatMessage::system("runtime context stays first"))
        );
        assert_eq!(final_call.last(), Some(&ChatMessage::user("turn-8")));
        let prior = &final_call[1..final_call.len() - 1];
        assert_eq!(prior.len(), 12);
        assert_eq!(prior.first(), Some(&ChatMessage::user("turn-2")));
        assert_eq!(
            prior.last(),
            Some(&ChatMessage::assistant("recorded response"))
        );
        assert_complete_pairs(prior);
    }

    #[test]
    fn provider_history_view_enforces_byte_budget_without_deleting_session_history() {
        let provider = RecordingProvider::default();
        let calls = provider.calls.clone();
        let mut service = AIService::new(Arc::new(provider));

        for turn in 1..=5 {
            let prompt = format!("large-{turn}-{}", "x".repeat(2_000));
            service
                .stream_conversation_turn(
                    AIRequest::new(format!("large-{turn}"), prompt),
                    None,
                    &mut |_| {},
                )
                .unwrap();
        }
        service
            .stream_conversation_turn(
                AIRequest::new("large-6", "current turn survives history bounding"),
                None,
                &mut |_| {},
            )
            .unwrap();

        let checkpoint = service.conversation_checkpoint();
        assert_eq!(checkpoint.completed_turn_counts(), (6, 6));
        assert_eq!(checkpoint.history.len(), 12);

        let calls = calls.lock().unwrap();
        let final_call = &calls[5];
        assert_eq!(
            final_call.last(),
            Some(&ChatMessage::user("current turn survives history bounding"))
        );
        let prior = &final_call[..final_call.len() - 1];
        assert!(prior.len() <= 12);
        assert_complete_pairs(prior);
        let history_bytes: usize = prior.iter().map(|message| message.content.len()).sum();
        assert!(history_bytes <= 6_144, "history bytes were {history_bytes}");
        assert!(
            prior
                .iter()
                .any(|message| message.content.starts_with("large-5-"))
        );
        assert!(
            !prior
                .iter()
                .any(|message| message.content.starts_with("large-1-"))
        );
    }

    fn assert_complete_pairs(messages: &[ChatMessage]) {
        assert_eq!(messages.len() % 2, 0);
        for pair in messages.chunks_exact(2) {
            assert_eq!(pair[0].role, ChatRole::User);
            assert_eq!(pair[1].role, ChatRole::Assistant);
        }
    }

    fn qwen_provider_for(server: &TestHttpServer, timeout: Duration) -> OllamaProvider {
        OllamaProvider::with_endpoint(QWEN_35_MODEL, server.base_url(), timeout).unwrap()
    }

    #[derive(Default)]
    struct RecordingProvider {
        calls: Arc<Mutex<Vec<Vec<ChatMessage>>>>,
    }

    impl AIProvider for RecordingProvider {
        fn generate(&self, _prompt: &str) -> Result<String, RuntimeError> {
            Ok("recorded response".to_string())
        }

        fn model_name(&self) -> &str {
            "recording-model"
        }

        fn health_check(&self) -> bool {
            true
        }

        fn stream_chat(
            &self,
            messages: &[ChatMessage],
            on_chunk: &mut dyn FnMut(&str),
        ) -> Result<String, RuntimeError> {
            self.calls.lock().unwrap().push(messages.to_vec());
            on_chunk("recorded response");
            Ok("recorded response".to_string())
        }
    }

    #[derive(Default)]
    struct RecordingListener {
        events: Arc<Mutex<Vec<RuntimeEvent>>>,
    }

    impl EventListener for RecordingListener {
        fn on_event(&self, event: &RuntimeEvent) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    struct TestHttpResponse {
        status: &'static str,
        body: String,
        delay: Duration,
    }

    impl TestHttpResponse {
        fn ok(body: &'static str) -> Self {
            Self::new("200 OK", body.to_string(), Duration::ZERO)
        }

        fn owned_ok(body: String) -> Self {
            Self::new("200 OK", body, Duration::ZERO)
        }

        fn new(status: &'static str, body: String, delay: Duration) -> Self {
            Self {
                status,
                body,
                delay,
            }
        }
    }

    struct TestHttpServer {
        base_url: String,
        requests: Arc<Mutex<Vec<String>>>,
        handle: Option<JoinHandle<()>>,
    }

    impl TestHttpServer {
        fn spawn(responses: Vec<TestHttpResponse>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let recorded_requests = requests.clone();
            let handle = thread::spawn(move || {
                for response in responses {
                    let (mut stream, _) = listener.accept().unwrap();
                    let request = read_http_request(&mut stream);
                    recorded_requests.lock().unwrap().push(request);
                    thread::sleep(response.delay);
                    let payload = format!(
                        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response.status,
                        response.body.len(),
                        response.body
                    );
                    let _ = stream.write_all(payload.as_bytes());
                    let _ = stream.flush();
                }
            });

            Self {
                base_url: format!("http://{address}"),
                requests,
                handle: Some(handle),
            }
        }

        fn base_url(&self) -> &str {
            &self.base_url
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for TestHttpServer {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn read_http_request(stream: &mut TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 1024];

        loop {
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    bytes.extend_from_slice(&buffer[..count]);
                    if request_is_complete(&bytes) {
                        break;
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(error) => panic!("failed to read test request: {error}"),
            }
        }

        String::from_utf8(bytes).unwrap()
    }

    fn request_is_complete(bytes: &[u8]) -> bool {
        let Some(header_end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") else {
            return false;
        };
        let header_text = String::from_utf8_lossy(&bytes[..header_end]);
        let content_length = header_text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        bytes.len() >= header_end + 4 + content_length
    }

    fn request_body(request: &str) -> &str {
        request
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("")
    }
}
