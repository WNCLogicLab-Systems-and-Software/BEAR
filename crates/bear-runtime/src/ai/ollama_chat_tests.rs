#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use serde_json::Value;

    use crate::ai::chat::ChatMessage;
    use crate::ai::provider::{AIProvider, OllamaProvider};
    use crate::runtime::error::RuntimeError;
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;

    #[test]
    fn ollama_chat_classification_selects_only_approved_query() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            r#"{"message":{"role":"assistant","content":"{\"command\":\"system.status\"}"},"done":true}"#,
        )]);
        let provider = provider_for(&server, Duration::from_secs(1));

        let selected = provider
            .select_runtime_query("what system am I running?")
            .unwrap();

        assert_eq!(selected, Some(ReadOnlyRuntimeQuery::SystemStatus));
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("POST /api/chat HTTP/1.1"));
        let json: Value = serde_json::from_str(request_body(&requests[0])).unwrap();
        assert_eq!(json["stream"], false);
        assert_eq!(json["format"], "json");
        let system_prompt = json["messages"][0]["content"].as_str().unwrap();
        for query in ReadOnlyRuntimeQuery::ALL {
            assert!(system_prompt.contains(query.command()));
        }
    }

    #[test]
    fn ollama_chat_classification_falls_back_for_null_malformed_or_unapproved_output() {
        let responses = vec![
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"{\"command\":null}"},"done":true}"#,
            ),
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"not json"},"done":true}"#,
            ),
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"{\"command\":\"terminal.execute\"}"},"done":true}"#,
            ),
        ];
        let server = TestHttpServer::spawn(responses);
        let provider = provider_for(&server, Duration::from_secs(1));

        assert_eq!(provider.select_runtime_query("hello").unwrap(), None);
        assert_eq!(provider.select_runtime_query("hello").unwrap(), None);
        assert_eq!(provider.select_runtime_query("hello").unwrap(), None);
    }

    #[test]
    fn ollama_chat_streams_chunks_and_sends_prior_history() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(concat!(
            "{\"message\":{\"role\":\"assistant\",\"content\":\"Hello \"},\"done\":false}\n",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"Tester\"},\"done\":false}\n",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true}\n"
        ))]);
        let provider = provider_for(&server, Duration::from_secs(1));
        let messages = vec![
            ChatMessage::system("system context"),
            ChatMessage::user("first question"),
            ChatMessage::assistant("first answer"),
            ChatMessage::user("follow up"),
        ];
        let mut chunks = Vec::new();

        let response = provider
            .stream_chat(&messages, &mut |chunk| chunks.push(chunk.to_string()))
            .unwrap();

        assert_eq!(chunks, vec!["Hello ", "Tester"]);
        assert_eq!(response, "Hello Tester");
        let requests = server.requests();
        assert!(requests[0].starts_with("POST /api/chat HTTP/1.1"));
        let json: Value = serde_json::from_str(request_body(&requests[0])).unwrap();
        assert_eq!(json["stream"], true);
        assert!(json.get("format").is_none());
        assert_eq!(json["messages"][0]["role"], "system");
        assert_eq!(json["messages"][1]["content"], "first question");
        assert_eq!(json["messages"][2]["role"], "assistant");
        assert_eq!(json["messages"][3]["content"], "follow up");
    }

    #[test]
    fn ollama_chat_distinguishes_malformed_incomplete_and_completed_empty_streams() {
        let responses = vec![
            TestHttpResponse::ok("not-json\n"),
            TestHttpResponse::ok(
                "{\"message\":{\"role\":\"assistant\",\"content\":\"partial\"},\"done\":false}\n",
            ),
            TestHttpResponse::ok(
                "{\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true}\n",
            ),
        ];
        let server = TestHttpServer::spawn(responses);
        let provider = provider_for(&server, Duration::from_secs(1));

        let malformed = provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |_| {})
            .unwrap_err();
        assert!(matches!(malformed, RuntimeError::IOError(_)));
        assert!(malformed.to_string().contains("invalid Ollama chat stream"));

        let incomplete = provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |_| {})
            .unwrap_err();
        assert!(matches!(incomplete, RuntimeError::IOError(_)));
        assert!(incomplete.to_string().contains("done"));

        let completed_empty = provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |_| {})
            .unwrap_err();
        assert!(matches!(
            completed_empty,
            RuntimeError::ProviderCompletedWithoutContent(_)
        ));
        assert!(
            completed_empty
                .to_string()
                .contains("completed without visible assistant content")
        );
    }

    #[test]
    fn ollama_chat_reports_http_and_timeout_failures() {
        let http_server = TestHttpServer::spawn(vec![TestHttpResponse::new(
            "500 Internal Server Error",
            r#"{"error":"chat failed"}"#,
            Duration::ZERO,
        )]);
        let provider = provider_for(&http_server, Duration::from_secs(1));
        let error = provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |_| {})
            .unwrap_err();
        assert!(matches!(error, RuntimeError::IOError(_)));
        assert!(error.to_string().contains("chat failed"));

        let timeout_server = TestHttpServer::spawn(vec![TestHttpResponse::new(
            "200 OK",
            "{\"message\":{\"role\":\"assistant\",\"content\":\"late\"},\"done\":true}\n",
            Duration::from_millis(150),
        )]);
        let provider = provider_for(&timeout_server, Duration::from_millis(20));
        let error = provider
            .stream_chat(&[ChatMessage::user("hello")], &mut |_| {})
            .unwrap_err();
        assert!(matches!(error, RuntimeError::ResourceUnavailable(_)));
        assert!(error.to_string().contains("timed out"));
    }

    fn provider_for(server: &TestHttpServer, timeout: Duration) -> OllamaProvider {
        OllamaProvider::with_endpoint("qwen2.5-coder:3b", server.base_url(), timeout).unwrap()
    }

    struct TestHttpResponse {
        status: &'static str,
        body: &'static str,
        delay: Duration,
    }

    impl TestHttpResponse {
        fn ok(body: &'static str) -> Self {
            Self::new("200 OK", body, Duration::ZERO)
        }

        fn new(status: &'static str, body: &'static str, delay: Duration) -> Self {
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
