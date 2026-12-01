#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use serde_json::Value;

    use crate::ai::intent_classifier::classify_registered_intent;
    use crate::ai::provider::OllamaProvider;
    use crate::runtime::intent_resolution::ResolutionSource;
    use crate::runtime::operation_registry::{OperationId, REGISTERED_OPERATIONS};

    #[test]
    fn ollama_classifier_checks_readiness_then_uses_structured_json_chat() {
        let server = TestHttpServer::spawn(vec![
            TestHttpResponse::ok(
                r#"{"models":[{"name":"qwen2.5-coder:3b","model":"qwen2.5-coder:3b"}]}"#,
            ),
            TestHttpResponse::ok(concat!(
                "{\"message\":{\"role\":\"assistant\",\"content\":\"{\\\"operation\\\":\\\"system_status\\\",\\\"confidence\\\":95,\\\"arguments\\\":null}\"},\"done\":true}\n"
            )),
        ]);
        let provider = OllamaProvider::with_endpoint(
            "qwen2.5-coder:3b",
            server.base_url(),
            Duration::from_secs(1),
        )
        .unwrap();

        let candidate = classify_registered_intent(&provider, "show system status")
            .unwrap()
            .unwrap();

        assert_eq!(candidate.operation, OperationId::SystemStatus);
        assert_eq!(candidate.confidence, 95);
        assert_eq!(candidate.source, ResolutionSource::AiClassifier);
        assert_eq!(candidate.arguments, None);

        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("GET /api/tags HTTP/1.1"));
        assert!(requests[1].starts_with("POST /api/chat HTTP/1.1"));

        let json: Value = serde_json::from_str(request_body(&requests[1])).unwrap();
        assert_eq!(json["stream"], false);
        assert_eq!(json["format"], "json");
        assert_eq!(json["messages"][0]["role"], "system");
        assert_eq!(json["messages"][1]["role"], "user");
        assert_eq!(json["messages"][1]["content"], "show system status");

        let system_prompt = json["messages"][0]["content"].as_str().unwrap();
        assert!(system_prompt.contains("classification only"));
        assert!(system_prompt.contains("never execute an operation"));
        for operation in REGISTERED_OPERATIONS {
            assert!(
                system_prompt.contains(operation.id.as_str()),
                "missing operation ID {}",
                operation.id.as_str()
            );
        }
    }

    struct TestHttpResponse {
        status: &'static str,
        body: &'static str,
    }

    impl TestHttpResponse {
        fn ok(body: &'static str) -> Self {
            Self {
                status: "200 OK",
                body,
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
