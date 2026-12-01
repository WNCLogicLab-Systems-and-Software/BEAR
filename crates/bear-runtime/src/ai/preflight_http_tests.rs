#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use serde_json::Value;

    use crate::ai::provider::{AIProvider, OllamaProvider};
    use crate::runtime::plan::{PermissionLevel, PlanCandidate, PlanStep};
    use crate::runtime::project_memory::{
        MemorySource, ProjectMemoryKind, ProjectMemoryMutation, ProjectMemoryProposal,
    };
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
    use crate::runtime::workspace_context::{WorkspaceField, WorkspaceSuggestion};

    #[test]
    fn ollama_preflight_returns_query_and_validated_workspace_suggestion() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            r#"{"message":{"role":"assistant","content":"{\"command\":\"system.status\",\"suggestion\":{\"field\":\"task\",\"value\":\"Implement Phase 4.4 runtime context\"}}"},"done":true}"#,
        )]);
        let provider = provider_for(&server);

        let result = provider.preflight("continue implementing context").unwrap();

        assert_eq!(result.query, Some(ReadOnlyRuntimeQuery::SystemStatus));
        assert_eq!(
            result.suggestion,
            Some(
                WorkspaceSuggestion::new(
                    WorkspaceField::Task,
                    "Implement Phase 4.4 runtime context",
                )
                .unwrap(),
            )
        );

        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        let json: Value = serde_json::from_str(request_body(&requests[0])).unwrap();
        assert_eq!(json["stream"], false);
        assert_eq!(json["format"], "json");
        let instructions = json["messages"][0]["content"].as_str().unwrap();
        assert!(instructions.contains("suggestion"));
        assert!(instructions.contains("project"));
        assert!(instructions.contains("task"));
    }

    #[test]
    fn ollama_preflight_returns_validated_plan_candidate() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            r#"{"message":{"role":"assistant","content":"{\"command\":null,\"suggestion\":null,\"plan\":{\"goal\":\"Prepare Phase 5\",\"steps\":[{\"description\":\"Inspect the repository\",\"capability\":null,\"permission\":\"safe\"},{\"description\":\"Define project memory\",\"capability\":\"ReadWorkspace\",\"permission\":\"sensitive\"}],\"permissions\":[],\"risks\":[],\"expected_results\":[\"A reviewed memory design\"],\"rollback_notes\":[\"Discard the proposal\"]}}"},"done":true}"#,
        )]);
        let provider = provider_for(&server);

        let result = provider
            .preflight("Prepare Phase 5 by inspecting the repository and defining project memory")
            .unwrap();

        let expected = PlanCandidate::new(
            "Prepare Phase 5",
            vec![
                PlanStep::new(1, "Inspect the repository", None, PermissionLevel::Safe).unwrap(),
                PlanStep::new(
                    2,
                    "Define project memory",
                    Some("ReadWorkspace"),
                    PermissionLevel::Sensitive,
                )
                .unwrap(),
            ],
            vec![],
            vec![],
            vec!["A reviewed memory design".to_string()],
            vec!["Discard the proposal".to_string()],
        )
        .unwrap();

        assert_eq!(result.plan_candidate, Some(expected));

        let requests = server.requests();
        let json: Value = serde_json::from_str(request_body(&requests[0])).unwrap();
        let instructions = json["messages"][0]["content"].as_str().unwrap();
        assert!(instructions.contains("plan"));
        assert!(instructions.contains("non-executable"));
    }

    #[test]
    fn invalid_suggestion_is_ignored_without_losing_valid_query() {
        let responses = vec![
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"{\"command\":\"resource.status\",\"suggestion\":{\"field\":\"shell\",\"value\":\"rm -rf /\"}}"},"done":true}"#,
            ),
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"not json"},"done":true}"#,
            ),
        ];
        let server = TestHttpServer::spawn(responses);
        let provider = provider_for(&server);

        let result = provider.preflight("check resources").unwrap();
        assert_eq!(result.query, Some(ReadOnlyRuntimeQuery::ResourceStatus));
        assert_eq!(result.suggestion, None);

        assert_eq!(provider.preflight("hello").unwrap(), Default::default());
    }

    #[test]
    fn ollama_preflight_parses_all_supported_unbound_memory_kinds() {
        let responses = vec![
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"{\"command\":null,\"suggestion\":null,\"plan\":null,\"memory\":{\"kind\":\"architecture\",\"content\":\"Use central JSON storage\",\"supersedes\":null}}"},"done":true}"#,
            ),
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"{\"command\":null,\"suggestion\":null,\"plan\":null,\"memory\":{\"kind\":\"milestone\",\"content\":\"Task 5 is complete\",\"supersedes\":null}}"},"done":true}"#,
            ),
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"{\"command\":null,\"suggestion\":null,\"plan\":null,\"memory\":{\"kind\":\"blocker\",\"content\":\"The CLI is not wired\",\"supersedes\":null}}"},"done":true}"#,
            ),
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"{\"command\":null,\"suggestion\":null,\"plan\":null,\"memory\":{\"kind\":\"next-task\",\"content\":\"Implement grounded proposals\",\"supersedes\":null}}"},"done":true}"#,
            ),
        ];
        let server = TestHttpServer::spawn(responses);
        let provider = provider_for(&server);
        let cases = [
            (
                ProjectMemoryKind::ArchitectureDecision,
                "Use central JSON storage",
            ),
            (ProjectMemoryKind::CompletedMilestone, "Task 5 is complete"),
            (ProjectMemoryKind::Blocker, "The CLI is not wired"),
            (ProjectMemoryKind::NextTask, "Implement grounded proposals"),
        ];

        for (kind, content) in cases {
            assert_eq!(
                provider.preflight(content).unwrap().memory_proposal,
                Some(ProjectMemoryProposal {
                    mutation: ProjectMemoryMutation::Remember {
                        kind,
                        content: content.to_string(),
                    },
                    source: MemorySource::AiSuggestedAndApproved,
                })
            );
        }

        let requests = server.requests();
        let json: Value = serde_json::from_str(request_body(&requests[0])).unwrap();
        let instructions = json["messages"][0]["content"].as_str().unwrap();
        assert!(instructions.contains("memory"));
        assert!(instructions.contains("architecture"));
        assert!(instructions.contains("milestone"));
        assert!(instructions.contains("blocker"));
        assert!(instructions.contains("next-task"));
        assert!(instructions.to_ascii_lowercase().contains("never forget"));
    }

    #[test]
    fn ollama_preflight_maps_supersedes_to_an_unbound_supersede_proposal() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            r#"{"message":{"role":"assistant","content":"{\"command\":null,\"suggestion\":null,\"plan\":null,\"memory\":{\"kind\":\"architecture\",\"content\":\"Use SQLite storage\",\"supersedes\":\"memory-000001\"}}"},"done":true}"#,
        )]);
        let provider = provider_for(&server);

        assert_eq!(
            provider
                .preflight("Replace the old decision with Use SQLite storage")
                .unwrap()
                .memory_proposal,
            Some(ProjectMemoryProposal {
                mutation: ProjectMemoryMutation::Supersede {
                    memory_id: "memory-000001".to_string(),
                    kind: ProjectMemoryKind::ArchitectureDecision,
                    content: "Use SQLite storage".to_string(),
                },
                source: MemorySource::AiSuggestedAndApproved,
            })
        );
    }

    #[test]
    fn invalid_memory_is_ignored_without_losing_other_preflight_fields() {
        let responses = vec![
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"{\"command\":\"resource.status\",\"suggestion\":null,\"plan\":null,\"memory\":{\"kind\":\"personal-profile\",\"content\":\"Remember private details\",\"supersedes\":null}}"},"done":true}"#,
            ),
            TestHttpResponse::ok(
                r#"{"message":{"role":"assistant","content":"{\"command\":\"system.status\",\"suggestion\":null,\"plan\":null,\"memory\":\"not-an-object\"}"},"done":true}"#,
            ),
        ];
        let server = TestHttpServer::spawn(responses);
        let provider = provider_for(&server);

        let unknown_kind = provider.preflight("check resources").unwrap();
        assert_eq!(
            unknown_kind.query,
            Some(ReadOnlyRuntimeQuery::ResourceStatus)
        );
        assert_eq!(unknown_kind.memory_proposal, None);

        let malformed = provider.preflight("check system status").unwrap();
        assert_eq!(malformed.query, Some(ReadOnlyRuntimeQuery::SystemStatus));
        assert_eq!(malformed.memory_proposal, None);
    }

    #[test]
    fn ollama_preflight_can_select_statememory_evidence_from_closed_allowlist() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            r#"{"message":{"role":"assistant","content":"{\"command\":\"statememory.evidence\",\"suggestion\":null,\"plan\":null,\"memory\":null}"},"done":true}"#,
        )]);
        let provider = provider_for(&server);

        let result = provider.preflight("what does StateMemory know?").unwrap();

        assert_eq!(
            result.query,
            Some(ReadOnlyRuntimeQuery::StateMemoryEvidence)
        );

        let requests = server.requests();
        let json: Value = serde_json::from_str(request_body(&requests[0])).unwrap();

        let instructions = json["messages"][0]["content"].as_str().unwrap();

        assert!(instructions.contains("statememory.status"));
        assert!(instructions.contains("statememory.evidence"));
        assert!(instructions.contains("statememory.conflicts"));
    }

    #[test]
    fn ollama_preflight_rejects_invented_statememory_query() {
        let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
            r#"{"message":{"role":"assistant","content":"{\"command\":\"statememory.sql\",\"suggestion\":null,\"plan\":null,\"memory\":null}"},"done":true}"#,
        )]);
        let provider = provider_for(&server);

        let result = provider.preflight("query StateMemory directly").unwrap();

        assert_eq!(result.query, None);
    }

    fn provider_for(server: &TestHttpServer) -> OllamaProvider {
        OllamaProvider::with_endpoint(
            "qwen2.5-coder:3b",
            server.base_url(),
            Duration::from_secs(1),
        )
        .unwrap()
    }

    struct TestHttpResponse {
        body: &'static str,
    }

    impl TestHttpResponse {
        fn ok(body: &'static str) -> Self {
            Self { body }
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
                    recorded_requests
                        .lock()
                        .unwrap()
                        .push(read_http_request(&mut stream));
                    let payload = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response.body.len(),
                        response.body
                    );
                    stream.write_all(payload.as_bytes()).unwrap();
                    stream.flush().unwrap();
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
