use std::env;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde_json::Value;

use crate::ai::context::AIContext;
use crate::ai::provider::{
    AIProvider, AIProviderConfig, MockAIProvider, OllamaProvider, build_provider,
};
use crate::ai::request::AIRequest;
use crate::ai::service::AIService;
use crate::ai::session::{AIMessage, AISession, AssistantMessage, UserMessage};
use crate::cli::commands::{parse_ai_command, process_command};
use crate::runtime::error::RuntimeError;
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::{EventListener, RuntimeEvent};
use crate::runtime::health::HealthStatus;
use crate::runtime::service::RuntimeService;

#[test]
fn ai_service_starts_and_reports_healthy() {
    let mut service = AIService::new(Arc::new(MockAIProvider::new("hi")));
    service.initialize().unwrap();
    assert_eq!(service.health(), HealthStatus::Healthy);
}

#[test]
fn ai_service_can_process_requests() {
    let mut service = AIService::new(Arc::new(MockAIProvider::new("ok")));
    let request = AIRequest::new("req-1", "hello");
    let response = service.process_request(request).unwrap();
    assert_eq!(response.request_id, "req-1");
    assert!(response.content.contains("ok"));
    assert_eq!(response.model, "mock-model");
}

#[test]
fn ai_service_handles_provider_failures() {
    let mut service = AIService::new(Arc::new(FailingProvider));
    let request = AIRequest::new("req-2", "hello");
    let err = service.process_request(request).unwrap_err();
    assert!(matches!(err, RuntimeError::ResourceUnavailable(_)));
}

#[test]
fn ai_service_tracks_context() {
    let mut service = AIService::new(Arc::new(MockAIProvider::new("ok")));
    let mut context = AIContext::new();
    context.active_project = Some("WorkbenchOS".into());
    context.current_task = Some("Implement AI".into());
    service.set_context(context.clone());
    assert_eq!(
        service.context().active_project.as_deref(),
        Some("WorkbenchOS")
    );
    assert_eq!(
        service.context().current_task.as_deref(),
        Some("Implement AI")
    );
}

#[test]
fn ai_service_emits_events() {
    let event_bus = Arc::new(EventBus::new());
    let listener = Arc::new(TestListener::default());
    event_bus.subscribe(listener.clone());

    let mut service = AIService::with_event_bus(event_bus.clone());
    service.start().unwrap();
    service.publish_event(RuntimeEvent::ServiceStarted { name: "AI".into() });

    let events = listener.events.lock().unwrap();
    assert!(!events.is_empty());
}

#[test]
fn session_creation_and_message_history_are_tracked() {
    let mut session = AISession::new("session-1", AIContext::new());
    session.add_message(AIMessage::User(UserMessage::new("hello")));
    session.add_message(AIMessage::Assistant(AssistantMessage::new("hi")));

    assert_eq!(session.id, "session-1");
    assert_eq!(session.history.len(), 2);
    assert!(matches!(session.history[0], AIMessage::User(_)));
    assert!(matches!(session.history[1], AIMessage::Assistant(_)));
}

#[test]
fn cli_ai_command_routing_parses_user_requests() {
    let command = parse_ai_command("ai \"summarize this workspace\"").unwrap();
    assert_eq!(command.request, "summarize this workspace");
}

#[test]
fn ai_service_records_requests_and_responses_in_sessions() {
    let mut service = AIService::new(Arc::new(MockAIProvider::new("ok")));
    let mut session = service.create_session(AIContext::new());
    let request = AIRequest::new("req-3", "hello");
    let response = service
        .process_request_with_session(&mut session, request)
        .unwrap();

    assert_eq!(response.request_id, "req-3");
    assert_eq!(service.session_count(), 1);
    assert!(!service.session_history("session-1").is_empty());
}

#[test]
fn cli_emits_each_ai_event_exactly_once() {
    let listener = Arc::new(TestListener::default());
    let mut runtime = crate::runtime::manager::RuntimeManager::new();
    runtime.event_bus().subscribe(listener.clone());
    runtime.register(Box::new(AIService::new(Arc::new(MockAIProvider::new(
        "ok",
    )))));
    let command = parse_ai_command("ai \"hello\"").unwrap();

    process_command(&command, &mut runtime).unwrap();

    let events = listener.events.lock().unwrap();
    let submitted = events
        .iter()
        .filter(|event| matches!(event, RuntimeEvent::AIRequestSubmitted { .. }))
        .count();
    let received = events
        .iter()
        .filter(|event| matches!(event, RuntimeEvent::AIResponseReceived { .. }))
        .count();

    assert_eq!(submitted, 1);
    assert_eq!(received, 1);
}

#[test]
fn ollama_provider_readiness_accepts_installed_model() {
    let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
        r#"{"models":[{"name":"qwen2.5-coder:3b","model":"qwen2.5-coder:3b"}]}"#,
    )]);
    let provider = OllamaProvider::with_endpoint(
        "qwen2.5-coder:3b",
        server.base_url(),
        Duration::from_secs(1),
    )
    .unwrap();

    provider.readiness().unwrap();

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("GET /api/tags HTTP/1.1"));
}

#[test]
fn ollama_provider_readiness_rejects_missing_model() {
    let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
        r#"{"models":[{"name":"qwen2.5-coder:1.5b","model":"qwen2.5-coder:1.5b"}]}"#,
    )]);
    let provider = OllamaProvider::with_endpoint(
        "qwen2.5-coder:3b",
        server.base_url(),
        Duration::from_secs(1),
    )
    .unwrap();

    let error = provider.readiness().unwrap_err();

    assert!(matches!(error, RuntimeError::ResourceUnavailable(_)));
    assert!(error.to_string().contains("qwen2.5-coder:3b"));
    assert!(error.to_string().contains("not installed"));
}

#[test]
fn ollama_provider_readiness_reports_unavailable_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let provider = OllamaProvider::with_endpoint(
        "qwen2.5-coder:3b",
        format!("http://{address}"),
        Duration::from_millis(100),
    )
    .unwrap();

    let error = provider.readiness().unwrap_err();

    assert!(matches!(error, RuntimeError::ResourceUnavailable(_)));
    assert!(error.to_string().contains("Ollama is unavailable"));
}

#[test]
fn ollama_provider_generation_posts_non_streaming_request() {
    let server = TestHttpServer::spawn(vec![TestHttpResponse::ok(
        r#"{"model":"qwen2.5-coder:3b","response":"Hello from Qwen","done":true}"#,
    )]);
    let provider = OllamaProvider::with_endpoint(
        "qwen2.5-coder:3b",
        server.base_url(),
        Duration::from_secs(1),
    )
    .unwrap();

    let response = provider.generate("hello from WorkbenchOS").unwrap();

    assert_eq!(response, "Hello from Qwen");
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].starts_with("POST /api/generate HTTP/1.1"));
    let body = request_body(&requests[0]);
    let json: Value = serde_json::from_str(body).unwrap();
    assert_eq!(json["model"], "qwen2.5-coder:3b");
    assert_eq!(json["prompt"], "hello from WorkbenchOS");
    assert_eq!(json["stream"], false);
}

#[test]
fn ollama_provider_generation_rejects_malformed_json() {
    let server = TestHttpServer::spawn(vec![TestHttpResponse::ok("not-json")]);
    let provider = OllamaProvider::with_endpoint(
        "qwen2.5-coder:3b",
        server.base_url(),
        Duration::from_secs(1),
    )
    .unwrap();

    let error = provider.generate("hello").unwrap_err();

    assert!(matches!(error, RuntimeError::IOError(_)));
    assert!(error.to_string().contains("invalid Ollama response"));
}

#[test]
fn ollama_provider_generation_reports_http_error() {
    let server = TestHttpServer::spawn(vec![TestHttpResponse::new(
        "500 Internal Server Error",
        r#"{"error":"model failed to generate"}"#,
        Duration::ZERO,
    )]);
    let provider = OllamaProvider::with_endpoint(
        "qwen2.5-coder:3b",
        server.base_url(),
        Duration::from_secs(1),
    )
    .unwrap();

    let error = provider.generate("hello").unwrap_err();

    assert!(matches!(error, RuntimeError::IOError(_)));
    assert!(error.to_string().contains("model failed to generate"));
}

#[test]
fn ollama_provider_generation_times_out() {
    let server = TestHttpServer::spawn(vec![TestHttpResponse::new(
        "200 OK",
        r#"{"model":"qwen2.5-coder:3b","response":"late","done":true}"#,
        Duration::from_millis(150),
    )]);
    let provider = OllamaProvider::with_endpoint(
        "qwen2.5-coder:3b",
        server.base_url(),
        Duration::from_millis(20),
    )
    .unwrap();

    let error = provider.generate("hello").unwrap_err();

    assert!(matches!(error, RuntimeError::ResourceUnavailable(_)));
    assert!(error.to_string().contains("timed out"));
}

#[test]
fn provider_configuration_builds_mock_provider() {
    let config = AIProviderConfig {
        provider: "mock".to_string(),
        base_url: "http://localhost:11434".to_string(),
        model: "qwen2.5-coder:3b".to_string(),
        timeout_seconds: 120,
    };

    let provider = build_provider(&config).unwrap();

    assert_eq!(provider.model_name(), "mock-model");
    assert!(
        provider
            .generate("hello")
            .unwrap()
            .contains("mock-response")
    );
}

#[test]
fn provider_configuration_defaults_to_ollama() {
    let config = AIProviderConfig::default();

    let provider = build_provider(&config).unwrap();

    assert_eq!(config.provider, "ollama");
    assert_eq!(config.base_url, "http://localhost:11434");
    assert_eq!(config.model, "qwen3.5:9b-q4_K_M");
    assert_eq!(config.timeout_seconds, 120);
    assert_eq!(provider.model_name(), "qwen3.5:9b-q4_K_M");
}

#[test]
fn provider_configuration_from_env_without_model_override_uses_stage0_default() {
    let config = provider_config_with_ollama_model(None);

    assert_eq!(config.model, "qwen3.5:9b-q4_K_M");
}

#[test]
fn provider_configuration_from_env_honors_model_override() {
    let config = provider_config_with_ollama_model(Some("replaceable-test-model:latest"));

    assert_eq!(config.model, "replaceable-test-model:latest");
}

#[test]
fn provider_configuration_rejects_unknown_provider() {
    let config = AIProviderConfig {
        provider: "unknown".to_string(),
        ..AIProviderConfig::default()
    };

    let error = build_provider(&config).unwrap_err();

    assert!(matches!(error, RuntimeError::InvalidConfiguration(_)));
    assert!(error.to_string().contains("unsupported AI provider"));
}

#[test]
fn provider_configuration_rejects_blank_ollama_values() {
    let blank_model = AIProviderConfig {
        model: " ".to_string(),
        ..AIProviderConfig::default()
    };
    let blank_url = AIProviderConfig {
        base_url: " ".to_string(),
        ..AIProviderConfig::default()
    };

    assert!(matches!(
        build_provider(&blank_model),
        Err(RuntimeError::InvalidConfiguration(_))
    ));
    assert!(matches!(
        build_provider(&blank_url),
        Err(RuntimeError::InvalidConfiguration(_))
    ));
}

fn provider_config_with_ollama_model(value: Option<&str>) -> AIProviderConfig {
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    let _guard = ENV_LOCK.lock().unwrap();
    let previous_model = env::var_os("OLLAMA_MODEL");
    let previous_timeout = env::var_os("OLLAMA_TIMEOUT_SECONDS");

    unsafe {
        env::remove_var("OLLAMA_TIMEOUT_SECONDS");
        match value {
            Some(value) => env::set_var("OLLAMA_MODEL", value),
            None => env::remove_var("OLLAMA_MODEL"),
        }
    }

    let config = AIProviderConfig::from_env();

    unsafe {
        match previous_model {
            Some(value) => env::set_var("OLLAMA_MODEL", value),
            None => env::remove_var("OLLAMA_MODEL"),
        }
        match previous_timeout {
            Some(value) => env::set_var("OLLAMA_TIMEOUT_SECONDS", value),
            None => env::remove_var("OLLAMA_TIMEOUT_SECONDS"),
        }
    }

    config.unwrap()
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

struct FailingProvider;

impl AIProvider for FailingProvider {
    fn generate(&self, _prompt: &str) -> Result<String, RuntimeError> {
        Err(RuntimeError::ResourceUnavailable(
            "provider unavailable".to_string(),
        ))
    }

    fn model_name(&self) -> &str {
        "failing-model"
    }

    fn health_check(&self) -> bool {
        false
    }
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
