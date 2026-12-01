use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ai::provider::MockAIProvider;
use crate::cli::input::{CliInput, parse_cli_input};
use crate::cli::intent_dispatch::execute_read;
use crate::cli::intent_router::{HybridRoute, route_ai_input};
use crate::runtime::capsule_manager::IsolatedTestCapsuleUnitBackend;
use crate::runtime::capsule_manager::find_capsule_init_from;
use crate::runtime::local_intelligence::{
    OllamaPsResponse, OllamaTagsResponse, fetch_bounded_json, fetch_bounded_json_detailed,
    inspect_local_intelligence, sanitize_endpoint_display, validate_endpoint_url,
};
use crate::runtime::operation_registry::OperationId;
use crate::runtime::project_awareness::{
    GitDiscoveryResult, discover_git_repo_in_workspace, render_development_project_awareness,
};
use crate::runtime::statememory_protocol::{
    CollectorCoverage, CoverageStatus, DeliveryMode, StateMemorySnapshot,
};
use crate::runtime::statememory_service::{
    DetailedConnectionState, EvidenceFreshness, StateMemoryConnectionStatus,
    StateMemoryRuntimeService,
};
use crate::runtime::statememory_transport::{StateMemoryPaths, StateMemoryTransportEvent};
use crate::service::protocol::{SurfaceChatRequest, SurfaceResponseKind, SurfaceResponseStatus};
use crate::service::request_handler::handle_surface_chat;
use crate::service::runtime_host::{RuntimeHost, RuntimeHostConfig};

fn unique_test_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "bear-grounded-test-{label}-{}-{nonce}",
        std::process::id()
    ))
}

fn create_test_host(label: &str) -> (RuntimeHost, PathBuf) {
    let root = unique_test_root(label);
    let config = RuntimeHostConfig {
        state_root: root.join("state"),
        statememory_paths: StateMemoryPaths::from_roots(
            root.join("statememory-state"),
            root.join("statememory-runtime"),
        ),
    };
    let provider = Arc::new(MockAIProvider::new("deterministic-test-response"));
    let host = RuntimeHost::new_for_test(config, provider).expect("test host constructs");
    (host, root)
}

fn surface_req(id: &str, query: &str) -> SurfaceChatRequest {
    SurfaceChatRequest {
        request_id: id.to_string(),
        query: query.to_string(),
        scope: None,
    }
}

// -----------------------------------------------------------------------------
// Test 1: Question 1 (Hardware) across Terminal and Paraphrases
// -----------------------------------------------------------------------------
#[test]
fn test_terminal_dogfooding_q1_hardware_and_paraphrases() {
    let queries = [
        "what hardware is installed on my computer?",
        "What hardware is installed on my computer?",
        "what hardware is installed on my computer",
        "show my hardware",
        "what are my computer hardware specs",
        "what hardware do i have",
    ];

    let provider = MockAIProvider::new("mock");

    for query in queries {
        let (mut host, root) = create_test_host("q1-terminal");
        let parsed = parse_cli_input(query);
        let command = match parsed {
            CliInput::Ai(cmd) => cmd,
            other => panic!("Query '{query}' should parse to CliInput::Ai, got: {other:?}"),
        };

        let route = route_ai_input(command, host.runtime_mut(), &provider);
        let output = match route {
            HybridRoute::Handled(out) => out,
            other => panic!("Query '{query}' should route to HybridRoute::Handled, got: {other:?}"),
        };

        assert!(
            output.contains("machine profile")
                || output.contains("MACHINE PROFILE")
                || output.contains("Hardware")
                || output.contains("hardware.show"),
            "Output for '{query}' should contain hardware profile: {output}"
        );
        assert!(
            output.contains("RUNTIME MANAGED RESOURCE BUDGETS")
                || output.contains("RESOURCE STATUS"),
            "Output for '{query}' should contain resource budgets: {output}"
        );

        let _ = fs::remove_dir_all(root);
    }
}

// -----------------------------------------------------------------------------
// Test 2: Question 2 (Development Projects) across Terminal and Paraphrases
// -----------------------------------------------------------------------------
#[test]
fn test_terminal_dogfooding_q2_development_projects_and_paraphrases() {
    let queries = [
        "what do you know about my development projects?",
        "What do you know about my development projects?",
        "what do you know about my development projects",
        "tell me about my projects",
        "what are my development projects",
        "what projects are you aware of",
        "what are my projects",
    ];

    let provider = MockAIProvider::new("mock");

    for query in queries {
        let (mut host, root) = create_test_host("q2-terminal");
        let parsed = parse_cli_input(query);
        let command = match parsed {
            CliInput::Ai(cmd) => cmd,
            other => panic!("Query '{query}' should parse to CliInput::Ai, got: {other:?}"),
        };

        let route = route_ai_input(command, host.runtime_mut(), &provider);
        let output = match route {
            HybridRoute::Handled(out) => out,
            other => panic!("Query '{query}' should route to HybridRoute::Handled, got: {other:?}"),
        };

        assert!(
            output.contains("DEVELOPMENT PROJECT AWARENESS"),
            "Output for '{query}' should contain project awareness header: {output}"
        );
        assert!(
            output.contains("BEAR Process Working Directory"),
            "Output for '{query}' should distinguish BEAR working directory: {output}"
        );
        assert!(
            output.contains("ACTIVE WORKSPACE CONTEXT"),
            "Output for '{query}' should report workspace context: {output}"
        );
        assert!(
            output.contains("WORKING REPOSITORY (READ-ONLY PROBE)"),
            "Output for '{query}' should include read-only repository probe: {output}"
        );
        assert!(
            output.contains("STATEMEMORY OBSERVED PROJECTS"),
            "Output for '{query}' should report StateMemory observed projects: {output}"
        );

        let _ = fs::remove_dir_all(root);
    }
}

// -----------------------------------------------------------------------------
// Test 3: Question 3 (StateMemory) across Terminal and Paraphrases
// -----------------------------------------------------------------------------
#[test]
fn test_terminal_dogfooding_q3_statememory_and_paraphrases() {
    let queries = [
        "is statememory connected and what information does it provide?",
        "Is StateMemory connected and what information does it provide?",
        "is statememory connected and what information does it provide",
        "is statememory connected",
        "what information does statememory provide",
        "show statememory status",
        "check statememory connection",
    ];

    let provider = MockAIProvider::new("mock");

    for query in queries {
        let (mut host, root) = create_test_host("q3-terminal");
        let parsed = parse_cli_input(query);
        let command = match parsed {
            CliInput::Ai(cmd) => cmd,
            other => panic!("Query '{query}' should parse to CliInput::Ai, got: {other:?}"),
        };

        let route = route_ai_input(command, host.runtime_mut(), &provider);
        let output = match route {
            HybridRoute::Handled(out) => out,
            other => panic!("Query '{query}' should route to HybridRoute::Handled, got: {other:?}"),
        };

        assert!(
            output.contains("STATEMEMORY STATUS"),
            "Output for '{query}' should contain statememory status header: {output}"
        );
        assert!(
            output.contains("Connection:"),
            "Output for '{query}' should contain connection status: {output}"
        );
        assert!(
            output.contains("INFORMATION PROVIDED BY STATEMEMORY"),
            "Output for '{query}' should explain provided information: {output}"
        );
        assert!(
            output.contains("PROVENANCE & BOUNDARY LIMITATIONS"),
            "Output for '{query}' should include provenance limitations: {output}"
        );

        let _ = fs::remove_dir_all(root);
    }
}

// -----------------------------------------------------------------------------
// Test 4: Question 4 (Local AI Models) across Terminal and Paraphrases
// -----------------------------------------------------------------------------
#[test]
fn test_terminal_dogfooding_q4_local_ai_models_and_paraphrases() {
    let queries = [
        "what local ai models are available on my computer?",
        "What local AI models are available on my computer?",
        "what local ai models are available on my computer",
        "what local models are available",
        "list my local ai models",
        "what models are installed",
        "what local models do i have",
    ];

    let provider = MockAIProvider::new("mock");

    for query in queries {
        let (mut host, root) = create_test_host("q4-terminal");
        let parsed = parse_cli_input(query);
        let command = match parsed {
            CliInput::Ai(cmd) => cmd,
            other => panic!("Query '{query}' should parse to CliInput::Ai, got: {other:?}"),
        };

        let route = route_ai_input(command, host.runtime_mut(), &provider);
        let output = match route {
            HybridRoute::Handled(out) => out,
            other => panic!("Query '{query}' should route to HybridRoute::Handled, got: {other:?}"),
        };

        assert!(
            output.contains("LOCAL INTELLIGENCE STATUS"),
            "Output for '{query}' should contain local intelligence header: {output}"
        );
        assert!(
            output.contains("INSTALLED LOCAL MODELS"),
            "Output for '{query}' should report installed models: {output}"
        );
        assert!(
            output.contains("LOADED / RESIDENT MODELS"),
            "Output for '{query}' should report resident models: {output}"
        );
        assert!(
            output.contains("INFERENCE READINESS & SAFETY DISPOSITION"),
            "Output for '{query}' should report readiness and safety: {output}"
        );
        assert!(
            output.contains("DETERMINISTIC OFFLINE CAPABILITIES"),
            "Output for '{query}' should confirm deterministic offline operations: {output}"
        );

        let _ = fs::remove_dir_all(root);
    }
}

// -----------------------------------------------------------------------------
// Test 5: Question 5 (Truthful Capabilities) across Terminal and Paraphrases
// -----------------------------------------------------------------------------
#[test]
fn test_terminal_dogfooding_q5_capabilities_and_paraphrases() {
    let queries = [
        "what can you currently help me with?",
        "What can you currently help me with?",
        "what can you currently help me with",
        "what capabilities do you have",
        "what can you do",
        "what can you help me with",
    ];

    let provider = MockAIProvider::new("mock");

    for query in queries {
        let (mut host, root) = create_test_host("q5-terminal");
        let parsed = parse_cli_input(query);
        let command = match parsed {
            CliInput::Ai(cmd) => cmd,
            other => panic!("Query '{query}' should parse to CliInput::Ai, got: {other:?}"),
        };

        let route = route_ai_input(command, host.runtime_mut(), &provider);
        let output = match route {
            HybridRoute::Handled(out) => out,
            other => panic!("Query '{query}' should route to HybridRoute::Handled, got: {other:?}"),
        };

        assert!(
            output.contains("BEAR CAPABILITY & RUNTIME STATUS"),
            "Output for '{query}' should contain capabilities header: {output}"
        );
        assert!(
            output.contains("1. AVAILABLE CAPABILITIES"),
            "Output for '{query}' should list available capabilities: {output}"
        );
        assert!(
            output.contains("2. DEGRADED CAPABILITIES"),
            "Output for '{query}' should list degraded capabilities: {output}"
        );
        assert!(
            output.contains("3. DISABLED IN BEAR DP1"),
            "Output for '{query}' should list disabled capabilities: {output}"
        );
        assert!(
            output.contains("4. UNSUPPORTED INTEGRATIONS"),
            "Output for '{query}' should list unsupported integrations: {output}"
        );
        assert!(
            output.contains("5. PLANNED FUNCTIONALITY"),
            "Output for '{query}' should list planned functionality: {output}"
        );

        let _ = fs::remove_dir_all(root);
    }
}

// -----------------------------------------------------------------------------
// Test 6: BJARKI Surface Compatibility for All Five Questions and Paraphrases
// -----------------------------------------------------------------------------
#[test]
fn test_surface_dogfooding_five_questions_and_paraphrases() {
    let (mut host, root) = create_test_host("surface-dogfooding");

    let test_cases = [
        // Q1
        (
            "surf-q1-1",
            "what hardware is installed on my computer?",
            "RUNTIME MANAGED RESOURCE BUDGETS",
        ),
        (
            "surf-q1-2",
            "show my hardware",
            "RUNTIME MANAGED RESOURCE BUDGETS",
        ),
        (
            "surf-q1-3",
            "what hardware do i have",
            "RUNTIME MANAGED RESOURCE BUDGETS",
        ),
        // Q2
        (
            "surf-q2-1",
            "what do you know about my development projects?",
            "DEVELOPMENT PROJECT AWARENESS",
        ),
        (
            "surf-q2-2",
            "tell me about my projects",
            "DEVELOPMENT PROJECT AWARENESS",
        ),
        (
            "surf-q2-3",
            "what are my development projects",
            "DEVELOPMENT PROJECT AWARENESS",
        ),
        // Q3
        (
            "surf-q3-1",
            "is statememory connected and what information does it provide?",
            "STATEMEMORY STATUS",
        ),
        (
            "surf-q3-2",
            "is statememory connected",
            "STATEMEMORY STATUS",
        ),
        ("surf-q3-3", "show statememory status", "STATEMEMORY STATUS"),
        // Q4
        (
            "surf-q4-1",
            "what local ai models are available on my computer?",
            "LOCAL INTELLIGENCE STATUS",
        ),
        (
            "surf-q4-2",
            "what local models are available",
            "LOCAL INTELLIGENCE STATUS",
        ),
        (
            "surf-q4-3",
            "list my local ai models",
            "LOCAL INTELLIGENCE STATUS",
        ),
        // Q5
        (
            "surf-q5-1",
            "what can you currently help me with?",
            "BEAR CAPABILITY & RUNTIME STATUS",
        ),
        (
            "surf-q5-2",
            "what capabilities do you have",
            "BEAR CAPABILITY & RUNTIME STATUS",
        ),
        (
            "surf-q5-3",
            "what can you do",
            "BEAR CAPABILITY & RUNTIME STATUS",
        ),
    ];

    for (req_id, query, expected_snippet) in test_cases {
        let resp = handle_surface_chat(&mut host, surface_req(req_id, query));
        assert_eq!(
            resp.status,
            SurfaceResponseStatus::Ok,
            "Query '{query}' failed on Surface with error: {:?}",
            resp.error
        );
        assert_eq!(
            resp.kind,
            SurfaceResponseKind::Handled,
            "Query '{query}' should return SurfaceResponseKind::Handled"
        );
        assert!(
            resp.error.is_none(),
            "Query '{query}' had unexpected error: {:?}",
            resp.error
        );
        assert!(
            resp.text.contains(expected_snippet),
            "Query '{query}' response did not contain '{expected_snippet}': {}",
            resp.text
        );
    }

    let _ = fs::remove_dir_all(root);
}

// -----------------------------------------------------------------------------
// Test 7: Direct CLI Commands Rejected on Surface
// -----------------------------------------------------------------------------
#[test]
fn test_surface_rejects_direct_cli_commands() {
    let (mut host, root) = create_test_host("surface-direct-cli");

    let direct_cli_commands = [
        "hardware.show",
        "help",
        "statememory status",
        "models.list",
        "project.show",
        "worker.status",
        "worker.propose test prompt",
        "worker.report",
        "worker.stop",
        "worker.quarantine",
    ];

    for (i, cmd) in direct_cli_commands.iter().enumerate() {
        let req_id = format!("direct-cli-{i}");
        let resp = handle_surface_chat(&mut host, surface_req(&req_id, cmd));

        assert_eq!(
            resp.status,
            SurfaceResponseStatus::Rejected,
            "Direct command '{cmd}' must be rejected on Surface"
        );
        assert_eq!(
            resp.kind,
            SurfaceResponseKind::Error,
            "Direct command '{cmd}' should have Error kind on Surface"
        );
        assert_eq!(
            resp.error.as_deref(),
            Some("surface_direct_cli_not_allowed"),
            "Direct command '{cmd}' must report surface_direct_cli_not_allowed"
        );
    }

    let _ = fs::remove_dir_all(root);
}

// -----------------------------------------------------------------------------
// Test 8: Read Queries Never Modify State or Launch Workers
// -----------------------------------------------------------------------------
#[test]
fn test_informational_queries_never_modify_state_or_launch_workers() {
    let (mut host, root) = create_test_host("safety-invariant");

    let initial_workspace = host.runtime().workspace_context().clone();
    let initial_pending = host.runtime().pending_approval().cloned();

    let queries = [
        "what hardware is installed on my computer?",
        "what do you know about my development projects?",
        "is statememory connected and what information does it provide?",
        "what local ai models are available on my computer?",
        "what can you currently help me with?",
    ];

    for (i, query) in queries.iter().enumerate() {
        let req_id = format!("safety-check-{i}");
        let resp = handle_surface_chat(&mut host, surface_req(&req_id, query));
        assert_eq!(resp.status, SurfaceResponseStatus::Ok);

        // Assert strictly zero side-effects
        assert_eq!(
            host.runtime().workspace_context(),
            &initial_workspace,
            "Workspace context must remain unchanged after '{query}'"
        );
        assert_eq!(
            host.runtime().pending_approval().cloned(),
            initial_pending,
            "Pending approvals must remain unchanged after '{query}'"
        );
        assert!(
            host.runtime().pending_approval().is_none(),
            "No approvals may be created by informational queries"
        );
    }

    let _ = fs::remove_dir_all(root);
}

// -----------------------------------------------------------------------------
// Test 9: StateMemory Connection States Distinction (All 8 States)
// -----------------------------------------------------------------------------
#[test]
fn test_statememory_connection_states_distinction() {
    const SNAPSHOT_VALID: &[u8] =
        include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");

    // 1. Not configured
    let unconfigured_service = StateMemoryRuntimeService::new();
    assert_eq!(
        unconfigured_service.detailed_connection_state(),
        "Not configured"
    );

    // 2. Connected with no evidence
    let (_host_conn, root_conn) = create_test_host("sm-test-states");
    let mut sm_service = StateMemoryRuntimeService::new();
    sm_service.configure_transport_paths(StateMemoryPaths::from_roots(
        root_conn.join("state"),
        root_conn.join("runtime"),
    ));
    sm_service.handle_transport_event(StateMemoryTransportEvent::Connected, 1000);
    assert_eq!(
        sm_service.detailed_connection_state(),
        "Connected with no evidence",
        "Connected transport with no snapshot evidence must be classified as Connected with no evidence"
    );

    // 3. Connected and current
    let mut snapshot_current = crate::runtime::statememory_protocol::parse_snapshot(SNAPSHOT_VALID)
        .expect("snapshot parses");
    for cov in snapshot_current.coverage.values_mut() {
        cov.delivery_mode = DeliveryMode::LiveWatched;
        cov.coverage_status = CoverageStatus::Healthy;
    }
    sm_service.reconcile_snapshot(snapshot_current, 1000);
    assert_eq!(
        sm_service.detailed_connection_state_at(1000),
        "Connected and current"
    );

    // 4. Connected but stale
    let mut snapshot_stale = crate::runtime::statememory_protocol::parse_snapshot(SNAPSHOT_VALID)
        .expect("snapshot parses");
    for cov in snapshot_stale.coverage.values_mut() {
        cov.delivery_mode = DeliveryMode::Periodic;
        cov.coverage_status = CoverageStatus::Healthy;
        cov.last_success_at = Some("2020-01-01T00:00:00Z".to_string());
    }
    sm_service.reconcile_snapshot(snapshot_stale, 1000);
    assert_eq!(
        sm_service.detailed_connection_state_at(1_800_000_000),
        "Connected but stale"
    );

    // 5. Mixed collector freshness
    let mut snapshot_mixed = crate::runtime::statememory_protocol::parse_snapshot(SNAPSHOT_VALID)
        .expect("snapshot parses");
    let keys: Vec<String> = snapshot_mixed.coverage.keys().cloned().collect();
    if keys.len() >= 2 {
        if let Some(cov) = snapshot_mixed.coverage.get_mut(&keys[0]) {
            cov.delivery_mode = DeliveryMode::LiveWatched;
            cov.coverage_status = CoverageStatus::Healthy;
        }
        if let Some(cov) = snapshot_mixed.coverage.get_mut(&keys[1]) {
            cov.delivery_mode = DeliveryMode::Periodic;
            cov.coverage_status = CoverageStatus::Healthy;
            cov.last_success_at = Some("2020-01-01T00:00:00Z".to_string());
        }
        sm_service.reconcile_snapshot(snapshot_mixed, 1000);
        assert_eq!(
            sm_service.detailed_connection_state_at(1_800_000_000),
            "Mixed collector freshness"
        );
    }

    // 6. Disconnected with validated cached evidence
    let mut sm_cached = StateMemoryRuntimeService::new();
    sm_cached.configure_transport_paths(StateMemoryPaths::from_roots(
        root_conn.join("state"),
        root_conn.join("runtime"),
    ));
    let snapshot_cached = crate::runtime::statememory_protocol::parse_snapshot(SNAPSHOT_VALID)
        .expect("snapshot parses");
    sm_cached.reconcile_snapshot(snapshot_cached, 1000);
    sm_cached.mark_disconnected(1001);
    assert_eq!(
        sm_cached.detailed_connection_state(),
        "Disconnected with validated cached evidence"
    );

    // 7. Unavailable
    let mut sm_unavail = StateMemoryRuntimeService::new();
    sm_unavail.configure_transport_paths(StateMemoryPaths::from_roots(
        root_conn.join("state"),
        root_conn.join("runtime"),
    ));
    sm_unavail.mark_unavailable();
    assert_eq!(sm_unavail.detailed_connection_state(), "Unavailable");

    // 8. Malformed or incompatible
    let mut sm_incompat = StateMemoryRuntimeService::new();
    sm_incompat.configure_transport_paths(StateMemoryPaths::from_roots(
        root_conn.join("state"),
        root_conn.join("runtime"),
    ));
    sm_incompat.handle_transport_event(StateMemoryTransportEvent::Incompatible, 1001);
    assert_eq!(
        sm_incompat.detailed_connection_state(),
        "Malformed or incompatible"
    );

    let _ = fs::remove_dir_all(root_conn);
}

// -----------------------------------------------------------------------------
// Test 10: Local Intelligence Distinguishes Installed vs Resident vs Inference
// -----------------------------------------------------------------------------
#[test]
fn test_local_intelligence_distinguishes_installed_resident_and_inference() {
    let (host, root) = create_test_host("local-intel-test");
    let report = crate::runtime::local_intelligence::inspect_local_intelligence(host.runtime());
    let rendered = report.render();

    assert!(rendered.contains("LOCAL INTELLIGENCE STATUS"));
    assert!(rendered.contains("INSTALLED LOCAL MODELS"));
    assert!(rendered.contains("LOADED / RESIDENT MODELS"));
    assert!(rendered.contains("INFERENCE READINESS & SAFETY DISPOSITION"));
    assert!(rendered.contains("Installed model != inference-ready"));
    assert!(rendered.contains("DETERMINISTIC OFFLINE CAPABILITIES"));

    let _ = fs::remove_dir_all(root);
}

// -----------------------------------------------------------------------------
// Test 11: Production Initializer Discovery Does Not Scan Prefix (Portable Behavioral Test)
// -----------------------------------------------------------------------------
#[test]
fn test_preliminary_correction_initializer_prefix_search_removed() {
    let temp_root = unique_test_root("init-prefix-test");
    let bin_dir = temp_root.join("bin");
    fs::create_dir_all(&bin_dir).expect("create bin dir");

    let exact_exe = bin_dir.join("bear_capsule_init");
    let fake_prefix1 = bin_dir.join("bear_capsule_init_fake");
    let fake_prefix2 = bin_dir.join("bear-capsule-init-fake");
    let fake_bak = bin_dir.join("bear_capsule_init.bak");
    let fake_txt = bin_dir.join("bear_capsule_init.txt");

    fs::write(&fake_prefix1, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(&fake_prefix2, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(&fake_bak, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::write(&fake_txt, b"not executable\n").unwrap();

    let mut perms = fs::metadata(&fake_prefix1).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_prefix1, perms.clone()).unwrap();
    fs::set_permissions(&fake_prefix2, perms.clone()).unwrap();
    fs::set_permissions(&fake_bak, perms.clone()).unwrap();

    let current_exe = bin_dir.join("intelligence-core");

    // Case A: When only prefix/impostor files exist (no exact bear_capsule_init),
    // discovery MUST return None and NEVER select prefix-matching binaries!
    let discovered = find_capsule_init_from(&current_exe);
    assert!(
        discovered.is_none(),
        "Prefix-based executables must never be selected when exact executable is missing, got: {discovered:?}"
    );

    // Case B: When the exact bear_capsule_init exists, it is selected
    fs::write(&exact_exe, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&exact_exe, perms).unwrap();

    let discovered_exact = find_capsule_init_from(&current_exe);
    assert_eq!(
        discovered_exact.as_ref(),
        Some(&exact_exe),
        "Exact bear_capsule_init must be selected"
    );

    let _ = fs::remove_dir_all(temp_root);
}

// -----------------------------------------------------------------------------
// Test 12: Local Intelligence HTTP Mock Server and URL Safety Validation
// -----------------------------------------------------------------------------
#[test]
fn test_local_intelligence_http_mock_server_and_url_validation() {
    // 1. URL Safety Enforcement
    assert!(validate_endpoint_url("http://127.0.0.1:11434").is_ok());
    assert!(validate_endpoint_url("http://localhost:11434").is_ok());
    assert!(validate_endpoint_url("http://[::1]:11434").is_ok());

    // Prohibited external hosts
    assert!(validate_endpoint_url("http://api.external.com:11434").is_err());
    assert!(validate_endpoint_url("http://192.168.1.100:11434").is_err());

    // Prohibited schemes
    assert!(validate_endpoint_url("ftp://127.0.0.1:11434").is_err());
    assert!(validate_endpoint_url("file:///etc/passwd").is_err());

    // Prohibited credential embedding
    assert!(validate_endpoint_url("http://admin:secret@127.0.0.1:11434").is_err());

    // 2. Real HTTP probing with mock server
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral mock port");
    let port = listener.local_addr().unwrap().port();
    let server_url = format!("http://127.0.0.1:{port}");

    let handle = thread::spawn(move || {
        for step in 0..5 {
            let (mut stream, _) = match listener.accept() {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);

            let (status_line, body) = match step {
                0 => (
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                    r#"{"models":[{"name":"qwen2.5-coder:7b","model":"qwen2.5-coder:7b","size":4000000}]}"#.to_string(),
                ),
                1 => (
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                    r#"{"models":[]}"#.to_string(),
                ),
                2 => (
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                    r#"{"models": [invalid json"#.to_string(),
                ),
                3 => {
                    let oversized = "a".repeat(70_000);
                    let body = format!(r#"{{"models":[], "padding":"{oversized}"}}"#);
                    ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n", body)
                }
                _ => (
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n",
                    "internal error".to_string(),
                ),
            };

            let response = format!("{status_line}{body}");
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    let client = reqwest::blocking::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_millis(1000))
        .build()
        .expect("client builds");

    // Request 0: Valid populated tags
    let (res0, status0) =
        fetch_bounded_json::<OllamaTagsResponse>(&client, &format!("{server_url}/api/tags"));
    assert_eq!(status0, "ok");
    let models0 = res0.expect("parses models");
    assert_eq!(models0.models.len(), 1);
    assert_eq!(models0.models[0].name.as_deref(), Some("qwen2.5-coder:7b"));

    // Request 1: Valid empty tags inventory
    let (res1, status1) =
        fetch_bounded_json::<OllamaTagsResponse>(&client, &format!("{server_url}/api/tags"));
    assert_eq!(
        status1, "ok",
        "Empty inventory must report ok status, not error"
    );
    let models1 = res1.expect("parses empty models");
    assert_eq!(
        models1.models.len(),
        0,
        "Empty models list must parse cleanly with 0 items"
    );

    // Request 2: Malformed JSON
    let (res2, status2) =
        fetch_bounded_json::<OllamaTagsResponse>(&client, &format!("{server_url}/api/tags"));
    assert!(res2.is_err());
    assert!(
        status2.contains("malformed"),
        "Status must report malformed: {status2}"
    );

    // Request 3: Oversized (>64KB)
    let (res3, status3) =
        fetch_bounded_json::<OllamaTagsResponse>(&client, &format!("{server_url}/api/tags"));
    assert!(res3.is_err());
    assert!(
        status3.contains("oversized"),
        "Status must report oversized bound error: {status3}"
    );

    // Request 4: HTTP 500 error
    let (res4, status4) =
        fetch_bounded_json::<OllamaTagsResponse>(&client, &format!("{server_url}/api/tags"));
    assert!(res4.is_err());
    assert!(
        status4.contains("HTTP error 500"),
        "Status must report HTTP status: {status4}"
    );

    let _ = handle.join();
}

// -----------------------------------------------------------------------------
// Test 13: Direct CLI Commands Use Shared Dispatch and Produce Truthful Output
// -----------------------------------------------------------------------------
#[test]
fn test_direct_cli_commands_use_shared_dispatch() {
    let (mut host, root) = create_test_host("shared-dispatch-test");

    // 1. HardwareShow
    let hw_out = execute_read(OperationId::HardwareShow, host.runtime_mut()).expect("read hw");
    assert!(
        hw_out.contains("RUNTIME MANAGED RESOURCE BUDGETS (BEAR Resource Manager)"),
        "HardwareShow must label internal budgets truthfully: {hw_out}"
    );
    assert!(
        hw_out.contains("budget ceilings, not raw hardware sensor readings"),
        "HardwareShow must include provenance note: {hw_out}"
    );

    // 2. ModelsList
    let models_out =
        execute_read(OperationId::ModelsList, host.runtime_mut()).expect("read models");
    assert!(
        models_out.contains("LOCAL INTELLIGENCE STATUS"),
        "ModelsList must use shared renderer: {models_out}"
    );
    assert!(
        models_out.contains("INSTALLED LOCAL MODELS"),
        "ModelsList must show installed section: {models_out}"
    );

    // 3. StateMemoryStatus
    let sm_out = execute_read(OperationId::StateMemoryStatus, host.runtime_mut()).expect("read sm");
    assert!(
        sm_out.contains("STATEMEMORY STATUS"),
        "StateMemoryStatus must use shared renderer: {sm_out}"
    );

    // 4. ProjectShow
    let proj_out = execute_read(OperationId::ProjectShow, host.runtime_mut()).expect("read proj");
    assert!(
        proj_out.contains("DEVELOPMENT PROJECT AWARENESS"),
        "ProjectShow must use shared renderer: {proj_out}"
    );

    // 5. Help / Capabilities
    let help_out = crate::cli::help::render_truthful_capabilities(host.runtime());
    assert!(
        help_out.contains("BEAR CAPABILITY & RUNTIME STATUS"),
        "Help must render truthful capabilities: {help_out}"
    );
    assert!(
        help_out.contains("1. AVAILABLE CAPABILITIES"),
        "Help must include available section: {help_out}"
    );
    assert!(
        help_out.contains("2. DEGRADED CAPABILITIES"),
        "Help must include degraded section: {help_out}"
    );
    assert!(
        help_out.contains("3. DISABLED IN BEAR DP1"),
        "Help must include disabled section: {help_out}"
    );
    assert!(
        help_out.contains("4. UNSUPPORTED INTEGRATIONS"),
        "Help must include unsupported section: {help_out}"
    );
    assert!(
        help_out.contains("5. PLANNED FUNCTIONALITY"),
        "Help must include planned section: {help_out}"
    );

    let _ = fs::remove_dir_all(root);
}

// -----------------------------------------------------------------------------
// Test 14: Unseen Natural-Language Formulations and Side-Effect Isolation
// -----------------------------------------------------------------------------
#[test]
fn test_unseen_natural_language_formulations_and_side_effect_isolation() {
    let unseen_cases = [
        (
            "how much memory is allocated to workers?",
            r#"{"operation":"hardware_show","confidence":95,"arguments":null}"#,
            0,
        ),
        (
            "can I run llama3 right now?",
            r#"{"operation":"models_list","confidence":95,"arguments":null}"#,
            1,
        ),
        (
            "what collectors are feeding statememory?",
            r#"{"operation":"statememory_status","confidence":95,"arguments":null}"#,
            2,
        ),
        (
            "which git repository are we in?",
            r#"{"operation":"project_show","confidence":95,"arguments":null}"#,
            3,
        ),
        (
            "tell me what features are turned off",
            r#"{"operation":"help","confidence":95,"arguments":null}"#,
            4,
        ),
    ];

    for (query, classifier_json, kind) in unseen_cases {
        let root = unique_test_root(&format!("unseen-queries-test-{kind}"));
        let config = RuntimeHostConfig {
            state_root: root.join("state"),
            statememory_paths: StateMemoryPaths::from_roots(
                root.join("statememory-state"),
                root.join("statememory-runtime"),
            ),
        };
        let provider = Arc::new(MockAIProvider::new(classifier_json));
        let mut host = RuntimeHost::new_for_test(config, provider).expect("test host constructs");

        let initial_workspace = host.runtime().workspace_context().clone();
        let initial_config = host.runtime().configuration().clone();
        let initial_project_index = host
            .runtime()
            .state_manager()
            .project_memory_index()
            .clone();

        let req_id = format!("unseen-query-{kind}");
        let resp = handle_surface_chat(&mut host, surface_req(&req_id, query));

        assert_eq!(
            resp.status,
            SurfaceResponseStatus::Ok,
            "Unseen query '{query}' failed on Surface: {:?}",
            resp.error
        );
        assert!(
            !resp.text.is_empty(),
            "Unseen query '{query}' produced empty output"
        );

        // Grounded assertions for intent, expected fixture values, and uncertainty handling
        match kind {
            0 => {
                // "how much memory is allocated to workers?" -> Hardware / Resource budgets
                assert!(
                    resp.text.contains("RUNTIME MANAGED RESOURCE BUDGETS")
                        || resp.text.contains("Resource Manager")
                        || resp.text.contains("Resource budget"),
                    "Query '{query}' must report grounded resource manager budget status: {}",
                    resp.text
                );
                assert!(
                    resp.text.contains("Live measurements: unavailable")
                        || resp.text.contains("unprivileged in DP1")
                        || resp.text.contains("allocation counters"),
                    "Query '{query}' must report unprivileged live sensor limitation: {}",
                    resp.text
                );
            }
            1 => {
                // "can I run llama3 right now?" -> Local models readiness
                assert!(
                    resp.text.contains("LOCAL INTELLIGENCE STATUS"),
                    "Query '{query}' must route to local intelligence status: {}",
                    resp.text
                );
                assert!(
                    resp.text.contains("NOT INSTALLED")
                        || resp.text.contains("OFFLINE")
                        || resp.text.contains("offline")
                        || resp.text.contains("SYNTHETIC TEST FIXTURE"),
                    "Query '{query}' must report truthful model availability disposition: {}",
                    resp.text
                );
            }
            2 => {
                // "what collectors are feeding statememory?" -> StateMemory status
                assert!(
                    resp.text.contains("STATEMEMORY STATUS"),
                    "Query '{query}' must route to StateMemory status: {}",
                    resp.text
                );
                assert!(
                    resp.text.contains("Freshness:") || resp.text.contains("Connection:"),
                    "Query '{query}' must report collector freshness evidence: {}",
                    resp.text
                );
            }
            3 => {
                // "which git repository are we in?" -> Project awareness
                assert!(
                    resp.text.contains("DEVELOPMENT PROJECT AWARENESS"),
                    "Query '{query}' must route to project awareness: {}",
                    resp.text
                );
                assert!(
                    resp.text.contains("WORKING REPOSITORY (READ-ONLY PROBE)")
                        || resp.text.contains("Active project:"),
                    "Query '{query}' must report repository probe section: {}",
                    resp.text
                );
            }
            4 => {
                // "tell me what features are turned off" -> Capability truthfulness
                assert!(
                    resp.text.contains("3. DISABLED IN BEAR DP1")
                        || resp.text.contains("DISABLED IN BEAR DP1"),
                    "Query '{query}' must report truthful disabled capability status: {}",
                    resp.text
                );
                assert!(
                    resp.text.contains("worker.propose"),
                    "Query '{query}' must identify disabled worker execution: {}",
                    resp.text
                );
            }
            _ => {}
        }

        // Assert strictly zero side-effects
        assert_eq!(
            host.runtime().capsule_manager().active_count(),
            0,
            "Zero capsules/workers must be active for query '{query}'"
        );
        assert!(
            host.runtime().pending_approval().is_none(),
            "Zero pending approvals may be generated by informational query '{query}'"
        );
        assert_eq!(
            host.runtime().workspace_context(),
            &initial_workspace,
            "Workspace context must not mutate on query '{query}'"
        );
        assert_eq!(
            host.runtime().configuration(),
            &initial_config,
            "Configuration must not mutate on query '{query}'"
        );
        assert_eq!(
            host.runtime().state_manager().project_memory_index(),
            &initial_project_index,
            "Project memory index must not mutate on query '{query}'"
        );

        let _ = fs::remove_dir_all(root);
    }
}

// -----------------------------------------------------------------------------
// Test 15: Backend Launch History and State Immutability Verification (Items E, F, G)
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_backend_launch_history_and_state_immutability() {
    let root = unique_test_root("launch-history-immutability");
    let config = RuntimeHostConfig {
        state_root: root.join("state"),
        statememory_paths: StateMemoryPaths::from_roots(
            root.join("statememory-state"),
            root.join("statememory-runtime"),
        ),
    };
    let backend = Box::new(IsolatedTestCapsuleUnitBackend::default());
    let launched_units = backend.launched_units.clone();
    let provider = Arc::new(MockAIProvider::new("deterministic-test-response"));
    let mut host = RuntimeHost::new_for_test_with_backend(config, provider, backend)
        .expect("test host constructs");

    // Capture initial state
    let initial_workspace = host.runtime().workspace_context().clone();
    let initial_config = host.runtime().configuration().clone();
    let initial_project_index = host
        .runtime()
        .state_manager()
        .project_memory_index()
        .clone();

    assert_eq!(
        launched_units.lock().unwrap().len(),
        0,
        "Initial launched units history must be empty"
    );

    let five_queries = [
        "what hardware is installed on my computer?",
        "what local ai models are available?",
        "what is the current status of statememory?",
        "what is our current development project?",
        "what capabilities does BEAR have right now?",
    ];

    // 1. Verify Terminal Path
    for q in five_queries {
        let parsed = parse_cli_input(q);
        if let CliInput::Ai(cmd) = parsed {
            let p = MockAIProvider::new("mock");
            let _ = route_ai_input(cmd, host.runtime_mut(), &p);
        }
        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Terminal query '{q}' must add zero units to backend launch history"
        );
        assert_eq!(
            host.runtime().capsule_manager().active_count(),
            0,
            "Terminal query '{q}' must leave 0 active capsules"
        );
        assert!(
            host.runtime().pending_approval().is_none(),
            "Terminal query '{q}' must not create pending approval"
        );
        assert_eq!(
            host.runtime().workspace_context(),
            &initial_workspace,
            "Terminal query '{q}' must not alter workspace context"
        );
        assert_eq!(
            host.runtime().configuration(),
            &initial_config,
            "Terminal query '{q}' must not alter configuration"
        );
        assert_eq!(
            host.runtime().state_manager().project_memory_index(),
            &initial_project_index,
            "Terminal query '{q}' must not alter project index"
        );
    }

    // 2. Verify Surface Path
    for (i, q) in five_queries.iter().enumerate() {
        let req_id = format!("surface-immutability-{i}");
        let resp = handle_surface_chat(&mut host, surface_req(&req_id, q));
        assert_eq!(resp.status, SurfaceResponseStatus::Ok);
        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Surface query '{q}' must add zero units to backend launch history"
        );
        assert_eq!(
            host.runtime().capsule_manager().active_count(),
            0,
            "Surface query '{q}' must leave 0 active capsules"
        );
        assert!(
            host.runtime().pending_approval().is_none(),
            "Surface query '{q}' must not create pending approval"
        );
        assert_eq!(
            host.runtime().workspace_context(),
            &initial_workspace,
            "Surface query '{q}' must not alter workspace context"
        );
        assert_eq!(
            host.runtime().configuration(),
            &initial_config,
            "Surface query '{q}' must not alter configuration"
        );
        assert_eq!(
            host.runtime().state_manager().project_memory_index(),
            &initial_project_index,
            "Surface query '{q}' must not alter project index"
        );
    }

    let _ = fs::remove_dir_all(root);
}

// -----------------------------------------------------------------------------
// Test 16: Complete Production HTTP Inspection and Error Path (Item D)
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_production_http_inspection_path() {
    // 1. URL safety validation and credential stripping
    assert!(validate_endpoint_url("http://127.0.0.1:11434").is_ok());
    assert!(validate_endpoint_url("http://localhost:11434").is_ok());
    assert!(validate_endpoint_url("http://[::1]:11434").is_ok());

    // Non-loopback endpoints must be rejected
    assert!(validate_endpoint_url("http://10.0.0.1:11434").is_err());
    assert!(validate_endpoint_url("http://192.168.1.50:11434").is_err());
    assert!(validate_endpoint_url("http://external-host.com:11434").is_err());

    // Embedded credentials must be rejected
    assert!(validate_endpoint_url("http://user:secret@127.0.0.1:11434").is_err());
    assert!(validate_endpoint_url("http://user:secret@localhost:11434").is_err());

    // Query and fragment must be rejected
    assert!(validate_endpoint_url("http://127.0.0.1:11434/api/tags?foo=bar").is_err());
    assert!(validate_endpoint_url("http://127.0.0.1:11434/api/tags#section").is_err());

    // Display sanitization must strip credentials, query, and fragments
    assert_eq!(
        sanitize_endpoint_display("http://admin:pass@127.0.0.1:11434/api/tags?foo=bar#hash"),
        "http://127.0.0.1:11434/api/tags"
    );

    // 2. Local mock server exercising all 10 edge cases
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral mock port");
    let port = listener.local_addr().unwrap().port();
    let server_url = format!("http://127.0.0.1:{port}");

    let server_handle = thread::spawn(move || {
        for step in 0..9 {
            let (mut stream, _) = match listener.accept() {
                Ok(conn) => conn,
                Err(_) => break,
            };
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);

            let (status_line, body) = match step {
                0 => (
                    // Valid populated tags
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                    r#"{"models":[{"name":"qwen2.5-coder:7b","model":"qwen2.5-coder:7b","size":4000000}]}"#.to_string(),
                ),
                1 => (
                    // Valid populated ps (resident)
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                    r#"{"models":[{"name":"qwen2.5-coder:7b","model":"qwen2.5-coder:7b","size":4000000}]}"#.to_string(),
                ),
                2 => (
                    // Valid empty inventory
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                    r#"{"models":[]}"#.to_string(),
                ),
                3 => (
                    // Missing required "models" field (schema failure)
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                    r#"{"other_field": 123}"#.to_string(),
                ),
                4 => (
                    // Malformed JSON syntax
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                    r#"{"models": [bad json"#.to_string(),
                ),
                5 => (
                    // HTTP 500 error
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\n",
                    "server error".to_string(),
                ),
                6 => (
                    // HTTP 302 Redirect
                    "HTTP/1.1 302 Found\r\nLocation: /redirected\r\n\r\n",
                    "".to_string(),
                ),
                7 => {
                    // Oversized payload (>64KB)
                    let pad = "x".repeat(70_000);
                    let body = format!(r#"{{"models":[],"pad":"{pad}"}}"#);
                    ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n", body)
                }
                8 => {
                    // Timeout simulation: sleep 400ms when timeout is 100ms
                    thread::sleep(std::time::Duration::from_millis(400));
                    (
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                        r#"{"models":[]}"#.to_string(),
                    )
                }
                _ => (
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
                    r#"{"models":[]}"#.to_string(),
                ),
            };

            let response = format!("{status_line}{body}");
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_millis(200))
        .build()
        .expect("client builds");

    // Case 0: Populated tags
    let (res0, status0, reach0) = fetch_bounded_json_detailed::<OllamaTagsResponse>(
        &client,
        &format!("{server_url}/api/tags"),
    );
    assert!(reach0);
    assert_eq!(status0, "ok");
    let tags0 = res0.expect("tags parses");
    assert_eq!(tags0.models.len(), 1);

    // Case 1: Populated ps
    let (res1, status1, reach1) =
        fetch_bounded_json_detailed::<OllamaPsResponse>(&client, &format!("{server_url}/api/ps"));
    assert!(reach1);
    assert_eq!(status1, "ok");
    let ps1 = res1.expect("ps parses");
    assert_eq!(ps1.models.len(), 1);

    // Case 2: Empty inventory
    let (res2, status2, reach2) = fetch_bounded_json_detailed::<OllamaTagsResponse>(
        &client,
        &format!("{server_url}/api/tags"),
    );
    assert!(reach2);
    assert_eq!(status2, "ok");
    let tags2 = res2.expect("empty tags parses");
    assert_eq!(tags2.models.len(), 0);

    // Case 3: Missing required "models" field
    let (res3, status3, reach3) = fetch_bounded_json_detailed::<OllamaTagsResponse>(
        &client,
        &format!("{server_url}/api/tags"),
    );
    assert!(reach3);
    assert!(
        res3.is_err(),
        "Missing models field must fail schema parsing"
    );
    assert!(
        status3.contains("malformed") || status3.contains("schema error"),
        "Status must indicate parse failure: {status3}"
    );

    // Case 4: Malformed JSON syntax
    let (res4, status4, reach4) = fetch_bounded_json_detailed::<OllamaTagsResponse>(
        &client,
        &format!("{server_url}/api/tags"),
    );
    assert!(reach4);
    assert!(res4.is_err());
    assert!(status4.contains("malformed"));

    // Case 5: HTTP 500 error
    let (res5, status5, reach5) = fetch_bounded_json_detailed::<OllamaTagsResponse>(
        &client,
        &format!("{server_url}/api/tags"),
    );
    assert!(reach5);
    assert!(res5.is_err());
    assert!(status5.contains("HTTP error 500"));

    // Case 6: Redirect rejection
    let (res6, status6, reach6) = fetch_bounded_json_detailed::<OllamaTagsResponse>(
        &client,
        &format!("{server_url}/api/tags"),
    );
    assert!(reach6);
    assert!(res6.is_err());
    assert!(status6.contains("HTTP error 302"));

    // Case 7: Oversized response (>64KB)
    let (res7, status7, reach7) = fetch_bounded_json_detailed::<OllamaTagsResponse>(
        &client,
        &format!("{server_url}/api/tags"),
    );
    assert!(reach7);
    assert!(res7.is_err());
    assert!(status7.contains("oversized"));

    // Case 8: Timeout handling
    let (res8, status8, _) = fetch_bounded_json_detailed::<OllamaTagsResponse>(
        &client,
        &format!("{server_url}/api/tags"),
    );
    assert!(res8.is_err());
    assert!(
        status8.contains("timed out")
            || status8.contains("timeout")
            || status8.contains("not responding")
    );

    let _ = server_handle.join();
}

// -----------------------------------------------------------------------------
// Test 17: Adversarial Filesystem Fixtures and Boundary Confinement (Item H)
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_adversarial_filesystem_fixtures() {
    let temp_root = unique_test_root("adversarial-fs-test");
    let outside_dir = temp_root.join("outside_target");
    let workspace = temp_root.join("workspace");
    let _ = fs::create_dir_all(&outside_dir);
    let _ = fs::create_dir_all(&workspace);

    // 1. Symlink Traversal Rejection
    let outside_git = outside_dir.join("real_git");
    let _ = fs::create_dir_all(&outside_git);
    fs::write(outside_git.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    let symlink_git = workspace.join(".git");
    std::os::unix::fs::symlink(&outside_git, &symlink_git).expect("create symlink .git");

    let symlink_result = discover_git_repo_in_workspace(&workspace);
    assert!(
        matches!(symlink_result, GitDiscoveryResult::SymlinkRejected),
        "Symlinked .git must be strictly rejected, got: {symlink_result:?}"
    );

    // Clean up symlink
    let _ = fs::remove_file(&symlink_git);

    // 2. Unsupported Worktree Layout (.git is a regular file)
    fs::write(
        &symlink_git,
        b"gitdir: /some/other/path/.git/worktrees/bear\n",
    )
    .unwrap();
    let worktree_result = discover_git_repo_in_workspace(&workspace);
    assert!(
        matches!(
            worktree_result,
            GitDiscoveryResult::UnsupportedWorktreeLayout(_)
        ),
        "Worktree file layout must be reported truthfully as unsupported: {worktree_result:?}"
    );

    // Clean up file
    let _ = fs::remove_file(&symlink_git);

    // 3. Malformed Git Ref (.git/HEAD traversal escape)
    let real_git = workspace.join(".git");
    let _ = fs::create_dir_all(&real_git);
    fs::write(real_git.join("HEAD"), b"ref: ../../../etc/passwd\n").unwrap();
    let malformed_ref_result = discover_git_repo_in_workspace(&workspace);
    if let GitDiscoveryResult::Detected(git) = malformed_ref_result {
        assert!(
            git.branch.is_none(),
            "Traversal escape in ref must not be parsed as branch name"
        );
        assert!(
            git.head_commit.is_none(),
            "Traversal escape in ref must not resolve commit"
        );
    } else {
        panic!("Expected Detected with sanitized None fields, got: {malformed_ref_result:?}");
    }

    // 4. Invalid commit hash (non-hex chars and wrong length)
    fs::write(
        real_git.join("HEAD"),
        b"not_a_valid_40_hex_sha_0123456789abcdef\n",
    )
    .unwrap();
    let invalid_commit_result = discover_git_repo_in_workspace(&workspace);
    if let GitDiscoveryResult::Detected(git) = invalid_commit_result {
        assert!(
            git.head_commit.is_none(),
            "Non-hex commit hash must not be accepted"
        );
    }

    fs::write(
        real_git.join("HEAD"),
        b"1234567890abcdef1234567890abcdef1234567\n",
    )
    .unwrap(); // 39 hex chars
    let short_commit_result = discover_git_repo_in_workspace(&workspace);
    if let GitDiscoveryResult::Detected(git) = short_commit_result {
        assert!(
            git.head_commit.is_none(),
            "39-character hash must not be accepted as valid commit"
        );
    }

    // 5. Authorized Workspace Boundary Confinement (No parent directory escape)
    let nested_root = temp_root.join("nested_repo");
    let parent_git = nested_root.join(".git");
    let child_workspace = nested_root.join("sub_workspace");
    let _ = fs::create_dir_all(&parent_git);
    let _ = fs::create_dir_all(&child_workspace);
    fs::write(parent_git.join("HEAD"), b"ref: refs/heads/main\n").unwrap();

    // Probe child workspace: must NOT escape to parent_git!
    let child_result = discover_git_repo_in_workspace(&child_workspace);
    assert!(
        matches!(child_result, GitDiscoveryResult::NoGitRepository),
        "Workspace probe must be confined strictly to authorized workspace root: {child_result:?}"
    );

    let _ = fs::remove_dir_all(temp_root);
}

// -----------------------------------------------------------------------------
// Test 18: StateMemory Evidence Correctness & Timestamp Verification (Item I)
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_statememory_evidence_fixtures() {
    let now = 1_787_166_600u64;

    // 1. Not Configured
    let unconfigured = StateMemoryRuntimeService::new();
    assert_eq!(
        unconfigured.detailed_connection_state_typed(),
        DetailedConnectionState::NotConfigured
    );

    // 2. Connected and Current
    let mut configured = StateMemoryRuntimeService::with_paths(StateMemoryPaths::from_roots(
        PathBuf::from("/tmp/sm-state"),
        PathBuf::from("/tmp/sm-runtime"),
    ));
    let mut current_snapshot = StateMemorySnapshot {
        protocol: "logiclab-statememory".to_string(),
        schema_version: 1,
        snapshot_id: "snap-test-1".to_string(),
        revision: 100,
        generated_at: "2026-08-19T19:00:00Z".to_string(),
        coverage: std::collections::BTreeMap::new(),
        states: crate::runtime::statememory_protocol::StateMemoryStates::default(),
    };
    current_snapshot.coverage.insert(
        "git".to_string(),
        CollectorCoverage {
            delivery_mode: DeliveryMode::LiveWatched,
            coverage_status: CoverageStatus::Healthy,
            last_success_at: Some("2026-08-19T19:00:00Z".to_string()),
            reason_code: None,
        },
    );
    current_snapshot.coverage.insert(
        "runtimes".to_string(),
        CollectorCoverage {
            delivery_mode: DeliveryMode::Periodic,
            coverage_status: CoverageStatus::Healthy,
            last_success_at: Some("2026-08-19T18:55:00Z".to_string()),
            reason_code: None,
        },
    );
    configured.reconcile_snapshot(current_snapshot.clone(), now);
    assert_eq!(
        configured.detailed_connection_state_typed_at(now),
        DetailedConnectionState::ConnectedAndCurrent
    );

    // 3. Connected but Stale (when all collectors are stale)
    let mut stale_service = StateMemoryRuntimeService::with_paths(StateMemoryPaths::from_roots(
        PathBuf::from("/tmp/sm-state"),
        PathBuf::from("/tmp/sm-runtime"),
    ));
    let mut stale_snapshot = StateMemorySnapshot {
        protocol: "logiclab-statememory".to_string(),
        schema_version: 1,
        snapshot_id: "snap-stale".to_string(),
        revision: 100,
        generated_at: "2026-08-19T18:00:00Z".to_string(),
        coverage: std::collections::BTreeMap::new(),
        states: crate::runtime::statememory_protocol::StateMemoryStates::default(),
    };
    stale_snapshot.coverage.insert(
        "runtimes".to_string(),
        CollectorCoverage {
            delivery_mode: DeliveryMode::Periodic,
            coverage_status: CoverageStatus::Healthy,
            last_success_at: Some("2026-08-19T18:00:00Z".to_string()),
            reason_code: None,
        },
    );
    stale_service.reconcile_snapshot(stale_snapshot, now);
    assert_eq!(
        stale_service.detailed_connection_state_typed_at(now),
        DetailedConnectionState::ConnectedButStale
    );

    // 4. Mixed Collector Freshness (live-watched is current, periodic is stale)
    let stale_time = now + 1500;
    assert_eq!(
        configured.detailed_connection_state_typed_at(stale_time),
        DetailedConnectionState::MixedCollectorFreshness
    );

    // 5. Disconnected with Cached Evidence
    let mut disconnected = StateMemoryRuntimeService::with_paths(StateMemoryPaths::from_roots(
        PathBuf::from("/tmp/sm-state"),
        PathBuf::from("/tmp/sm-runtime"),
    ));
    disconnected.reconcile_snapshot(current_snapshot, now);
    disconnected.mark_disconnected(now + 10);
    assert_eq!(
        disconnected.detailed_connection_state_typed(),
        DetailedConnectionState::DisconnectedWithCachedEvidence
    );

    // 6. Malformed or Incompatible
    let mut incompatible = StateMemoryRuntimeService::with_paths(StateMemoryPaths::from_roots(
        PathBuf::from("/tmp/sm-state"),
        PathBuf::from("/tmp/sm-runtime"),
    ));
    incompatible.mark_incompatible();
    assert_eq!(
        incompatible.detailed_connection_state_typed(),
        DetailedConnectionState::MalformedOrIncompatible
    );

    // 7. Unparseable and Future Timestamp handling
    let mut invalid_service = StateMemoryRuntimeService::with_paths(StateMemoryPaths::from_roots(
        PathBuf::from("/tmp/sm-state"),
        PathBuf::from("/tmp/sm-runtime"),
    ));
    let mut invalid_snapshot = StateMemorySnapshot {
        protocol: "logiclab-statememory".to_string(),
        schema_version: 1,
        snapshot_id: "snap-invalid".to_string(),
        revision: 101,
        generated_at: "not-a-timestamp".to_string(),
        coverage: std::collections::BTreeMap::new(),
        states: crate::runtime::statememory_protocol::StateMemoryStates::default(),
    };
    invalid_snapshot.coverage.insert(
        "bad_time".to_string(),
        CollectorCoverage {
            delivery_mode: DeliveryMode::Periodic,
            coverage_status: CoverageStatus::Healthy,
            last_success_at: Some("invalid-date-string".to_string()),
            reason_code: None,
        },
    );
    invalid_service.reconcile_snapshot(invalid_snapshot, now);
    assert_eq!(
        invalid_service.freshness_for("bad_time"),
        EvidenceFreshness::Invalid,
        "Unparseable timestamp must produce EvidenceFreshness::Invalid"
    );

    // Future timestamp (> now + 300s)
    let mut future_service = StateMemoryRuntimeService::with_paths(StateMemoryPaths::from_roots(
        PathBuf::from("/tmp/sm-state"),
        PathBuf::from("/tmp/sm-runtime"),
    ));
    let mut future_snapshot = StateMemorySnapshot {
        protocol: "logiclab-statememory".to_string(),
        schema_version: 1,
        snapshot_id: "snap-future".to_string(),
        revision: 102,
        generated_at: "2099-01-01T00:00:00Z".to_string(),
        coverage: std::collections::BTreeMap::new(),
        states: crate::runtime::statememory_protocol::StateMemoryStates::default(),
    };
    future_snapshot.coverage.insert(
        "future_collector".to_string(),
        CollectorCoverage {
            delivery_mode: DeliveryMode::Periodic,
            coverage_status: CoverageStatus::Healthy,
            last_success_at: Some("2099-01-01T00:00:00Z".to_string()),
            reason_code: None,
        },
    );
    future_service.reconcile_snapshot(future_snapshot, now);
    assert_eq!(
        future_service.freshness_for("future_collector"),
        EvidenceFreshness::Invalid,
        "Future timestamp must produce EvidenceFreshness::Invalid"
    );

    // 8. Containment probe host.check: when snapshot is None, never claims cached evidence
    let empty_sm = StateMemoryRuntimeService::with_paths(StateMemoryPaths::from_roots(
        PathBuf::from("/tmp/sm-state"),
        PathBuf::from("/tmp/sm-runtime"),
    ));
    let probe_out = crate::runtime::containment_probe::LinuxContainmentProbe::new()
        .render_host_compatibility_report_with_statememory(Some(&empty_sm));
    assert!(
        !probe_out.contains("validated cached snapshot"),
        "host.check must not claim validated cached evidence when no snapshot exists"
    );
}

// -----------------------------------------------------------------------------
// Test 19: Production inspect_local_intelligence + render() HTTP & Loopback Tests
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_02c_local_intelligence_production_http_and_redaction() {
    use crate::ai::provider::OllamaProvider;
    use crate::runtime::local_intelligence::{EndpointStatus, InventoryState};
    use std::collections::HashMap;

    // 1. Real loopback mock server: populated /api/tags + populated /api/ps (resident configured model)
    let listener1 = TcpListener::bind("127.0.0.1:0").expect("bind mock 1");
    let port1 = listener1.local_addr().unwrap().port();
    let handle1 = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = match listener1.accept() {
                Ok(c) => c,
                Err(_) => break,
            };
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.starts_with("GET /api/tags ") {
                r#"{"models":[{"name":"qwen3.5:9b-q4_K_M","model":"qwen3.5:9b-q4_K_M","size":5000000000}]}"#
            } else if req.starts_with("GET /api/ps ") {
                r#"{"models":[{"name":"qwen3.5:9b-q4_K_M","model":"qwen3.5:9b-q4_K_M","size":5000000000,"size_vram":4500000000}]}"#
            } else {
                r#"{"error":"unexpected"}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let root1 = unique_test_root("02c-local-intel-resident");
    let cfg1 = RuntimeHostConfig {
        state_root: root1.join("state"),
        statememory_paths: StateMemoryPaths::from_roots(
            root1.join("sm-state"),
            root1.join("sm-runtime"),
        ),
    };
    let provider1 = Arc::new(
        OllamaProvider::with_endpoint(
            "qwen3.5:9b-q4_K_M",
            format!("http://127.0.0.1:{port1}"),
            std::time::Duration::from_secs(2),
        )
        .expect("ollama provider"),
    );
    let host1 = RuntimeHost::new_for_test(cfg1, provider1).expect("host1");
    let report1 = inspect_local_intelligence(host1.runtime());
    let rendered1 = report1.render();
    assert_eq!(report1.endpoint_status, EndpointStatus::Reachable);
    assert!(report1.configured_model_installed);
    assert!(report1.configured_model_resident);
    assert!(rendered1.contains("RESIDENT IN MEMORY"));
    assert!(rendered1.contains("inference unverified"));
    assert!(rendered1.contains("VRAM:"));
    let _ = handle1.join();
    let _ = fs::remove_dir_all(root1);

    // 2. Malformed model record (missing name/model) must be rejected as Unknown, NOT Absent
    let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind mock 2");
    let port2 = listener2.local_addr().unwrap().port();
    let handle2 = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = match listener2.accept() {
                Ok(c) => c,
                Err(_) => break,
            };
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.starts_with("GET /api/tags ") {
                r#"{"models":[{"size":1234}]}"#
            } else {
                r#"{"models":[]}"#
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let root2 = unique_test_root("02c-local-intel-malformed");
    let cfg2 = RuntimeHostConfig {
        state_root: root2.join("state"),
        statememory_paths: StateMemoryPaths::from_roots(
            root2.join("sm-state"),
            root2.join("sm-runtime"),
        ),
    };
    let provider2 = Arc::new(
        OllamaProvider::with_endpoint(
            "qwen3.5:9b-q4_K_M",
            format!("http://127.0.0.1:{port2}"),
            std::time::Duration::from_secs(2),
        )
        .expect("ollama provider"),
    );
    let host2 = RuntimeHost::new_for_test(cfg2, provider2).expect("host2");
    let report2 = inspect_local_intelligence(host2.runtime());
    let rendered2 = report2.render();
    assert!(
        matches!(report2.installed_models, InventoryState::Unknown(_)),
        "Malformed model record must produce Unknown, got: {:?}",
        report2.installed_models
    );
    assert_eq!(report2.resident_models, InventoryState::Absent);
    assert!(
        !rendered2.contains("0 models installed in local provider storage [verified empty]"),
        "Malformed record must not render as verified empty: {rendered2}"
    );
    assert!(rendered2.contains("INSTALLATION UNKNOWN"));
    let _ = handle2.join();
    let _ = fs::remove_dir_all(root2);

    // 3. Independent evaluation of /api/tags (HTTP 500) and /api/ps (valid resident model)
    let listener3 = TcpListener::bind("127.0.0.1:0").expect("bind mock 3");
    let port3 = listener3.local_addr().unwrap().port();
    let seen_paths = Arc::new(std::sync::Mutex::new(HashMap::<String, usize>::new()));
    let seen_clone = seen_paths.clone();
    let handle3 = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = match listener3.accept() {
                Ok(c) => c,
                Err(_) => break,
            };
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("").to_string();
            *seen_clone
                .lock()
                .unwrap()
                .entry(first_line.clone())
                .or_insert(0) += 1;
            let resp = if first_line.starts_with("GET /api/tags ") {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nerror".to_string()
            } else {
                let body = r#"{"models":[{"name":"qwen3.5:9b-q4_K_M","model":"qwen3.5:9b-q4_K_M","size":5000000000,"size_vram":4000000000}]}"#;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            };
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let root3 = unique_test_root("02c-local-intel-independent");
    let cfg3 = RuntimeHostConfig {
        state_root: root3.join("state"),
        statememory_paths: StateMemoryPaths::from_roots(
            root3.join("sm-state"),
            root3.join("sm-runtime"),
        ),
    };
    let provider3 = Arc::new(
        OllamaProvider::with_endpoint(
            "qwen3.5:9b-q4_K_M",
            format!("http://127.0.0.1:{port3}"),
            std::time::Duration::from_secs(2),
        )
        .expect("ollama provider"),
    );
    let host3 = RuntimeHost::new_for_test(cfg3, provider3).expect("host3");
    let report3 = inspect_local_intelligence(host3.runtime());
    let rendered3 = report3.render();
    assert!(matches!(
        report3.installed_models,
        InventoryState::Unknown(_)
    ));
    assert!(matches!(
        report3.resident_models,
        InventoryState::Present(_)
    ));
    assert!(report3.configured_model_resident);
    assert!(rendered3.contains("RESIDENT IN MEMORY (INSTALLATION INVENTORY UNKNOWN)"));
    assert!(rendered3.contains("HTTP error 500"));
    let _ = handle3.join();
    assert!(
        seen_paths
            .lock()
            .unwrap()
            .keys()
            .any(|k| k.starts_with("GET /api/ps ")),
        "/api/ps must still be probed independently when /api/tags returns HTTP 500"
    );
    let _ = fs::remove_dir_all(root3);

    // 4. Rejected endpoint configurations must NOT be described as offline daemons or leak secrets
    let rejected_urls = [
        "http://192.168.1.50:11434",
        "http://0.0.0.0:11434",
        "http://admin:supersecret@127.0.0.1:11434?token=leak#frag",
    ];
    for (idx, bad_url) in rejected_urls.iter().enumerate() {
        let root_r = unique_test_root(&format!("02c-local-intel-rejected-{idx}"));
        let cfg_r = RuntimeHostConfig {
            state_root: root_r.join("state"),
            statememory_paths: StateMemoryPaths::from_roots(
                root_r.join("sm-state"),
                root_r.join("sm-runtime"),
            ),
        };
        let provider_r = Arc::new(
            OllamaProvider::with_endpoint(
                "qwen3.5:9b-q4_K_M",
                *bad_url,
                std::time::Duration::from_secs(1),
            )
            .expect("provider stores endpoint for runtime validation"),
        );
        let host_r = RuntimeHost::new_for_test(cfg_r, provider_r).expect("host_r");
        let report_r = inspect_local_intelligence(host_r.runtime());
        let rendered_r = report_r.render();
        assert!(
            matches!(
                report_r.endpoint_status,
                EndpointStatus::RejectedConfiguration(_)
            ),
            "Expected RejectedConfiguration for {bad_url}, got {:?}",
            report_r.endpoint_status
        );
        assert!(rendered_r.contains("REJECTED CONFIGURATION"));
        assert!(!rendered_r.contains("daemon is offline"));
        assert!(!rendered_r.contains("supersecret"));
        assert!(!rendered_r.contains("token=leak"));
        assert!(!rendered_r.contains("#frag"));
        let _ = fs::remove_dir_all(root_r);
    }
}

// -----------------------------------------------------------------------------
// Test 20: Descriptor-Relative Filesystem Containment (openat + FIFO + Symlinks)
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_02c_descriptor_relative_filesystem_containment() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let temp_root = unique_test_root("02c-descriptor-fs");
    let outside_dir = temp_root.join("outside");
    let workspace = temp_root.join("workspace");
    fs::create_dir_all(outside_dir.join("heads")).unwrap();
    fs::write(
        outside_dir.join("heads/main"),
        b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    )
    .unwrap();
    fs::write(outside_dir.join("secret_head"), b"ref: refs/heads/main\n").unwrap();

    // 1. Intermediate directory symlink: .git/refs -> outside_dir
    let git_dir = workspace.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    std::os::unix::fs::symlink(&outside_dir, git_dir.join("refs")).unwrap();

    let res_interm = discover_git_repo_in_workspace(&workspace);
    assert!(
        matches!(res_interm, GitDiscoveryResult::SymlinkRejected),
        "Intermediate symlink .git/refs must be rejected, got: {res_interm:?}"
    );
    fs::remove_file(git_dir.join("refs")).unwrap();

    // 2. Deeper intermediate directory symlink: .git/refs/heads -> outside_dir/heads
    fs::create_dir_all(git_dir.join("refs")).unwrap();
    std::os::unix::fs::symlink(outside_dir.join("heads"), git_dir.join("refs/heads")).unwrap();
    let res_nested = discover_git_repo_in_workspace(&workspace);
    assert!(
        matches!(res_nested, GitDiscoveryResult::SymlinkRejected),
        "Nested intermediate symlink .git/refs/heads must be rejected, got: {res_nested:?}"
    );
    fs::remove_file(git_dir.join("refs/heads")).unwrap();

    // 3. Final ref file symlink: .git/refs/heads/main -> outside_dir/heads/main
    fs::create_dir_all(git_dir.join("refs/heads")).unwrap();
    std::os::unix::fs::symlink(
        outside_dir.join("heads/main"),
        git_dir.join("refs/heads/main"),
    )
    .unwrap();
    let res_leaf_ref = discover_git_repo_in_workspace(&workspace);
    assert!(
        matches!(res_leaf_ref, GitDiscoveryResult::SymlinkRejected),
        "Symlinked ref file .git/refs/heads/main must be rejected, got: {res_leaf_ref:?}"
    );
    fs::remove_file(git_dir.join("refs/heads/main")).unwrap();

    // 4. Symlinked .git/HEAD
    fs::remove_file(git_dir.join("HEAD")).unwrap();
    std::os::unix::fs::symlink(outside_dir.join("secret_head"), git_dir.join("HEAD")).unwrap();
    let res_head_sym = discover_git_repo_in_workspace(&workspace);
    assert!(
        matches!(res_head_sym, GitDiscoveryResult::SymlinkRejected),
        "Symlinked .git/HEAD must be rejected, got: {res_head_sym:?}"
    );
    fs::remove_file(git_dir.join("HEAD")).unwrap();

    // 5. Symlinked workspace root
    let symlink_ws = temp_root.join("workspace_link");
    std::os::unix::fs::symlink(&workspace, &symlink_ws).unwrap();
    let res_ws_sym = discover_git_repo_in_workspace(&symlink_ws);
    assert!(
        matches!(res_ws_sym, GitDiscoveryResult::SymlinkRejected),
        "Symlinked workspace root must be rejected, got: {res_ws_sym:?}"
    );

    // 6. Named FIFO at .git/HEAD must not hang and must return AccessError
    let head_fifo = git_dir.join("HEAD");
    let c_fifo = CString::new(head_fifo.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo should succeed");
    let res_fifo = discover_git_repo_in_workspace(&workspace);
    assert!(
        matches!(res_fifo, GitDiscoveryResult::AccessError(_)),
        "FIFO at .git/HEAD must be rejected as nonregular file, got: {res_fifo:?}"
    );
    fs::remove_file(&head_fifo).unwrap();

    // 7. Valid standard .git repo inside workspace succeeds
    fs::write(&head_fifo, b"ref: refs/heads/qual-branch\n").unwrap();
    fs::write(
        git_dir.join("refs/heads/qual-branch"),
        b"1111111111111111111111111111111111111111\n",
    )
    .unwrap();
    let res_ok = discover_git_repo_in_workspace(&workspace);
    match res_ok {
        GitDiscoveryResult::Detected(git) => {
            assert_eq!(git.branch.as_deref(), Some("qual-branch"));
            assert_eq!(
                git.head_commit.as_deref(),
                Some("1111111111111111111111111111111111111111")
            );
        }
        other => panic!("Expected Detected for valid standard .git repo, got: {other:?}"),
    }

    let _ = fs::remove_dir_all(temp_root);
}

// -----------------------------------------------------------------------------
// Test 21: Canonical Workspace Identity Resolution & Fail-Closed Boundaries
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_02c_canonical_workspace_identity_resolution() {
    use crate::runtime::database::{FileStateStorage, StateStorage};
    use crate::runtime::project_awareness::{
        WorkspaceMatchBasis, WorkspaceResolution, resolve_authorized_workspace,
    };
    use crate::runtime::project_memory::{
        MemorySource, ProjectIdentity, ProjectMemory, ProjectMemoryEntry, ProjectMemoryIndex,
        ProjectMemoryKind,
    };
    use crate::runtime::workspace_context::WorkspaceContextState;
    use std::collections::BTreeMap;

    let temp_root = unique_test_root("02c-workspace-id");
    let ws_root = temp_root.join("WorkbenchOS");
    fs::create_dir_all(ws_root.join(".git/refs/heads")).unwrap();
    fs::write(ws_root.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        ws_root.join(".git/refs/heads/main"),
        b"2222222222222222222222222222222222222222\n",
    )
    .unwrap();

    let state_root = temp_root.join("state");
    fs::create_dir_all(&state_root).unwrap();
    let storage = FileStateStorage::new(&state_root);

    let mut projects = BTreeMap::new();
    projects.insert(
        ws_root.to_string_lossy().into_owned(),
        "project-000001".to_string(),
    );
    storage
        .save_project_memory_index(&ProjectMemoryIndex {
            schema_version: 1,
            next_project_sequence: 2,
            projects,
        })
        .unwrap();
    storage
        .save_project_memory(&ProjectMemory {
            schema_version: 1,
            project: ProjectIdentity {
                id: "project-000001".to_string(),
                name: "WorkbenchOS".to_string(),
                root_path: ws_root.to_string_lossy().into_owned(),
                approved_at: 1_787_124_403,
            },
            next_memory_sequence: 2,
            active: vec![ProjectMemoryEntry {
                id: "memory-000001".to_string(),
                kind: ProjectMemoryKind::CompletedMilestone,
                content: "Canonical workspace authority verified".to_string(),
                created_at: 1_787_124_554,
                source: MemorySource::ExplicitUserCommand,
                supersedes: None,
            }],
            archived: vec![],
        })
        .unwrap();
    storage
        .save_workspace_context(&WorkspaceContextState {
            active_project: Some("WorkbenchOS".to_string()),
            current_task: Some("qualify-02c".to_string()),
        })
        .unwrap();

    let cfg = RuntimeHostConfig {
        state_root: state_root.clone(),
        statememory_paths: StateMemoryPaths::from_roots(
            temp_root.join("sm-state"),
            temp_root.join("sm-runtime"),
        ),
    };
    let mut host =
        RuntimeHost::new_for_test(cfg, Arc::new(MockAIProvider::new("mock"))).expect("host");
    host.start().expect("host start");

    // 1. Workstation scenario: active_project = "WorkbenchOS" resolves cleanly via unique approved name
    let resolved = resolve_authorized_workspace(host.runtime().state_manager());
    match resolved {
        WorkspaceResolution::Resolved(r) => {
            assert_eq!(r.memory.project.id, "project-000001");
            assert_eq!(r.root_path, ws_root);
            assert_eq!(r.basis, WorkspaceMatchBasis::UniqueApprovedProjectName);
        }
        other => panic!("Expected Resolved workspace, got: {other:?}"),
    }

    let rendered = render_development_project_awareness(host.runtime());
    assert!(rendered.contains("Canonical project ID: project-000001"));
    assert!(rendered.contains("2222222222222222222222222222222222222222"));
    assert!(rendered.contains("Canonical workspace authority verified"));
    assert!(rendered.contains("project-000001 | name: WorkbenchOS"));
    assert!(rendered.contains("[ACTIVE]"));
    assert!(rendered.contains("Future worker execution authority is separate"));

    // 2. Direct canonical ID match
    host.runtime_mut()
        .state_manager_mut()
        .set_active_project("project-000001")
        .unwrap();
    let resolved_by_id = resolve_authorized_workspace(host.runtime().state_manager());
    assert!(matches!(
        resolved_by_id,
        WorkspaceResolution::Resolved(r) if r.basis == WorkspaceMatchBasis::CanonicalProjectId
    ));
    host.stop();
    drop(host);

    // 3. Ambiguous approved project names must fail closed
    let ws_root_2 = temp_root.join("WorkbenchOS-dup");
    fs::create_dir_all(&ws_root_2).unwrap();
    let mut dup_projects = BTreeMap::new();
    dup_projects.insert(
        ws_root.to_string_lossy().into_owned(),
        "project-000001".to_string(),
    );
    dup_projects.insert(
        ws_root_2.to_string_lossy().into_owned(),
        "project-000002".to_string(),
    );
    storage
        .save_project_memory_index(&ProjectMemoryIndex {
            schema_version: 1,
            next_project_sequence: 3,
            projects: dup_projects,
        })
        .unwrap();
    storage
        .save_project_memory(&ProjectMemory {
            schema_version: 1,
            project: ProjectIdentity {
                id: "project-000002".to_string(),
                name: "WorkbenchOS".to_string(),
                root_path: ws_root_2.to_string_lossy().into_owned(),
                approved_at: 1_787_124_500,
            },
            next_memory_sequence: 1,
            active: vec![],
            archived: vec![],
        })
        .unwrap();
    storage
        .save_workspace_context(&WorkspaceContextState {
            active_project: Some("WorkbenchOS".to_string()),
            current_task: None,
        })
        .unwrap();

    let cfg_dup = RuntimeHostConfig {
        state_root: state_root.clone(),
        statememory_paths: StateMemoryPaths::from_roots(
            temp_root.join("sm-state-2"),
            temp_root.join("sm-runtime-2"),
        ),
    };
    let mut host_dup = RuntimeHost::new_for_test(cfg_dup, Arc::new(MockAIProvider::new("mock")))
        .expect("host_dup");
    host_dup.start().expect("host_dup start");
    let ambig = resolve_authorized_workspace(host_dup.runtime().state_manager());
    assert!(
        matches!(ambig, WorkspaceResolution::Ambiguous { .. }),
        "Duplicate approved project names must fail closed as Ambiguous, got: {ambig:?}"
    );
    let rendered_dup = render_development_project_awareness(host_dup.runtime());
    assert!(rendered_dup.contains("fail-closed"));
    assert!(rendered_dup.contains("No approved project memory for the current project"));
    host_dup.stop();
    drop(host_dup);

    // 4. Unapproved name matching only basename/cwd fails closed
    fs::remove_file(state_root.join("project_memory/project-000001.json")).unwrap();
    fs::remove_file(state_root.join("project_memory/project-000002.json")).unwrap();
    let cfg_missing = RuntimeHostConfig {
        state_root: state_root.clone(),
        statememory_paths: StateMemoryPaths::from_roots(
            temp_root.join("sm-state-3"),
            temp_root.join("sm-runtime-3"),
        ),
    };
    let mut host_missing =
        RuntimeHost::new_for_test(cfg_missing, Arc::new(MockAIProvider::new("mock")))
            .expect("host_missing");
    host_missing.start().expect("host_missing start");
    let unres = resolve_authorized_workspace(host_missing.runtime().state_manager());
    assert!(
        matches!(unres, WorkspaceResolution::Unresolved { .. }),
        "Missing approved ProjectMemory record must fail closed, got: {unres:?}"
    );
    host_missing.stop();

    let _ = fs::remove_dir_all(temp_root);
}

// -----------------------------------------------------------------------------
// Test 22: Truthful Capability Reporting Without Blanket Healthy Claims
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_02c_capability_truthfulness() {
    let (mut host, root) = create_test_host("02c-cap-truthfulness");
    host.start().expect("start");
    let rendered = crate::cli::help::render_truthful_capabilities(host.runtime());

    assert!(!rendered.contains("Active runtime services are operating normally."));
    assert!(rendered.contains(
        "Registered operation support is distinct from verified live dependency availability"
    ));
    assert!(rendered.contains("Registered Operations:"));
    assert!(rendered.contains("registered: HEALTHY"));
    assert!(rendered.contains("PermissionDenied - Gated in DP1"));
    assert!(rendered.contains("[static DP1 scope declaration]"));

    let _ = fs::remove_dir_all(root);
}

// -----------------------------------------------------------------------------
// Test 23: 8-Dimension Immutability & Meaningful Intent/Evidence Verification
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_02c_eight_dimension_immutability_and_meaningful_evidence() {
    use crate::ai::provider::OllamaProvider;
    use crate::runtime::database::{FileStateStorage, StateStorage};
    use crate::runtime::project_memory::{
        MemorySource, ProjectIdentity, ProjectMemory, ProjectMemoryEntry, ProjectMemoryIndex,
        ProjectMemoryKind,
    };
    use crate::runtime::workspace_context::WorkspaceContextState;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    fn snapshot_tree_hashes(dir: &Path) -> BTreeMap<PathBuf, String> {
        let mut out = BTreeMap::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(cur) = stack.pop() {
            if let Ok(entries) = fs::read_dir(&cur) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.is_file() {
                        let bytes = fs::read(&p).unwrap();
                        let digest = format!("{:x}", Sha256::digest(&bytes));
                        out.insert(p, digest);
                    }
                }
            }
        }
        out
    }

    // Start local loopback mock Ollama server
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ollama");
    let port = listener.local_addr().unwrap().port();
    let server_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server_stop_bg = server_stop.clone();
    let _ = listener.set_nonblocking(true);
    let server_handle = thread::spawn(move || {
        while !server_stop_bg.load(std::sync::atomic::Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 1024];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.starts_with("GET /api/tags ") {
                        r#"{"models":[{"name":"qwen3.5:9b-q4_K_M","model":"qwen3.5:9b-q4_K_M","size":5000000000}]}"#
                    } else {
                        r#"{"models":[]}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let root = unique_test_root("02c-8dim-immutability");
    let ws_root = root.join("workspace/WorkbenchOS");
    fs::create_dir_all(ws_root.join(".git/refs/heads")).unwrap();
    fs::write(ws_root.join(".git/HEAD"), b"ref: refs/heads/qual-branch\n").unwrap();
    fs::write(
        ws_root.join(".git/refs/heads/qual-branch"),
        b"3333333333333333333333333333333333333333\n",
    )
    .unwrap();

    let state_root = root.join("state");
    fs::create_dir_all(&state_root).unwrap();
    let storage = FileStateStorage::new(&state_root);
    let mut projects = BTreeMap::new();
    projects.insert(
        ws_root.to_string_lossy().into_owned(),
        "project-000001".to_string(),
    );
    storage
        .save_project_memory_index(&ProjectMemoryIndex {
            schema_version: 1,
            next_project_sequence: 2,
            projects,
        })
        .unwrap();
    storage
        .save_project_memory(&ProjectMemory {
            schema_version: 1,
            project: ProjectIdentity {
                id: "project-000001".to_string(),
                name: "WorkbenchOS".to_string(),
                root_path: ws_root.to_string_lossy().into_owned(),
                approved_at: 1_787_124_403,
            },
            next_memory_sequence: 2,
            active: vec![ProjectMemoryEntry {
                id: "memory-000001".to_string(),
                kind: ProjectMemoryKind::CompletedMilestone,
                content: "BEAR resource authority established".to_string(),
                created_at: 1_787_124_554,
                source: MemorySource::ExplicitUserCommand,
                supersedes: None,
            }],
            archived: vec![],
        })
        .unwrap();
    storage
        .save_workspace_context(&WorkspaceContextState {
            active_project: Some("WorkbenchOS".to_string()),
            current_task: None,
        })
        .unwrap();

    let sm_state_dir = root.join("sm-state");
    fs::create_dir_all(sm_state_dir.join("export")).unwrap();
    fs::write(
        sm_state_dir.join("export/current-v1.json"),
        include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json"),
    )
    .unwrap();

    let cfg = RuntimeHostConfig {
        state_root: state_root.clone(),
        statememory_paths: StateMemoryPaths::from_roots(sm_state_dir, root.join("sm-runtime")),
    };
    let backend = Box::new(IsolatedTestCapsuleUnitBackend::default());
    let launched_units = backend.launched_units.clone();
    let provider = Arc::new(
        OllamaProvider::with_endpoint(
            "qwen3.5:9b-q4_K_M",
            format!("http://127.0.0.1:{port}"),
            std::time::Duration::from_secs(2),
        )
        .expect("ollama provider"),
    );
    let mut host =
        RuntimeHost::new_for_test_with_backend(cfg, provider.clone(), backend).expect("host");
    host.start().expect("start");

    let initial_workspace = host.runtime().workspace_context().clone();
    let initial_config = host.runtime().configuration().clone();
    let initial_project_memory = host.runtime().project_memory().cloned();
    let initial_project_index = host
        .runtime()
        .state_manager()
        .project_memory_index()
        .clone();
    let initial_disk_hashes = snapshot_tree_hashes(&state_root);

    let checks = [
        (
            "What hardware is installed on my computer?",
            "I understood this as: hardware.show",
            "RUNTIME MANAGED RESOURCE BUDGETS",
        ),
        (
            "What do you know about my development projects?",
            "I understood this as: memory.project.show",
            "3333333333333333333333333333333333333333",
        ),
        (
            "Is StateMemory connected and what information does it provide?",
            "I understood this as: statememory.status",
            "Disconnected with validated cached evidence",
        ),
        (
            "What local AI models are available on my computer?",
            "I understood this as: models.list",
            "INSTALLED (COLD)",
        ),
        (
            "What can you currently help me with?",
            "I understood this as: help",
            "PermissionDenied - Gated in DP1",
        ),
    ];

    // Terminal path
    for (q, expected_route, expected_evidence) in checks {
        let CliInput::Ai(cmd) = parse_cli_input(q) else {
            panic!("Expected CliInput::Ai for {q}");
        };
        let HybridRoute::Handled(out) = route_ai_input(cmd, host.runtime_mut(), provider.as_ref())
        else {
            panic!("Expected HybridRoute::Handled for {q}");
        };
        assert!(
            out.contains(expected_route),
            "Route mismatch for '{q}': {out}"
        );
        assert!(
            out.contains(expected_evidence),
            "Evidence mismatch for '{q}': {out}"
        );
    }

    // Surface path
    for (idx, (q, expected_route, expected_evidence)) in checks.iter().enumerate() {
        let resp = handle_surface_chat(&mut host, surface_req(&format!("qual-02c-{idx}"), q));
        assert_eq!(resp.status, SurfaceResponseStatus::Ok);
        assert_eq!(resp.kind, SurfaceResponseKind::Handled);
        assert!(resp.text.contains(expected_route));
        assert!(resp.text.contains(expected_evidence));
    }

    // Verify all 8 immutability dimensions
    assert_eq!(host.runtime().capsule_manager().attempted_launches(), 0);
    assert_eq!(launched_units.lock().unwrap().len(), 0);
    assert_eq!(host.runtime().capsule_manager().active_count(), 0);
    assert!(host.runtime().pending_approval().is_none());
    assert_eq!(host.runtime().workspace_context(), &initial_workspace);
    assert_eq!(host.runtime().configuration(), &initial_config);
    assert_eq!(
        host.runtime().project_memory().cloned(),
        initial_project_memory
    );
    assert_eq!(
        host.runtime().state_manager().project_memory_index(),
        &initial_project_index
    );
    assert_eq!(
        snapshot_tree_hashes(&state_root),
        initial_disk_hashes,
        "On-disk persistent state must remain byte-for-byte identical after informational queries"
    );

    server_stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = server_handle.join();
    let _ = fs::remove_dir_all(root);
}

// -----------------------------------------------------------------------------
// Test 24: Workspace-Root Ancestor Containment (Symlinks & World-Writable Dirs)
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_03_workspace_ancestor_containment() {
    let temp_root = unique_test_root("03-ancestor-containment");
    let real_parent = temp_root.join("real_parent");
    let real_ws = real_parent.join("ws");
    fs::create_dir_all(real_ws.join(".git/refs/heads")).unwrap();
    fs::write(real_ws.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        real_ws.join(".git/refs/heads/main"),
        b"4444444444444444444444444444444444444444\n",
    )
    .unwrap();

    // 1. Valid user-owned ancestor chain under sticky /tmp succeeds
    let res_ok = discover_git_repo_in_workspace(&real_ws);
    assert!(
        matches!(res_ok, GitDiscoveryResult::Detected(_)),
        "Valid ancestor chain should succeed, got: {res_ok:?}"
    );

    // 2. Symlinked ancestor directory above workspace_root must be rejected
    let sym_parent = temp_root.join("sym_parent");
    std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();
    let sym_ws = sym_parent.join("ws");
    let res_sym_anc = discover_git_repo_in_workspace(&sym_ws);
    assert!(
        matches!(res_sym_anc, GitDiscoveryResult::SymlinkRejected),
        "Symlinked ancestor above workspace_root must be rejected, got: {res_sym_anc:?}"
    );

    // 3. World-writable non-sticky (0o777) ancestor directory must be rejected
    let ww_parent = temp_root.join("world_writable_parent");
    let ww_ws = ww_parent.join("ws");
    fs::create_dir_all(ww_ws.join(".git")).unwrap();
    fs::write(ww_ws.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::set_permissions(&ww_parent, fs::Permissions::from_mode(0o777)).unwrap();
    let res_ww = discover_git_repo_in_workspace(&ww_ws);
    assert!(
        matches!(res_ww, GitDiscoveryResult::AccessError(ref msg) if msg.contains("untrusted ancestor")),
        "World-writable non-sticky ancestor must fail closed, got: {res_ww:?}"
    );
    fs::set_permissions(&ww_parent, fs::Permissions::from_mode(0o755)).unwrap();

    // 4. Shared sticky temp root (/tmp) itself must NEVER be trusted as a workspace root
    let res_tmp_root = discover_git_repo_in_workspace(&std::env::temp_dir());
    assert!(
        matches!(res_tmp_root, GitDiscoveryResult::AccessError(ref msg) if msg.contains("untrusted ancestor")),
        "System temp dir itself must fail closed as workspace root, got: {res_tmp_root:?}"
    );

    // 5. Exclusive User Private Group (UPG) parser must allow sole-member UPG and reject shared groups
    let passwd_sole =
        "alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n";
    let group_sole = "alice:x:1000:\nbob:x:1001:\n";
    let group_sole_explicit = "alice:x:1000:alice\nbob:x:1001:\n";
    let group_shared_supp = "alice:x:1000:alice,bob\nbob:x:1001:\n";
    let passwd_shared_primary =
        "alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1000::/home/bob:/bin/bash\n";

    assert!(
        crate::runtime::project_awareness::parse_exclusive_user_private_group(
            passwd_sole,
            group_sole,
            1000,
            1000
        )
    );
    assert!(
        crate::runtime::project_awareness::parse_exclusive_user_private_group(
            passwd_sole,
            group_sole_explicit,
            1000,
            1000
        )
    );
    assert!(
        !crate::runtime::project_awareness::parse_exclusive_user_private_group(
            passwd_sole,
            group_shared_supp,
            1000,
            1000
        )
    );
    assert!(
        !crate::runtime::project_awareness::parse_exclusive_user_private_group(
            passwd_shared_primary,
            group_sole,
            1000,
            1000
        )
    );
    assert!(
        !crate::runtime::project_awareness::parse_exclusive_user_private_group(
            passwd_sole,
            "root:x:0:\n",
            1000,
            0
        )
    );
    assert!(
        !crate::runtime::project_awareness::parse_exclusive_user_private_group(
            passwd_sole,
            "bob:x:1001:\n",
            1000,
            2000
        )
    );

    let _ = fs::remove_dir_all(temp_root);
}

// -----------------------------------------------------------------------------
// Test 25: Standalone Operation Without AI Provider (DisabledAIProvider) & First-Run
// -----------------------------------------------------------------------------
#[test]
fn test_qualification_03_disabled_ai_provider_and_first_run() {
    use crate::ai::provider::DisabledAIProvider;
    use crate::runtime::first_run::FirstRunAdvisor;
    use crate::runtime::local_intelligence::EndpointStatus;

    let root = unique_test_root("03-no-ai-provider");
    let state_root = root.join("state");
    let cfg = RuntimeHostConfig {
        state_root: state_root.clone(),
        statememory_paths: StateMemoryPaths::from_roots(
            root.join("sm-state"),
            root.join("sm-runtime"),
        ),
    };

    assert!(FirstRunAdvisor::is_first_run_at(&state_root));
    let provider = Arc::new(DisabledAIProvider);
    let mut host = RuntimeHost::new_for_test(cfg, provider.clone()).expect("host");
    host.start().expect("start");
    assert!(!FirstRunAdvisor::is_first_run_at(&state_root));

    let welcome = FirstRunAdvisor::render_welcome_with_runtime(host.runtime());
    assert!(welcome.contains("DISABLED / UNREGISTERED"));
    assert!(welcome.contains("0.2.0-dp1-alpha.1"));

    let report = inspect_local_intelligence(host.runtime());
    assert!(!report.provider_configured);
    assert_eq!(report.endpoint_status, EndpointStatus::Unregistered);
    let rendered_models = report.render();
    assert!(rendered_models.contains("NO PROVIDER CONFIGURED"));

    let cap_out = crate::cli::help::render_truthful_capabilities(host.runtime());
    assert!(cap_out.contains("BEAR_AI_PROVIDER=none"));

    // All 5 dogfooding questions still succeed deterministically on Terminal & Surface
    for (idx, q) in [
        "What hardware is installed on my computer?",
        "What do you know about my development projects?",
        "Is StateMemory connected and what information does it provide?",
        "What local AI models are available on my computer?",
        "What can you currently help me with?",
    ]
    .iter()
    .enumerate()
    {
        let CliInput::Ai(cmd) = parse_cli_input(q) else {
            panic!("Expected CliInput::Ai");
        };
        let HybridRoute::Handled(term_out) =
            route_ai_input(cmd, host.runtime_mut(), provider.as_ref())
        else {
            panic!("Expected deterministic Terminal route for '{q}' without AI provider");
        };
        assert!(!term_out.is_empty());

        let surf_resp = handle_surface_chat(&mut host, surface_req(&format!("noai-{idx}"), q));
        assert_eq!(surf_resp.status, SurfaceResponseStatus::Ok);
        assert_eq!(surf_resp.kind, SurfaceResponseKind::Handled);
    }

    host.stop();
    let _ = fs::remove_dir_all(root);
}
