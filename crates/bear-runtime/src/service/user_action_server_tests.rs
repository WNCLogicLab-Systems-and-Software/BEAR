use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::ai::provider::MockAIProvider;
use crate::runtime::StateMemoryPaths;
use crate::service::protocol::{REQUEST_CONTRACT, REQUEST_TYPE_CHAT_SUBMIT, RESPONSE_CONTRACT};
use crate::service::runtime_host::{RuntimeHost, RuntimeHostConfig};
use crate::service::server::SurfaceServer;
use crate::service::user_action::{
    ApplicationLaunchAdapter, FakeBootClock, RequesterEvidence, ResolvedApplication,
    UserActionAdapterError, UserActionBoundary, UserActionBoundaryError,
    UserActionRequesterVerifier,
};
use crate::service::user_action_protocol::{
    USER_ACTION_REQUEST_CONTRACT, USER_ACTION_RESPONSE_CONTRACT,
};

#[test]
fn shared_socket_dispatches_user_action_contract_separately_from_surface() {
    let root = unique_root("typed-action");
    fs::create_dir_all(&root).unwrap();
    let socket_path = root.join("bear.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    let clock = Arc::new(FakeBootClock::new(50_000));
    let action = UserActionBoundary::new(
        clock.clone(),
        Arc::new(AllowPinnedRequester),
        Arc::new(NoopAdapter),
    );
    let server = SurfaceServer::from_listener_with_user_action_for_test(listener, action);
    let mut host = test_host("typed-action");
    clock.set_ms(50_100);

    let mut client = connect_and_write(
        &socket_path,
        format!(
            r#"{{"contract":"{USER_ACTION_REQUEST_CONTRACT}","request_id":"krunner-0123456789abcdef","action":"application.launch","application_id":"org.kde.dolphin","original_user_turn":"open Dolphin","issued_at_boottime_ms":50050}}"#
        ) + "\n",
    );

    server.serve_next_for_test(&mut host).unwrap();

    let response = read_response(&mut client);
    assert_eq!(response.contract, USER_ACTION_RESPONSE_CONTRACT);
    assert_eq!(response.status, "ok");
    assert_eq!(response.action.as_deref(), Some("application.launch"));
}

#[test]
fn surface_contract_remains_surface_only_on_same_shared_socket() {
    let root = unique_root("surface-stays-surface");
    fs::create_dir_all(&root).unwrap();
    let socket_path = root.join("bear.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    let server = SurfaceServer::from_listener_for_test(listener);
    let mut host = test_host("surface-stays-surface");

    let mut client = connect_and_write(
        &socket_path,
        format!(
            r#"{{"contract":"{REQUEST_CONTRACT}","request_id":"surface-1","type":"{REQUEST_TYPE_CHAT_SUBMIT}","query":"hello","scope":"desktop"}}"#
        ) + "\n",
    );

    server.serve_next_for_test(&mut host).unwrap();

    let response = read_response(&mut client);
    assert_eq!(response.contract, RESPONSE_CONTRACT);
    assert_ne!(response.contract, USER_ACTION_RESPONSE_CONTRACT);
}

fn test_host(label: &str) -> RuntimeHost {
    let root = unique_root(&format!("host-{label}"));
    let config = RuntimeHostConfig {
        state_root: root.join("state"),
        statememory_paths: StateMemoryPaths::from_roots(
            root.join("statememory-state"),
            root.join("statememory-runtime"),
        ),
    };
    RuntimeHost::new_for_test(config, Arc::new(MockAIProvider::new("surface reply"))).unwrap()
}

fn connect_and_write(socket_path: &std::path::Path, line: String) -> UnixStream {
    let mut client = UnixStream::connect(socket_path).unwrap();
    client.write_all(line.as_bytes()).unwrap();
    client
}

fn read_response(client: &mut UnixStream) -> WireResponse {
    let mut bytes = Vec::new();
    let mut byte = [0; 1];
    loop {
        let count = client.read(&mut byte).unwrap();
        assert_ne!(count, 0);
        bytes.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    serde_json::from_slice(&bytes).unwrap()
}

fn unique_root(label: &str) -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "workbenchos-task3a-server-{label}-{}-{nonce}",
        std::process::id()
    ))
}

struct AllowPinnedRequester;

impl UserActionRequesterVerifier for AllowPinnedRequester {
    fn verify(&self, evidence: &RequesterEvidence) -> Result<(), UserActionBoundaryError> {
        if evidence.pinned {
            Ok(())
        } else {
            Err(UserActionBoundaryError::RequesterIdentityUnavailable)
        }
    }
}

struct NoopAdapter;

impl ApplicationLaunchAdapter for NoopAdapter {
    fn resolve_current(
        &self,
        human_target: &str,
    ) -> Result<ResolvedApplication, UserActionAdapterError> {
        assert_eq!(human_target, "Dolphin");
        Ok(ResolvedApplication {
            application_id: "org.kde.dolphin".to_string(),
            eligible: true,
        })
    }

    fn launch(
        &self,
        action: &crate::service::user_action::AuthorizedApplicationLaunch,
    ) -> Result<(), UserActionAdapterError> {
        assert_eq!(action.application_id, "org.kde.dolphin");
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct WireResponse {
    contract: String,
    status: String,
    action: Option<String>,
}
