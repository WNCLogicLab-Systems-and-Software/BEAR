use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::ai::provider::MockAIProvider;
use crate::runtime::StateMemoryPaths;
use crate::service::protocol::{REQUEST_CONTRACT, RESPONSE_CONTRACT};
use crate::service::runtime_host::{RuntimeHost, RuntimeHostConfig};
use crate::service::server::SurfaceServer;
use crate::service::user_action::{
    ApplicationLaunchAdapter, AuthorizedWindowFocus, FakeBootClock, RequesterEvidence,
    ResolvedApplication, ResolvedWindow, UserActionAdapterError, UserActionBoundary,
    UserActionBoundaryError, UserActionRequesterVerifier, WindowFocusEffect, WindowFocusResolver,
};
use crate::service::user_action_protocol::{
    USER_ACTION_REQUEST_CONTRACT, USER_ACTION_RESPONSE_CONTRACT,
};

const WINDOW_ID: &str = "cf28613a-cb0d-4d68-80bb-03111dfc1437";
const ACTIVITY: &str = "9bb9efd2-f2cd-4f75-87e0-83303dc24467";
const DESKTOP: &str = "53678112-5ec4-4988-83c8-016775222221";

#[test]
fn shared_socket_carries_window_focus_identity_and_executes_only_injected_effect() {
    let root = unique_root("window-focus");
    fs::create_dir_all(&root).unwrap();
    let socket_path = root.join("bear.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    let clock = Arc::new(FakeBootClock::new(50_000));
    let action = UserActionBoundary::new(
        clock.clone(),
        Arc::new(AllowPinnedRequester),
        Arc::new(KonsoleApplicationAdapter),
    )
    .with_window_resolver_for_test(Arc::new(CurrentContextWindowAdapter))
    .with_window_effect_for_test(Arc::new(CurrentContextWindowAdapter));
    let server = SurfaceServer::from_listener_with_user_action_for_test(listener, action);
    let mut host = test_host("window-focus");
    clock.set_ms(50_100);

    let mut client = connect_and_write(
        &socket_path,
        format!(
            r#"{{"contract":"{USER_ACTION_REQUEST_CONTRACT}","request_id":"krunner-focus-01234567","action":"window.focus","application_id":"org.kde.konsole","window_id":"{WINDOW_ID}","original_user_turn":"focus Konsole","issued_at_boottime_ms":50050}}"#
        ) + "\n",
    );

    server.serve_next_for_test(&mut host).unwrap();

    let response = read_response(&mut client);
    assert_eq!(response.contract, USER_ACTION_RESPONSE_CONTRACT);
    assert_eq!(response.status, "ok");
    assert_eq!(response.action.as_deref(), Some("window.focus"));
    assert_eq!(response.application_id.as_deref(), Some("org.kde.konsole"));
    assert_eq!(response.window_id.as_deref(), Some(WINDOW_ID));
    assert_eq!(response.error.as_deref(), None);
}

#[test]
fn chat_submit_does_not_gain_window_focus_authority() {
    let root = unique_root("surface-window-focus");
    fs::create_dir_all(&root).unwrap();
    let socket_path = root.join("bear.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    let server = SurfaceServer::from_listener_for_test(listener);
    let mut host = test_host("surface-window-focus");

    let mut client = connect_and_write(
        &socket_path,
        format!(
            r#"{{"contract":"{REQUEST_CONTRACT}","request_id":"surface-focus-1","type":"chat.submit","query":"focus Konsole","scope":"desktop"}}"#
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

fn unique_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "workbenchos-task4b-{label}-{}-{nonce}",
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

struct KonsoleApplicationAdapter;

impl ApplicationLaunchAdapter for KonsoleApplicationAdapter {
    fn resolve_current(
        &self,
        human_target: &str,
    ) -> Result<ResolvedApplication, UserActionAdapterError> {
        assert_eq!(human_target, "Konsole");
        Ok(ResolvedApplication {
            application_id: "org.kde.konsole".to_string(),
            eligible: true,
        })
    }

    fn launch(
        &self,
        _action: &crate::service::user_action::AuthorizedApplicationLaunch,
    ) -> Result<(), UserActionAdapterError> {
        panic!("Task 4B must never invoke application launch for window focus")
    }
}

struct CurrentContextWindowAdapter;

impl WindowFocusResolver for CurrentContextWindowAdapter {
    fn resolve_current(&self, window_id: &str) -> Result<ResolvedWindow, UserActionAdapterError> {
        assert_eq!(window_id, WINDOW_ID);
        Ok(ResolvedWindow {
            application_id: "org.kde.konsole".to_string(),
            window_id: WINDOW_ID.to_string(),
            activities: vec![ACTIVITY.to_string()],
            desktops: vec![DESKTOP.to_string()],
            current_activity: ACTIVITY.to_string(),
            current_desktop: DESKTOP.to_string(),
            eligible: true,
            minimized: false,
        })
    }
}

#[derive(Debug, Deserialize)]
struct WireResponse {
    contract: String,
    status: String,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default)]
    window_id: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

impl WindowFocusEffect for CurrentContextWindowAdapter {
    fn focus(
        &self,
        action: &AuthorizedWindowFocus,
    ) -> Result<ResolvedWindow, UserActionAdapterError> {
        assert_eq!(action.application_id, "org.kde.konsole");
        assert_eq!(action.window_id, WINDOW_ID);
        Ok(ResolvedWindow {
            application_id: "org.kde.konsole".to_string(),
            window_id: WINDOW_ID.to_string(),
            activities: vec![ACTIVITY.to_string()],
            desktops: vec![DESKTOP.to_string()],
            current_activity: ACTIVITY.to_string(),
            current_desktop: DESKTOP.to_string(),
            eligible: true,
            minimized: false,
        })
    }
}
