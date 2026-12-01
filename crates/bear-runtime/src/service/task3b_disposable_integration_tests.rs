use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::ai::provider::MockAIProvider;
use crate::runtime::StateMemoryPaths;
use crate::service::protocol::{REQUEST_CONTRACT, REQUEST_TYPE_CHAT_SUBMIT, RESPONSE_CONTRACT};
use crate::service::runtime_host::{RuntimeHost, RuntimeHostConfig};
use crate::service::server::SurfaceServer;
use crate::service::user_action::{
    FakeBootClock, RequesterEvidence, UserActionBoundary, UserActionBoundaryError,
    UserActionRequesterVerifier,
};
use crate::service::user_action_adapter::BjarkiKdeApplicationLaunchAdapter;
use crate::service::user_action_protocol::{
    USER_ACTION_REQUEST_CONTRACT, USER_ACTION_RESPONSE_CONTRACT,
};

#[test]
#[ignore = "explicit Phase 9 disposable integration gate"]
fn task3b_disposable_private_socket_gate() {
    let root = unique_root("phase9");
    let home = root.join("home");
    let runtime = root.join("runtime");
    let state = root.join("state");
    let config = root.join("config");

    for path in [&home, &runtime, &state, &config] {
        fs::create_dir_all(path).unwrap();
    }

    let _env = IsolatedEnvironment::enter(&home, &runtime, &state, &config);
    let helper_log = home.join("task3b-helper.log");
    install_controlled_helper(&home, &helper_log);

    let socket_dir = runtime.join("bjarki");
    fs::create_dir_all(&socket_dir).unwrap();
    let socket_path = socket_dir.join("bear-task3b-disposable.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    let clock = Arc::new(FakeBootClock::new(100_000));
    let requester_policy = Arc::new(ControlledRequesterPolicy::new(true));
    let boundary = UserActionBoundary::new(
        clock.clone(),
        requester_policy.clone(),
        Arc::new(BjarkiKdeApplicationLaunchAdapter::new()),
    );

    let server = SurfaceServer::from_listener_with_user_action_for_test(listener, boundary);
    let mut host = test_host(&root);
    clock.set_ms(100_100);

    let mut valid = send_user_action(
        &socket_path,
        "phase9-valid-00000001",
        "org.kde.dolphin",
        "open Dolphin",
        100_050,
    );
    server.serve_next_for_test(&mut host).unwrap();
    let valid_response = read_response(&mut valid);
    assert_eq!(valid_response.contract, USER_ACTION_RESPONSE_CONTRACT);
    assert_eq!(valid_response.status, "ok");
    assert_eq!(
        valid_response.application_id.as_deref(),
        Some("org.kde.dolphin")
    );

    let helper_events = fs::read_to_string(&helper_log).unwrap();
    assert_eq!(
        helper_events.lines().collect::<Vec<_>>(),
        ["resolve", "launch"]
    );

    let mut mismatch = send_user_action(
        &socket_path,
        "phase9-mismatch-0001",
        "org.kde.kate",
        "open Dolphin",
        100_060,
    );
    server.serve_next_for_test(&mut host).unwrap();
    let mismatch_response = read_response(&mut mismatch);
    assert_eq!(mismatch_response.status, "rejected");
    assert_eq!(
        mismatch_response.error.as_deref(),
        Some("application_id_mismatch")
    );
    assert_eq!(
        fs::read_to_string(&helper_log)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        ["resolve", "launch", "resolve"]
    );

    clock.set_ms(106_000);
    let mut stale = send_user_action(
        &socket_path,
        "phase9-stale-0000001",
        "org.kde.dolphin",
        "open Dolphin",
        100_500,
    );
    server.serve_next_for_test(&mut host).unwrap();
    let stale_response = read_response(&mut stale);
    assert_eq!(stale_response.status, "rejected");
    assert_eq!(stale_response.error.as_deref(), Some("stale_request"));

    let replay_id = "phase9-replay-000001";
    let mut replay_first = send_user_action(
        &socket_path,
        replay_id,
        "org.kde.dolphin",
        "open Dolphin",
        105_950,
    );
    server.serve_next_for_test(&mut host).unwrap();
    assert_eq!(read_response(&mut replay_first).status, "ok");

    let before_replay_count = fs::read_to_string(&helper_log).unwrap().lines().count();
    let mut replay_second = send_user_action(
        &socket_path,
        replay_id,
        "org.kde.dolphin",
        "open Dolphin",
        105_951,
    );
    server.serve_next_for_test(&mut host).unwrap();
    let replay_response = read_response(&mut replay_second);
    assert_eq!(replay_response.status, "rejected");
    assert_eq!(replay_response.error.as_deref(), Some("replayed_request"));
    assert_eq!(
        fs::read_to_string(&helper_log).unwrap().lines().count(),
        before_replay_count
    );

    requester_policy.set_allowed(false);
    let before_wrong_requester = fs::read_to_string(&helper_log).unwrap().lines().count();
    let mut wrong_requester = send_user_action(
        &socket_path,
        "phase9-wrong-peer-001",
        "org.kde.dolphin",
        "open Dolphin",
        105_970,
    );
    server.serve_next_for_test(&mut host).unwrap();
    let wrong_response = read_response(&mut wrong_requester);
    assert_eq!(wrong_response.status, "rejected");
    assert_eq!(
        wrong_response.error.as_deref(),
        Some("requester_not_trusted")
    );
    assert_eq!(
        fs::read_to_string(&helper_log).unwrap().lines().count(),
        before_wrong_requester
    );
    requester_policy.set_allowed(true);

    let mut surface = connect_and_write(
        &socket_path,
        format!(
            r#"{{"contract":"{REQUEST_CONTRACT}","request_id":"phase9-surface-1","type":"{REQUEST_TYPE_CHAT_SUBMIT}","query":"Open Steam for me.","scope":"desktop"}}"#
        ) + "\n",
    );
    server.serve_next_for_test(&mut host).unwrap();
    let surface_response = read_response(&mut surface);
    assert_eq!(surface_response.contract, RESPONSE_CONTRACT);
    assert_eq!(surface_response.status, "rejected");
    assert_eq!(
        surface_response.error.as_deref(),
        Some("surface_effect_not_allowed")
    );
    assert_ne!(surface_response.contract, USER_ACTION_RESPONSE_CONTRACT);

    assert!(socket_path.starts_with(&runtime));
    assert!(!socket_path.ends_with("bear.sock"));

    drop(server);
    let _ = fs::remove_dir_all(&root);
}

fn install_controlled_helper(home: &Path, log_path: &Path) {
    let helper = home.join(".local/libexec/bjarki/bjarki-kde-launch-adapter");
    fs::create_dir_all(helper.parent().unwrap()).unwrap();

    let script = format!(
        r#"#!/usr/bin/python3
import json
import pathlib
import sys

log = pathlib.Path({log_path:?})
request = json.loads(sys.stdin.readline())
operation = request.get("operation")
with log.open("a", encoding="utf-8") as handle:
    handle.write(operation + "\n")

if request.get("schema") != "bjarki.kde.launch_adapter.request.v1":
    raise SystemExit(64)

if operation == "resolve" and request.get("human_target") == "Dolphin":
    response = {{
        "schema": "bjarki.kde.launch_adapter.response.v1",
        "operation": "resolve",
        "status": "resolved",
        "eligible": True,
        "application_id": "org.kde.dolphin",
    }}
elif operation == "launch" and request.get("application_id") == "org.kde.dolphin":
    response = {{
        "schema": "bjarki.kde.launch_adapter.response.v1",
        "operation": "launch",
        "status": "ok",
        "eligible": True,
        "application_id": "org.kde.dolphin",
    }}
else:
    response = {{
        "schema": "bjarki.kde.launch_adapter.response.v1",
        "operation": operation or "invalid",
        "status": "not_found",
        "eligible": False,
    }}

sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
"#,
        log_path = log_path.display().to_string(),
    );

    fs::write(&helper, script).unwrap();
    let mut permissions = fs::metadata(&helper).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&helper, permissions).unwrap();
}

fn test_host(root: &Path) -> RuntimeHost {
    let config = RuntimeHostConfig {
        state_root: root.join("bear-state"),
        statememory_paths: StateMemoryPaths::from_roots(
            root.join("statememory-state"),
            root.join("statememory-runtime"),
        ),
    };
    RuntimeHost::new_for_test(
        config,
        Arc::new(MockAIProvider::new(
            r#"{"operation":"application_launch","confidence":95,"arguments":"Steam"}"#,
        )),
    )
    .unwrap()
}

fn send_user_action(
    socket_path: &Path,
    request_id: &str,
    application_id: &str,
    original_user_turn: &str,
    issued_at_boottime_ms: u64,
) -> UnixStream {
    connect_and_write(
        socket_path,
        format!(
            r#"{{"contract":"{USER_ACTION_REQUEST_CONTRACT}","request_id":"{request_id}","action":"application.launch","application_id":"{application_id}","original_user_turn":"{original_user_turn}","issued_at_boottime_ms":{issued_at_boottime_ms}}}"#
        ) + "\n",
    )
}

fn connect_and_write(socket_path: &Path, line: String) -> UnixStream {
    let mut client = UnixStream::connect(socket_path).unwrap();
    client.write_all(line.as_bytes()).unwrap();
    client
}

fn read_response(client: &mut UnixStream) -> WireResponse {
    let mut bytes = Vec::new();
    let mut byte = [0; 1];
    loop {
        let count = client.read(&mut byte).unwrap();
        assert_ne!(count, 0, "server closed without response");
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
        "workbenchos-task3b-{label}-{}-{nonce}",
        std::process::id()
    ))
}

struct ControlledRequesterPolicy {
    allowed: AtomicBool,
}

impl ControlledRequesterPolicy {
    fn new(allowed: bool) -> Self {
        Self {
            allowed: AtomicBool::new(allowed),
        }
    }

    fn set_allowed(&self, allowed: bool) {
        self.allowed.store(allowed, Ordering::SeqCst);
    }
}

impl UserActionRequesterVerifier for ControlledRequesterPolicy {
    fn verify(&self, evidence: &RequesterEvidence) -> Result<(), UserActionBoundaryError> {
        if !evidence.pinned || evidence.pid == 0 {
            return Err(UserActionBoundaryError::RequesterIdentityUnavailable);
        }
        if !self.allowed.load(Ordering::SeqCst) {
            return Err(UserActionBoundaryError::RequesterNotTrusted);
        }
        Ok(())
    }
}

struct IsolatedEnvironment {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl IsolatedEnvironment {
    fn enter(home: &Path, runtime: &Path, state: &Path, config: &Path) -> Self {
        let values = [
            ("HOME", home.as_os_str()),
            ("XDG_RUNTIME_DIR", runtime.as_os_str()),
            ("XDG_STATE_HOME", state.as_os_str()),
            ("XDG_CONFIG_HOME", config.as_os_str()),
        ];

        let mut saved = Vec::new();
        for (key, value) in values {
            saved.push((key, std::env::var_os(key)));
            unsafe {
                std::env::set_var(key, value);
            }
        }
        Self { saved }
    }
}

impl Drop for IsolatedEnvironment {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..).rev() {
            unsafe {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct WireResponse {
    contract: String,
    status: String,
    #[serde(default)]
    application_id: Option<String>,
    #[serde(default)]
    error: Option<String>,
}
