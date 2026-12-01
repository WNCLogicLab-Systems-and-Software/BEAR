use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::ai::provider::MockAIProvider;
use crate::runtime::StateMemoryPaths;
use crate::service::protocol::{
    MAX_REQUEST_FRAME_BYTES, REQUEST_CONTRACT, REQUEST_TYPE_CHAT_SUBMIT, RESPONSE_CONTRACT,
};
use crate::service::runtime_host::{RuntimeHost, RuntimeHostConfig};
use crate::service::server::{ShutdownTrigger, SurfaceServer};
use crate::service::systemd_activation::{AcquiredSurfaceListener, ListenerOwnership};
use crate::service::unix_server::{SocketCleanupOutcome, bind_surface_listener_with_ownership};

#[test]
fn valid_conversation_request_returns_one_valid_response() {
    let (server, socket_path, root) = test_server("valid-request");
    let mut client = connect_and_write(&socket_path, request_json("server-1", "hello there"));
    let mut host = test_host("valid-request", "surface reply");

    server.serve_next_for_test(&mut host).unwrap();

    let response = read_response(&mut client);
    assert_eq!(response.contract, RESPONSE_CONTRACT);
    assert_eq!(response.request_id.as_deref(), Some("server-1"));
    assert_eq!(response.status, "ok");
    assert_eq!(response.kind, "conversation");
    assert!(response.error.is_none());

    cleanup(root);
}

#[test]
fn natural_language_application_launch_is_blocked_over_framed_socket() {
    let (server, socket_path, root) = test_server("launch-blocked");
    let mut client = connect_and_write(
        &socket_path,
        request_json("server-launch", "Open Steam for me."),
    );
    let mut host = test_host(
        "launch-blocked",
        r#"{"operation":"application_launch","confidence":95,"arguments":"Steam"}"#,
    );

    server.serve_next_for_test(&mut host).unwrap();

    let response = read_response(&mut client);
    assert_eq!(response.contract, RESPONSE_CONTRACT);
    assert_eq!(response.request_id.as_deref(), Some("server-launch"));
    assert_eq!(response.status, "rejected");
    assert_eq!(response.kind, "blocked");
    assert_eq!(
        response.error.as_deref(),
        Some("surface_effect_not_allowed")
    );

    cleanup(root);
}

#[test]
fn malformed_json_is_rejected_and_next_valid_connection_succeeds() {
    let (server, socket_path, root) = test_server("malformed-then-valid");
    let mut host = test_host("malformed-then-valid", "surface reply");

    let mut bad = connect_and_write(&socket_path, "{\"not valid\"\n".to_string());

    server.serve_next_for_test(&mut host).unwrap();

    let bad_response = read_response(&mut bad);
    assert_eq!(bad_response.status, "rejected");
    assert_eq!(bad_response.kind, "error");
    assert_eq!(bad_response.error.as_deref(), Some("invalid_request"));
    assert!(bad_response.request_id.is_none());

    let mut good = connect_and_write(&socket_path, request_json("server-2", "hello again"));

    server.serve_next_for_test(&mut host).unwrap();

    let good_response = read_response(&mut good);
    assert_eq!(good_response.status, "ok");
    assert_eq!(good_response.request_id.as_deref(), Some("server-2"));
    assert_eq!(good_response.kind, "conversation");

    cleanup(root);
}

#[test]
fn disconnect_before_newline_does_not_poison_next_request() {
    let (server, socket_path, root) = test_server("disconnect-then-valid");
    let mut host = test_host("disconnect-then-valid", "surface reply");

    {
        let mut client = UnixStream::connect(&socket_path).unwrap();
        client.write_all(b"{\"contract\"").unwrap();
    }

    server.serve_next_for_test(&mut host).unwrap();

    let mut good = connect_and_write(&socket_path, request_json("server-3", "hello there"));

    server.serve_next_for_test(&mut host).unwrap();

    let response = read_response(&mut good);
    assert_eq!(response.status, "ok");
    assert_eq!(response.request_id.as_deref(), Some("server-3"));

    cleanup(root);
}

#[test]
fn oversized_frame_is_rejected_and_next_valid_connection_succeeds() {
    let (server, socket_path, root) = test_server("oversized-then-valid");
    let mut host = test_host("oversized-then-valid", "surface reply");

    let mut oversized = UnixStream::connect(&socket_path).unwrap();
    oversized
        .write_all(&vec![b'a'; MAX_REQUEST_FRAME_BYTES + 1])
        .unwrap();
    oversized.write_all(b"\n").unwrap();

    server.serve_next_for_test(&mut host).unwrap();

    let response = read_response(&mut oversized);
    assert_eq!(response.status, "rejected");
    assert_eq!(response.error.as_deref(), Some("invalid_frame"));

    let mut good = connect_and_write(&socket_path, request_json("server-4", "hello there"));

    server.serve_next_for_test(&mut host).unwrap();

    let response = read_response(&mut good);
    assert_eq!(response.status, "ok");
    assert_eq!(response.request_id.as_deref(), Some("server-4"));

    cleanup(root);
}

#[test]
fn same_runtime_host_is_reused_across_sequential_requests() {
    let (server, socket_path, root) = test_server("host-reused");
    let mut host = test_host("host-reused", "surface reply");

    let mut first = connect_and_write(&socket_path, request_json("server-5", "hello there"));

    server.serve_next_for_test(&mut host).unwrap();

    let first_response = read_response(&mut first);
    assert_eq!(first_response.status, "ok");
    assert_eq!(first_response.kind, "conversation");

    let mut second = connect_and_write(&socket_path, request_json("server-6", "what did I say?"));

    server.serve_next_for_test(&mut host).unwrap();

    let second_response = read_response(&mut second);
    assert_eq!(second_response.status, "ok");
    assert_eq!(second_response.kind, "conversation");

    let status = host.runtime().ai_conversation_status().unwrap();
    assert_eq!(status.user_turns, 2);
    assert_eq!(status.assistant_turns, 2);

    cleanup(root);
}

#[test]
fn serve_with_shutdown_exits_cleanly_when_idle_and_cleans_owned_socket() {
    let root = unique_root("idle-shutdown");
    let socket_path = root.join("bear").join("bear.sock");
    let (listener, owned) = bind_surface_listener_with_ownership(&socket_path).unwrap();
    let mut server = SurfaceServer::from_acquired_for_test(AcquiredSurfaceListener {
        listener,
        ownership: ListenerOwnership::Direct(owned),
    });
    let mut host = test_host("idle-shutdown", "surface reply");
    host.start().unwrap();

    let trigger = Arc::new(ShutdownTrigger::new().unwrap());
    let trigger_bg = trigger.clone();
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        trigger_bg.trigger(libc::SIGTERM);
    });

    server
        .serve_with_shutdown(&mut host, &trigger.waiter())
        .unwrap();
    releaser.join().unwrap();
    assert_eq!(server.shutdown_socket(), SocketCleanupOutcome::Removed);
    assert!(fs::symlink_metadata(&socket_path).is_err());

    host.stop();
    cleanup(root);
}

#[test]
fn serve_with_shutdown_aborts_incomplete_client_request_on_shutdown() {
    let root = unique_root("incomplete-shutdown");
    let socket_path = root.join("bear").join("bear.sock");
    let (listener, owned) = bind_surface_listener_with_ownership(&socket_path).unwrap();
    let mut server = SurfaceServer::from_acquired_for_test(AcquiredSurfaceListener {
        listener,
        ownership: ListenerOwnership::Direct(owned),
    });
    let mut host = test_host("incomplete-shutdown", "surface reply");
    host.start().unwrap();

    let trigger = Arc::new(ShutdownTrigger::new().unwrap());
    let trigger_bg = trigger.clone();
    let sock_clone = socket_path.clone();
    let client_handle = std::thread::spawn(move || {
        let mut client = UnixStream::connect(&sock_clone).unwrap();
        client.write_all(b"{\"contract\":\"partial").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        trigger_bg.trigger(libc::SIGINT);
        std::thread::sleep(Duration::from_millis(200));
        drop(client);
    });

    let started = std::time::Instant::now();
    server
        .serve_with_shutdown(&mut host, &trigger.waiter())
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "shutdown must not block waiting on incomplete client"
    );
    client_handle.join().unwrap();
    assert_eq!(server.shutdown_socket(), SocketCleanupOutcome::Removed);
    host.stop();
    cleanup(root);
}

#[test]
fn serve_with_shutdown_times_out_stalled_client_without_wedging_next_request() {
    let (server, socket_path, root) = test_server("stalled-timeout");
    let mut server = server.with_client_read_timeout_for_test(Duration::from_millis(100));
    let mut host = test_host("stalled-timeout", "surface reply");
    host.start().unwrap();

    let trigger = Arc::new(ShutdownTrigger::new().unwrap());
    let trigger_bg = trigger.clone();
    let sock_clone = socket_path.clone();
    let client_handle = std::thread::spawn(move || {
        struct TriggerOnExit(Arc<ShutdownTrigger>);
        impl Drop for TriggerOnExit {
            fn drop(&mut self) {
                self.0.trigger(libc::SIGTERM);
            }
        }
        let _guard = TriggerOnExit(trigger_bg);

        let mut stalled = UnixStream::connect(&sock_clone).unwrap();
        stalled.write_all(b"{\"contract\":\"stalled").unwrap();
        let timeout_resp = read_response(&mut stalled);
        assert_eq!(timeout_resp.status, "rejected");
        assert_eq!(timeout_resp.error.as_deref(), Some("request_timeout"));

        let mut good = connect_and_write(&sock_clone, request_json("after-timeout", "hello there"));
        let good_resp = read_response(&mut good);
        assert_eq!(good_resp.status, "ok");
        assert_eq!(good_resp.request_id.as_deref(), Some("after-timeout"));
    });

    server
        .serve_with_shutdown(&mut host, &trigger.waiter())
        .unwrap();
    client_handle.join().unwrap();
    assert_eq!(
        server.shutdown_socket(),
        SocketCleanupOutcome::ExternalOwner
    );
    host.stop();
    cleanup(root);
}

#[test]
fn serve_with_shutdown_systemd_owned_socket_never_unlinked() {
    let root = unique_root("systemd-no-unlink");
    let socket_path = root.join("bear").join("bear.sock");
    fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    let listener = UnixListener::bind(&socket_path).unwrap();
    let mut server = SurfaceServer::from_acquired_for_test(AcquiredSurfaceListener {
        listener,
        ownership: ListenerOwnership::SystemdActivated,
    });
    assert_eq!(
        server.shutdown_socket(),
        SocketCleanupOutcome::ExternalOwner
    );
    assert!(socket_path.exists());
    drop(server);
    assert!(socket_path.exists());
    cleanup(root);
}

fn test_server(label: &str) -> (SurfaceServer, std::path::PathBuf, std::path::PathBuf) {
    let root = unique_root(label);
    fs::create_dir_all(&root).unwrap();

    let socket_path = root.join("bear.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();

    (
        SurfaceServer::from_listener_for_test(listener),
        socket_path,
        root,
    )
}

fn test_host(label: &str, provider_response: &str) -> RuntimeHost {
    let root = unique_root(&format!("host-{label}"));

    let config = RuntimeHostConfig {
        state_root: root.join("state"),
        statememory_paths: StateMemoryPaths::from_roots(
            root.join("statememory-state"),
            root.join("statememory-runtime"),
        ),
    };

    RuntimeHost::new_for_test(config, Arc::new(MockAIProvider::new(provider_response))).unwrap()
}

fn connect_and_write(socket_path: &std::path::Path, line: String) -> UnixStream {
    let mut client = UnixStream::connect(socket_path).unwrap();
    client.write_all(line.as_bytes()).unwrap();
    client
}

fn request_json(request_id: &str, query: &str) -> String {
    format!(
        r#"{{"contract":"{REQUEST_CONTRACT}","request_id":"{request_id}","type":"{REQUEST_TYPE_CHAT_SUBMIT}","query":"{query}","scope":"desktop"}}"#
    ) + "\n"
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

fn unique_root(label: &str) -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    std::env::temp_dir().join(format!(
        "workbenchos-surface-server-{label}-{}-{nonce}",
        std::process::id()
    ))
}

fn cleanup(root: std::path::PathBuf) {
    let _ = fs::remove_dir_all(root);
}

#[derive(Debug, Deserialize)]
struct WireResponse {
    contract: String,
    request_id: Option<String>,
    status: String,
    kind: String,
    #[allow(dead_code)]
    text: String,
    error: Option<String>,
}
