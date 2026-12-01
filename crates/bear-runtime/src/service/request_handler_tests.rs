use std::fs;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ai::provider::MockAIProvider;
use crate::runtime::StateMemoryPaths;
use crate::service::protocol::{SurfaceChatRequest, SurfaceResponseKind, SurfaceResponseStatus};
use crate::service::request_handler::handle_surface_chat;
use crate::service::runtime_host::{RuntimeHost, RuntimeHostConfig};

#[test]
fn direct_application_launch_is_rejected_before_any_surface_routing() {
    let (mut host, root) = test_host(
        "direct-application-launch",
        r#"{"operation":"application_launch","confidence":95,"arguments":"Steam"}"#,
    );

    let response = handle_surface_chat(&mut host, request("req-1", "application.launch Steam"));

    assert_eq!(response.status, SurfaceResponseStatus::Rejected);
    assert_eq!(response.kind, SurfaceResponseKind::Error);
    assert_eq!(
        response.error.as_deref(),
        Some("surface_direct_cli_not_allowed")
    );

    cleanup(root);
}

#[test]
fn natural_language_application_launch_is_blocked_before_application_launch_dispatch() {
    let (mut host, root) = test_host(
        "natural-application-launch",
        r#"{"operation":"application_launch","confidence":95,"arguments":"Steam"}"#,
    );

    let response = handle_surface_chat(&mut host, request("req-2", "Open Steam for me."));

    assert_eq!(response.status, SurfaceResponseStatus::Rejected);
    assert_eq!(response.kind, SurfaceResponseKind::Blocked);
    assert_eq!(
        response.error.as_deref(),
        Some("surface_effect_not_allowed")
    );
    assert!(response.text.contains("application.launch"));
    assert!(!response.text.contains("Software inventory service"));

    cleanup(root);
}

#[test]
fn direct_game_launch_is_rejected_before_any_surface_routing() {
    let (mut host, root) = test_host(
        "direct-game-launch",
        r#"{"operation":"game_launch","confidence":95,"arguments":"Skyrim"}"#,
    );

    let response = handle_surface_chat(&mut host, request("req-3", "game.launch Skyrim"));

    assert_eq!(response.status, SurfaceResponseStatus::Rejected);
    assert_eq!(response.kind, SurfaceResponseKind::Error);
    assert_eq!(
        response.error.as_deref(),
        Some("surface_direct_cli_not_allowed")
    );

    cleanup(root);
}

#[test]
fn natural_language_game_launch_is_blocked_before_game_launch_dispatch() {
    let (mut host, root) = test_host(
        "natural-game-launch",
        r#"{"operation":"game_launch","confidence":95,"arguments":"Skyrim"}"#,
    );

    let response = handle_surface_chat(&mut host, request("req-4", "Launch Skyrim for me."));

    assert_eq!(response.status, SurfaceResponseStatus::Rejected);
    assert_eq!(response.kind, SurfaceResponseKind::Blocked);
    assert_eq!(
        response.error.as_deref(),
        Some("surface_effect_not_allowed")
    );
    assert!(response.text.contains("game.launch"));

    cleanup(root);
}

#[test]
fn direct_mutation_is_rejected_before_any_surface_routing() {
    let (mut host, root) = test_host(
        "direct-mutation",
        r#"{"operation":"project_set","confidence":95,"arguments":"alpha"}"#,
    );

    let response = handle_surface_chat(&mut host, request("req-mutation-1", "project.set alpha"));

    assert_eq!(response.status, SurfaceResponseStatus::Rejected);
    assert_eq!(response.kind, SurfaceResponseKind::Error);
    assert_eq!(
        response.error.as_deref(),
        Some("surface_direct_cli_not_allowed")
    );
    assert!(host.runtime().pending_approval().is_none());

    cleanup(root);
}

#[test]
fn natural_language_mutation_is_blocked_without_opening_an_approval_lane() {
    let (mut host, root) = test_host(
        "natural-mutation",
        r#"{"operation":"project_set","confidence":95,"arguments":"alpha"}"#,
    );

    let response = handle_surface_chat(
        &mut host,
        request("req-mutation-2", "Set the active project to alpha."),
    );

    assert_eq!(response.status, SurfaceResponseStatus::Rejected);
    assert_eq!(response.kind, SurfaceResponseKind::Blocked);
    assert_eq!(
        response.error.as_deref(),
        Some("surface_effect_not_allowed")
    );
    assert!(host.runtime().pending_approval().is_none());

    cleanup(root);
}

#[test]
fn ordinary_conversation_persists_without_opening_an_approval_lane() {
    let (mut host, root) = test_host("conversation", "surface reply");

    let first = handle_surface_chat(&mut host, request("req-5", "hello there"));
    let second = handle_surface_chat(&mut host, request("req-6", "what did I just say?"));

    assert_eq!(first.status, SurfaceResponseStatus::Ok);
    assert_eq!(first.kind, SurfaceResponseKind::Conversation);
    assert_eq!(second.status, SurfaceResponseStatus::Ok);
    assert_eq!(second.kind, SurfaceResponseKind::Conversation);

    let status = host.runtime().ai_conversation_status().unwrap();
    assert_eq!(status.user_turns, 2);
    assert_eq!(status.assistant_turns, 2);
    assert!(host.runtime().pending_approval().is_none());

    cleanup(root);
}

#[test]
fn conversation_new_remains_the_only_direct_surface_lifecycle_command() {
    let (mut host, root) = test_host("conversation-new", "surface reply");

    let first = handle_surface_chat(&mut host, request("req-7", "hello there"));
    assert_eq!(first.status, SurfaceResponseStatus::Ok);

    let reset = handle_surface_chat(&mut host, request("req-8", "conversation.new"));
    assert_eq!(reset.status, SurfaceResponseStatus::Ok);
    assert_eq!(reset.kind, SurfaceResponseKind::Handled);

    let status = host.runtime().ai_conversation_status().unwrap();
    assert_eq!(status.user_turns, 0);
    assert_eq!(status.assistant_turns, 0);

    cleanup(root);
}

fn request(request_id: &str, query: &str) -> SurfaceChatRequest {
    SurfaceChatRequest {
        request_id: request_id.to_string(),
        query: query.to_string(),
        scope: None,
    }
}

fn test_host(label: &str, provider_response: &str) -> (RuntimeHost, std::path::PathBuf) {
    let root = unique_root(label);
    let config = RuntimeHostConfig {
        state_root: root.join("state"),
        statememory_paths: StateMemoryPaths::from_roots(
            root.join("statememory-state"),
            root.join("statememory-runtime"),
        ),
    };
    let provider = Arc::new(MockAIProvider::new(provider_response));
    let host = RuntimeHost::new_for_test(config, provider).expect("test host constructs");
    (host, root)
}

fn unique_root(label: &str) -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "workbenchos-surface-handler-{label}-{}-{nonce}",
        std::process::id()
    ))
}

fn cleanup(root: std::path::PathBuf) {
    let _ = fs::remove_dir_all(root);
}
