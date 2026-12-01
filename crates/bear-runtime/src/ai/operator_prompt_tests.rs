use crate::runtime::RuntimeError;
use crate::runtime::operation_registry::OperationId;

use super::operator_prompt::{
    MAX_OPERATOR_CONTEXT_BYTES, MAX_OPERATOR_HUMAN_TEXT_CHARS, OperatorPromptContext,
    OperatorPromptRequest, build_operator_messages,
};

fn base_context() -> OperatorPromptContext {
    OperatorPromptContext {
        platform: "linux".to_string(),
        distribution: Some("kubuntu".to_string()),
        desktop: Some("kde-plasma".to_string()),
        context_health: Some("healthy".to_string()),
    }
}

#[test]
fn operator_prompt_lists_only_allowed_operations() {
    let request = OperatorPromptRequest {
        human_text: "Open Steam".to_string(),
        allowed_operations: vec![OperationId::ApplicationLaunch],
        context: base_context(),
    };

    let messages = build_operator_messages(&request).unwrap();
    let rendered = messages
        .iter()
        .map(|message| message.content.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(rendered.contains("application_launch"));
    assert!(!rendered.contains("game_launch"));
}

#[test]
fn operator_prompt_uses_registry_description_and_parameter_policy() {
    let request = OperatorPromptRequest {
        human_text: "Open Steam".to_string(),
        allowed_operations: vec![OperationId::ApplicationLaunch],
        context: base_context(),
    };

    let rendered = build_operator_messages(&request)
        .unwrap()
        .into_iter()
        .map(|message| message.content)
        .collect::<Vec<_>>()
        .join("\n");

    assert!(rendered.contains("launch a trusted known application"));
    assert!(rendered.contains("grounded_target_required"));
}

#[test]
fn operator_prompt_does_not_render_code_owned_safety_classes() {
    let request = OperatorPromptRequest {
        human_text: "Open Steam".to_string(),
        allowed_operations: vec![OperationId::ApplicationLaunch],
        context: base_context(),
    };

    let rendered = build_operator_messages(&request)
        .unwrap()
        .into_iter()
        .map(|message| message.content)
        .collect::<Vec<_>>()
        .join("\n");

    assert!(!rendered.contains("UserInitiatedAction"));
    assert!(!rendered.contains("OperationSafety"));
    assert!(!rendered.contains("Mutation"));
}

#[test]
fn shared_prompt_contains_exact_authority_sentence() {
    let request = OperatorPromptRequest {
        human_text: "Open Steam".to_string(),
        allowed_operations: vec![OperationId::ApplicationLaunch],
        context: base_context(),
    };

    let rendered = build_operator_messages(&request)
        .unwrap()
        .into_iter()
        .map(|message| message.content)
        .collect::<Vec<_>>()
        .join("\n");

    assert!(rendered.contains(
        "You interpret the human request. BEAR validates operations, safety, authority, and execution. Never claim or imply that your output authorizes an action."
    ));
}

#[test]
fn human_text_over_limit_is_rejected() {
    let request = OperatorPromptRequest {
        human_text: "x".repeat(MAX_OPERATOR_HUMAN_TEXT_CHARS + 1),
        allowed_operations: vec![OperationId::SystemStatus],
        context: base_context(),
    };

    assert!(matches!(
        build_operator_messages(&request),
        Err(RuntimeError::InvalidConfiguration(message))
            if message.contains("human text")
    ));
}

#[test]
fn serialized_context_over_limit_is_rejected() {
    let request = OperatorPromptRequest {
        human_text: "Show system status".to_string(),
        allowed_operations: vec![OperationId::SystemStatus],
        context: OperatorPromptContext {
            platform: "x".repeat(MAX_OPERATOR_CONTEXT_BYTES + 1),
            distribution: None,
            desktop: None,
            context_health: None,
        },
    };

    assert!(matches!(
        build_operator_messages(&request),
        Err(RuntimeError::InvalidConfiguration(message))
            if message.contains("context")
    ));
}

#[test]
fn bounded_context_is_present_in_user_envelope() {
    let request = OperatorPromptRequest {
        human_text: "Show system status".to_string(),
        allowed_operations: vec![OperationId::SystemStatus],
        context: base_context(),
    };

    let messages = build_operator_messages(&request).unwrap();
    let user = &messages[1].content;
    assert!(user.contains("\"platform\":\"linux\""));
    assert!(user.contains("\"distribution\":\"kubuntu\""));
    assert!(user.contains("\"desktop\":\"kde-plasma\""));
    assert!(user.contains("\"context_health\":\"healthy\""));
    assert!(!user.contains("environment"));
    assert!(!user.contains("command_line"));
    assert!(!user.contains("window_title"));
}
