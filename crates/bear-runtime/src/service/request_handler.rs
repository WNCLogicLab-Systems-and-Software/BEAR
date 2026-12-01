use crate::cli::{
    CliInput, SurfaceRoute, parse_cli_input, process_command, route_surface_ai_input,
};
use crate::runtime::operation_registry::operation_by_id;
use crate::service::protocol::{
    MAX_RESPONSE_TEXT_BYTES, RESPONSE_CONTRACT, SurfaceChatRequest, SurfaceResponse,
    SurfaceResponseKind, SurfaceResponseStatus, rejected_response,
};
use crate::service::runtime_host::RuntimeHost;

pub fn handle_surface_chat(host: &mut RuntimeHost, request: SurfaceChatRequest) -> SurfaceResponse {
    let request_id = request.request_id;

    match parse_cli_input(&request.query) {
        CliInput::Ai(command) => route_surface_ai(host, request_id, command),
        CliInput::ConversationNew => new_surface_conversation(host, request_id),
        _ => rejected_response(
            Some(request_id),
            "surface_direct_cli_not_allowed",
            "Direct WorkbenchOS commands are not available through BJARKI Surface.",
        ),
    }
}

fn route_surface_ai(
    host: &mut RuntimeHost,
    request_id: String,
    command: crate::cli::AICommand,
) -> SurfaceResponse {
    let provider = host.intent_provider_handle();

    match route_surface_ai_input(command, host.runtime_mut(), provider.as_ref()) {
        SurfaceRoute::Handled(text) => response(
            Some(request_id),
            SurfaceResponseStatus::Ok,
            SurfaceResponseKind::Handled,
            text,
            None,
        ),
        SurfaceRoute::Conversation(command) => surface_conversation(host, request_id, &command),
        SurfaceRoute::EffectDenied { operation } => response(
            Some(request_id),
            SurfaceResponseStatus::Rejected,
            SurfaceResponseKind::Blocked,
            format!(
                "BJARKI Surface does not execute effectful operation '{}'.",
                operation_by_id(operation).command_head
            ),
            Some("surface_effect_not_allowed".to_string()),
        ),
        SurfaceRoute::EffectDeniedUnclassified => response(
            Some(request_id),
            SurfaceResponseStatus::Rejected,
            SurfaceResponseKind::Blocked,
            "BJARKI Surface does not execute effectful requests.".to_string(),
            Some("surface_effect_not_allowed".to_string()),
        ),
    }
}

fn surface_conversation(
    host: &mut RuntimeHost,
    request_id: String,
    command: &crate::cli::AICommand,
) -> SurfaceResponse {
    match process_command(command, host.runtime_mut()) {
        Ok(text) if text.len() <= MAX_RESPONSE_TEXT_BYTES => response(
            Some(request_id),
            SurfaceResponseStatus::Ok,
            SurfaceResponseKind::Conversation,
            text,
            None,
        ),
        Ok(_) => response(
            Some(request_id),
            SurfaceResponseStatus::Error,
            SurfaceResponseKind::Error,
            "BJARKI conversation response exceeded the Surface limit.".to_string(),
            Some("response_too_large".to_string()),
        ),
        Err(_) => response(
            Some(request_id),
            SurfaceResponseStatus::Unavailable,
            SurfaceResponseKind::Error,
            "BJARKI conversation is unavailable.".to_string(),
            Some("conversation_unavailable".to_string()),
        ),
    }
}

fn new_surface_conversation(host: &mut RuntimeHost, request_id: String) -> SurfaceResponse {
    match host.runtime_mut().new_ai_conversation() {
        Ok(status) => response(
            Some(request_id),
            SurfaceResponseStatus::Ok,
            SurfaceResponseKind::Handled,
            format!("Started a new BJARKI conversation: {}", status.session_id),
            None,
        ),
        Err(_) => response(
            Some(request_id),
            SurfaceResponseStatus::Unavailable,
            SurfaceResponseKind::Error,
            "BJARKI conversation is unavailable.".to_string(),
            Some("conversation_unavailable".to_string()),
        ),
    }
}

fn response(
    request_id: Option<String>,
    status: SurfaceResponseStatus,
    kind: SurfaceResponseKind,
    text: String,
    error: Option<String>,
) -> SurfaceResponse {
    SurfaceResponse {
        contract: RESPONSE_CONTRACT,
        request_id,
        status,
        kind,
        text,
        error,
    }
}
