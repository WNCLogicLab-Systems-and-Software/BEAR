use serde::{Deserialize, Serialize};

use super::protocol::REQUEST_CONTRACT as SURFACE_REQUEST_CONTRACT;

pub const USER_ACTION_REQUEST_CONTRACT: &str = "bear.user_action.request.v1";
pub const USER_ACTION_RESPONSE_CONTRACT: &str = "bear.user_action.response.v1";
pub const USER_ACTION_APPLICATION_LAUNCH: &str = "application.launch";
pub const USER_ACTION_WINDOW_FOCUS: &str = "window.focus";

pub const MAX_USER_ACTION_FRAME_BYTES: usize = 4 * 1024;
pub const MAX_USER_ACTION_RESPONSE_BYTES: usize = 4 * 1024;
pub const MIN_USER_ACTION_REQUEST_ID_CHARS: usize = 16;
pub const MAX_USER_ACTION_REQUEST_ID_CHARS: usize = 128;
pub const MAX_APPLICATION_ID_CHARS: usize = 256;
pub const MAX_WINDOW_ID_CHARS: usize = 36;
pub const MAX_ORIGINAL_USER_TURN_CHARS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserActionRequest {
    pub request_id: String,
    pub action: String,
    pub application_id: String,
    pub window_id: Option<String>,
    pub original_user_turn: String,
    pub issued_at_boottime_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncomingRequestContract {
    Surface,
    UserAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestContractSelectionError {
    InvalidUtf8,
    InvalidJson,
    UnknownContract,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UserActionResponseStatus {
    Ok,
    Rejected,
    Unavailable,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserActionResponse {
    pub contract: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub status: UserActionResponseStatus,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserActionProtocolError {
    InvalidUtf8,
    InvalidJson,
    InvalidContract,
    InvalidAction,
    InvalidRequestId,
    InvalidApplicationId,
    InvalidWindowId,
    InvalidOriginalUserTurn,
    InvalidIssuedAt,
    UnexpectedField,
    FrameTooLarge,
    ResponseTooLarge,
}

#[derive(Deserialize)]
struct ContractEnvelope {
    contract: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireUserActionRequest {
    contract: String,
    request_id: String,
    action: String,
    application_id: String,
    #[serde(default)]
    window_id: Option<String>,
    original_user_turn: String,
    issued_at_boottime_ms: u64,
}

pub fn select_request_contract(
    frame: &[u8],
) -> Result<IncomingRequestContract, RequestContractSelectionError> {
    let text =
        std::str::from_utf8(frame).map_err(|_| RequestContractSelectionError::InvalidUtf8)?;
    let envelope = serde_json::from_str::<ContractEnvelope>(text)
        .map_err(|_| RequestContractSelectionError::InvalidJson)?;

    match envelope.contract.as_str() {
        SURFACE_REQUEST_CONTRACT => Ok(IncomingRequestContract::Surface),
        USER_ACTION_REQUEST_CONTRACT => Ok(IncomingRequestContract::UserAction),
        _ => Err(RequestContractSelectionError::UnknownContract),
    }
}

pub fn decode_user_action_request(
    frame: &[u8],
) -> Result<UserActionRequest, UserActionProtocolError> {
    if frame.len() > MAX_USER_ACTION_FRAME_BYTES {
        return Err(UserActionProtocolError::FrameTooLarge);
    }

    let text = std::str::from_utf8(frame).map_err(|_| UserActionProtocolError::InvalidUtf8)?;
    let request = serde_json::from_str::<WireUserActionRequest>(text).map_err(|error| {
        if error.to_string().starts_with("unknown field ") {
            UserActionProtocolError::UnexpectedField
        } else {
            UserActionProtocolError::InvalidJson
        }
    })?;

    if request.contract != USER_ACTION_REQUEST_CONTRACT {
        return Err(UserActionProtocolError::InvalidContract);
    }
    match request.action.as_str() {
        USER_ACTION_APPLICATION_LAUNCH => {
            if request.window_id.is_some() {
                return Err(UserActionProtocolError::InvalidWindowId);
            }
        }
        USER_ACTION_WINDOW_FOCUS => {
            let Some(window_id) = request.window_id.as_deref() else {
                return Err(UserActionProtocolError::InvalidWindowId);
            };
            validate_window_id(window_id)?;
        }
        _ => return Err(UserActionProtocolError::InvalidAction),
    }
    validate_request_id(&request.request_id)?;
    validate_application_id(&request.application_id)?;
    validate_original_user_turn(&request.original_user_turn)?;
    if request.issued_at_boottime_ms == 0 {
        return Err(UserActionProtocolError::InvalidIssuedAt);
    }

    Ok(UserActionRequest {
        request_id: request.request_id,
        action: request.action,
        application_id: request.application_id,
        window_id: request.window_id,
        original_user_turn: request.original_user_turn,
        issued_at_boottime_ms: request.issued_at_boottime_ms,
    })
}

pub fn user_action_response(
    request_id: Option<String>,
    status: UserActionResponseStatus,
    application_id: Option<String>,
    error: Option<String>,
) -> UserActionResponse {
    user_action_response_for(
        USER_ACTION_APPLICATION_LAUNCH,
        request_id,
        status,
        application_id,
        None,
        error,
    )
}

pub fn user_action_response_for(
    action: &str,
    request_id: Option<String>,
    status: UserActionResponseStatus,
    application_id: Option<String>,
    window_id: Option<String>,
    error: Option<String>,
) -> UserActionResponse {
    UserActionResponse {
        contract: USER_ACTION_RESPONSE_CONTRACT,
        request_id,
        status,
        action: action.to_string(),
        application_id,
        window_id,
        error,
    }
}

pub fn encode_user_action_response(
    response: &UserActionResponse,
) -> Result<Vec<u8>, UserActionProtocolError> {
    let mut bytes =
        serde_json::to_vec(response).map_err(|_| UserActionProtocolError::ResponseTooLarge)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_USER_ACTION_RESPONSE_BYTES {
        return Err(UserActionProtocolError::ResponseTooLarge);
    }
    Ok(bytes)
}

pub(crate) fn valid_application_id(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && trimmed == value
        && trimmed.chars().count() <= MAX_APPLICATION_ID_CHARS
        && !trimmed.chars().any(char::is_control)
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("://")
        && !trimmed
            .chars()
            .any(|ch| matches!(ch, ';' | '|' | '&' | '\u{0060}' | '$' | '<' | '>'))
}

fn validate_application_id(value: &str) -> Result<(), UserActionProtocolError> {
    if valid_application_id(value) {
        Ok(())
    } else {
        Err(UserActionProtocolError::InvalidApplicationId)
    }
}

pub(crate) fn valid_window_id(value: &str) -> bool {
    if value.len() != MAX_WINDOW_ID_CHARS || value.chars().any(char::is_control) {
        return false;
    }

    for (index, ch) in value.chars().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if ch != '-' {
                return false;
            }
        } else if !ch.is_ascii_digit() && !matches!(ch, 'a'..='f') {
            return false;
        }
    }

    true
}

fn validate_window_id(value: &str) -> Result<(), UserActionProtocolError> {
    if valid_window_id(value) {
        Ok(())
    } else {
        Err(UserActionProtocolError::InvalidWindowId)
    }
}

fn validate_request_id(value: &str) -> Result<(), UserActionProtocolError> {
    let count = value.chars().count();
    if !(MIN_USER_ACTION_REQUEST_ID_CHARS..=MAX_USER_ACTION_REQUEST_ID_CHARS).contains(&count)
        || !value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
    {
        return Err(UserActionProtocolError::InvalidRequestId);
    }
    Ok(())
}

fn validate_original_user_turn(value: &str) -> Result<(), UserActionProtocolError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || value.chars().count() > MAX_ORIGINAL_USER_TURN_CHARS
        || value.chars().any(char::is_control)
    {
        return Err(UserActionProtocolError::InvalidOriginalUserTurn);
    }
    Ok(())
}
