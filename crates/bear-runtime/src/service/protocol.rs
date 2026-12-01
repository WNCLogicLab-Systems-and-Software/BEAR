use serde::{Deserialize, Serialize};

pub const REQUEST_CONTRACT: &str = "bear.surface.request.v1";
pub const RESPONSE_CONTRACT: &str = "bear.surface.response.v1";
pub const REQUEST_TYPE_CHAT_SUBMIT: &str = "chat.submit";

pub const MAX_REQUEST_FRAME_BYTES: usize = 16 * 1024;
pub const MAX_RESPONSE_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_QUERY_CHARS: usize = 4096;
pub const MAX_SCOPE_CHARS: usize = 128;
pub const MAX_REQUEST_ID_CHARS: usize = 128;
pub const MAX_RESPONSE_TEXT_BYTES: usize = 24 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceChatRequest {
    pub request_id: String,
    pub query: String,
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceResponseKind {
    Handled,
    Conversation,
    Goal,
    HumanRequired,
    Blocked,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceResponseStatus {
    Ok,
    Unavailable,
    Rejected,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SurfaceResponse {
    pub contract: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub status: SurfaceResponseStatus,
    pub kind: SurfaceResponseKind,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceProtocolError {
    InvalidUtf8,
    InvalidJson,
    InvalidContract,
    InvalidRequestType,
    InvalidRequestId,
    InvalidQuery,
    InvalidScope,
    UnexpectedField,
    ResponseTooLarge,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    contract: String,
    request_id: String,
    #[serde(rename = "type")]
    request_type: String,
    query: String,
    #[serde(default)]
    scope: Option<String>,
}

pub fn decode_request(frame: &[u8]) -> Result<SurfaceChatRequest, SurfaceProtocolError> {
    let text = std::str::from_utf8(frame).map_err(|_| SurfaceProtocolError::InvalidUtf8)?;
    if frame.len() > MAX_REQUEST_FRAME_BYTES {
        return Err(SurfaceProtocolError::InvalidJson);
    }

    let request = serde_json::from_str::<WireRequest>(text).map_err(|error| {
        if error.to_string().starts_with("unknown field ") {
            SurfaceProtocolError::UnexpectedField
        } else {
            SurfaceProtocolError::InvalidJson
        }
    })?;

    if request.contract != REQUEST_CONTRACT {
        return Err(SurfaceProtocolError::InvalidContract);
    }
    if request.request_type != REQUEST_TYPE_CHAT_SUBMIT {
        return Err(SurfaceProtocolError::InvalidRequestType);
    }
    validate_request_id(&request.request_id)?;
    validate_query(&request.query)?;
    if let Some(scope) = &request.scope {
        validate_scope(scope)?;
    }

    Ok(SurfaceChatRequest {
        request_id: request.request_id,
        query: request.query.trim().to_string(),
        scope: request.scope,
    })
}

pub fn encode_response(response: &SurfaceResponse) -> Result<Vec<u8>, SurfaceProtocolError> {
    if response.text.len() > MAX_RESPONSE_TEXT_BYTES {
        return Err(SurfaceProtocolError::ResponseTooLarge);
    }

    let mut bytes =
        serde_json::to_vec(response).map_err(|_| SurfaceProtocolError::ResponseTooLarge)?;
    bytes.push(b'\n');
    if bytes.len() > MAX_RESPONSE_FRAME_BYTES {
        return Err(SurfaceProtocolError::ResponseTooLarge);
    }
    Ok(bytes)
}

pub fn rejected_response(request_id: Option<String>, code: &str, text: &str) -> SurfaceResponse {
    SurfaceResponse {
        contract: RESPONSE_CONTRACT,
        request_id,
        status: SurfaceResponseStatus::Rejected,
        kind: SurfaceResponseKind::Error,
        text: text.to_string(),
        error: Some(code.to_string()),
    }
}

fn validate_request_id(value: &str) -> Result<(), SurfaceProtocolError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_REQUEST_ID_CHARS
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ('\u{007f}'..='\u{009f}').contains(&ch))
    {
        return Err(SurfaceProtocolError::InvalidRequestId);
    }
    Ok(())
}

fn validate_query(value: &str) -> Result<(), SurfaceProtocolError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_QUERY_CHARS
        || trimmed.chars().any(unsafe_control)
    {
        return Err(SurfaceProtocolError::InvalidQuery);
    }
    Ok(())
}

fn validate_scope(value: &str) -> Result<(), SurfaceProtocolError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_SCOPE_CHARS
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ('\u{007f}'..='\u{009f}').contains(&ch))
    {
        return Err(SurfaceProtocolError::InvalidScope);
    }
    Ok(())
}

fn unsafe_control(ch: char) -> bool {
    (ch.is_control() && ch != '\n' && ch != '\t') || ('\u{007f}'..='\u{009f}').contains(&ch)
}
