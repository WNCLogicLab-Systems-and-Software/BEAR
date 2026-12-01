use crate::ai::request::AIRequest;
use crate::ai::response::AIResponse;
use crate::runtime::error::RuntimeError;

/// Parsed command for AI interaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AICommand {
    pub request: String,
}

impl AICommand {
    pub fn new(request: impl Into<String>) -> Self {
        Self {
            request: request.into(),
        }
    }
}

/// Errors produced while parsing or executing interactive AI commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AICommandError {
    EmptyRequest,
    InvalidFormat,
    Runtime(RuntimeError),
    Output(String),
}

impl std::fmt::Display for AICommandError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyRequest => write!(formatter, "AI request cannot be empty"),
            Self::InvalidFormat => write!(formatter, "expected: ai \"request text\""),
            Self::Runtime(error) => write!(formatter, "{error}"),
            Self::Output(error) => write!(formatter, "failed to write AI response: {error}"),
        }
    }
}

impl std::error::Error for AICommandError {}

impl From<RuntimeError> for AICommandError {
    fn from(error: RuntimeError) -> Self {
        Self::Runtime(error)
    }
}

impl From<std::io::Error> for AICommandError {
    fn from(error: std::io::Error) -> Self {
        Self::Output(error.to_string())
    }
}

impl AICommand {
    pub fn from_input(input: &str) -> Result<Self, AICommandError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(AICommandError::EmptyRequest);
        }

        let request = trimmed
            .strip_prefix("ai")
            .map(str::trim)
            .and_then(|value| value.strip_prefix('"'))
            .and_then(|value| value.strip_suffix('"'))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(AICommandError::InvalidFormat)?;

        Ok(Self::new(request))
    }
}

pub fn build_runtime_request(command: &AICommand, request_id: impl Into<String>) -> AIRequest {
    AIRequest::new(request_id, &command.request)
}

pub fn format_response(response: &AIResponse) -> String {
    format!("AIResponse[{}]: {}", response.model, response.content)
}
