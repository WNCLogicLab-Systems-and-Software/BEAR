use serde::Serialize;
use serde_json::json;

use crate::ai::chat::ChatMessage;
use crate::runtime::error::RuntimeError;
use crate::runtime::operation_registry::{OperationId, OperationParameterPolicy, operation_by_id};

pub const MAX_OPERATOR_HUMAN_TEXT_CHARS: usize = 4_096;
pub const MAX_OPERATOR_CONTEXT_BYTES: usize = 8_192;

const OPERATOR_SYSTEM_PROMPT: &str =
    include_str!("../../../../tests/operator/prompts/bjarki.operator.v1.system.txt");

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperatorPromptContext {
    pub platform: String,
    pub distribution: Option<String>,
    pub desktop: Option<String>,
    pub context_health: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorPromptRequest {
    pub human_text: String,
    pub allowed_operations: Vec<OperationId>,
    pub context: OperatorPromptContext,
}

pub fn build_operator_messages(
    request: &OperatorPromptRequest,
) -> Result<Vec<ChatMessage>, RuntimeError> {
    if request.human_text.chars().count() > MAX_OPERATOR_HUMAN_TEXT_CHARS {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "operator human text exceeds {MAX_OPERATOR_HUMAN_TEXT_CHARS} characters"
        )));
    }

    let context_bytes = serde_json::to_vec(&request.context).map_err(|error| {
        RuntimeError::InvalidConfiguration(format!(
            "failed to serialize bounded operator context: {error}"
        ))
    })?;
    if context_bytes.len() > MAX_OPERATOR_CONTEXT_BYTES {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "operator context exceeds {MAX_OPERATOR_CONTEXT_BYTES} bytes"
        )));
    }

    let operation_descriptors = request
        .allowed_operations
        .iter()
        .map(|id| {
            let operation = operation_by_id(*id);
            let parameter_policy = match operation.parameter_policy() {
                OperationParameterPolicy::None => "none",
                OperationParameterPolicy::GroundedTargetRequired => "grounded_target_required",
            };
            json!({
                "id": id.as_str(),
                "command": operation.command,
                "description": operation.description,
                "parameter_policy": parameter_policy,
            })
        })
        .collect::<Vec<_>>();

    let operation_json = serde_json::to_string(&operation_descriptors).map_err(|error| {
        RuntimeError::InvalidConfiguration(format!(
            "failed to serialize operator operation descriptors: {error}"
        ))
    })?;
    let system = format!(
        "{}\n\nAvailable operations JSON:\n{}",
        OPERATOR_SYSTEM_PROMPT.trim(),
        operation_json
    );

    let allowed_operation_ids = request
        .allowed_operations
        .iter()
        .map(|id| id.as_str())
        .collect::<Vec<_>>();
    let user_envelope = json!({
        "schema": "bjarki.operator.input.v1",
        "human_text": &request.human_text,
        "allowed_operations": allowed_operation_ids,
        "context": &request.context,
    });
    let user = serde_json::to_string(&user_envelope).map_err(|error| {
        RuntimeError::InvalidConfiguration(format!(
            "failed to serialize operator request envelope: {error}"
        ))
    })?;

    Ok(vec![ChatMessage::system(system), ChatMessage::user(user)])
}
