use serde::Deserialize;
use serde_json::Value;

use crate::ai::chat::ChatMessage;
use crate::ai::provider::AIProvider;
use crate::runtime::error::RuntimeError;
use crate::runtime::intent_resolution::{IntentCandidate, ResolutionSource};
use crate::runtime::operation_registry::{
    OperationParameterPolicy, OperationSafety, REGISTERED_OPERATIONS, operation_by_name,
};

const MAX_CLASSIFIER_PROMPT_CHARS: usize = 8_192;
const MAX_CLASSIFIED_ARGUMENT_CHARS: usize = 1_024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIntentClassification {
    operation: Value,
    confidence: i16,
    arguments: Value,
}

pub fn classify_registered_intent(
    provider: &dyn AIProvider,
    prompt: &str,
) -> Result<Option<IntentCandidate>, RuntimeError> {
    if prompt.chars().count() > MAX_CLASSIFIER_PROMPT_CHARS {
        return Ok(None);
    }

    provider.readiness()?;

    let messages = vec![
        ChatMessage::system(classifier_instructions()),
        ChatMessage::user(prompt),
    ];
    let response = provider.structured_chat(&messages)?;
    Ok(parse_classification(&response, prompt))
}

fn classifier_instructions() -> String {
    let mut instructions = String::from(
        "Classify the user's request as at most one registered WorkbenchOS operation. \
This is classification only: never execute an operation, never claim state changed, and never answer the request. \
Return only one JSON object with exactly three keys: operation, confidence, and arguments. \
Use only the exact registered operation ID shown below, or null for operation; never derive, translate, combine, or modify an operation ID. \
Use an integer from 0 through 100 for confidence, and an explicitly copied single-line string or null for arguments. \
Example with no match: {\"operation\":null,\"confidence\":0,\"arguments\":null}. \
Copy arguments verbatim from a contiguous part of the user's request; never invent identifiers, names, kinds, or content. \
For operations with no parameters, arguments must be null. \
For operations requiring a grounded target, arguments must contain only that target copied verbatim from the user's request. \
For application/game consumer operations, copy only the human's application/game name target. \
hardware_show is machine facts; capability_show is derived hardware capability classifications. \
Never provide executable paths, filesystem paths, shell commands, arbitrary arguments, launch options, environment modifications, or steam URLs. \
Never provide AppIDs; AppIDs come only from BEAR's trusted Steam metadata. \
Classifier confidence is never action authority. \
Registered operations:\n",
    );

    for operation in REGISTERED_OPERATIONS {
        instructions.push_str("- ");
        instructions.push_str(operation.id.as_str());
        instructions.push_str(" | ");
        instructions.push_str(operation.description);
        instructions.push_str(" | arguments: ");
        match operation.parameter_policy() {
            OperationParameterPolicy::None => instructions.push_str("null"),
            OperationParameterPolicy::GroundedTargetRequired => {
                instructions.push_str("grounded target required")
            }
        }
        instructions.push('\n');
    }

    instructions
}

fn parse_classification(response: &str, prompt: &str) -> Option<IntentCandidate> {
    let json = strip_optional_json_fence(response.trim())?;
    let raw = serde_json::from_str::<RawIntentClassification>(json).ok()?;
    let operation_name = match raw.operation {
        Value::String(value) => value.trim().to_string(),
        Value::Null => return None,
        _ => return None,
    };
    if operation_name.is_empty() || !(0..=100).contains(&raw.confidence) {
        return None;
    }

    let registered = operation_by_name(&operation_name)?;
    let raw_arguments = match raw.arguments {
        Value::String(value) => Some(value),
        Value::Null => None,
        _ => return None,
    };
    let mut arguments = sanitize_arguments(raw_arguments)?;

    match registered.safety {
        OperationSafety::ReadOnly | OperationSafety::UserInitiatedAction => {
            match registered.parameter_policy() {
                OperationParameterPolicy::None => {
                    if arguments.is_some() {
                        return None;
                    }
                }
                OperationParameterPolicy::GroundedTargetRequired => {
                    let target = arguments.as_deref()?;
                    if !argument_is_grounded(prompt, target) {
                        return None;
                    }
                }
            }
        }
        OperationSafety::Mutation => {
            if arguments
                .as_deref()
                .is_some_and(|value| !argument_is_grounded(prompt, value))
            {
                arguments = None;
            }
        }
    }

    Some(IntentCandidate {
        operation: registered.id,
        confidence: raw.confidence as u8,
        source: ResolutionSource::AiClassifier,
        arguments,
    })
}

fn sanitize_arguments(arguments: Option<String>) -> Option<Option<String>> {
    let Some(arguments) = arguments else {
        return Some(None);
    };
    let trimmed = arguments.trim();
    if trimmed.is_empty() {
        return Some(None);
    }
    if trimmed.chars().any(char::is_control)
        || trimmed.chars().count() > MAX_CLASSIFIED_ARGUMENT_CHARS
    {
        return None;
    }
    Some(Some(trimmed.to_string()))
}

fn argument_is_grounded(prompt: &str, argument: &str) -> bool {
    prompt.to_lowercase().contains(&argument.to_lowercase())
}

fn strip_optional_json_fence(response: &str) -> Option<&str> {
    if !response.starts_with("```") {
        return Some(response);
    }

    let first_newline = response.find('\n')?;
    let body = &response[first_newline + 1..];
    let closing = body.rfind("```")?;
    if !body[closing + 3..].trim().is_empty() {
        return None;
    }
    Some(body[..closing].trim())
}
