use serde::Deserialize;
use serde_json::Value;

use crate::runtime::operation_registry::{
    OperationId, OperationParameterPolicy, OperationSafety, operation_by_id, operation_by_name,
};

pub const OPERATOR_SCHEMA_V1: &str = "bjarki.operator.v1";
const MAX_PROPOSALS: usize = 4;
const MAX_TARGET_CHARS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorInteraction {
    Observe,
    Operate,
    Diagnose,
    Converse,
    Clarify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorClarificationReason {
    MissingTarget,
    AmbiguousTarget,
    AmbiguousIntent,
    UnsupportedOperation,
    InsufficientContext,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorProposal {
    pub operation: OperationId,
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorResponse {
    pub interaction: OperatorInteraction,
    pub confidence: u8,
    pub proposals: Vec<OperatorProposal>,
    pub needs_clarification: bool,
    pub clarification: Option<OperatorClarificationReason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorContractError {
    InvalidJson,
    InvalidSchema,
    UnknownInteraction,
    InvalidConfidence,
    TooManyProposals,
    UnknownOperation,
    InvalidTarget,
    UngroundedTarget,
    InvalidInteractionProposal,
    InvalidClarification,
    ForbiddenField,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOperatorResponse {
    schema: String,
    interaction: String,
    confidence: u16,
    proposals: Vec<RawOperatorProposal>,
    needs_clarification: bool,
    clarification: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOperatorProposal {
    operation: String,
    target: Option<String>,
}

pub fn parse_operator_response(
    json: &str,
    human_text: &str,
    allowed_operations: &[OperationId],
) -> Result<OperatorResponse, OperatorContractError> {
    let value =
        serde_json::from_str::<Value>(json).map_err(|_| OperatorContractError::InvalidJson)?;
    reject_unknown_fields(&value)?;

    let raw = serde_json::from_value::<RawOperatorResponse>(value)
        .map_err(|_| OperatorContractError::InvalidJson)?;

    if raw.schema != OPERATOR_SCHEMA_V1 {
        return Err(OperatorContractError::InvalidSchema);
    }
    if raw.confidence > 100 {
        return Err(OperatorContractError::InvalidConfidence);
    }
    if raw.proposals.len() > MAX_PROPOSALS {
        return Err(OperatorContractError::TooManyProposals);
    }

    let interaction = parse_interaction(&raw.interaction)?;
    let clarification = raw
        .clarification
        .as_deref()
        .map(parse_clarification)
        .transpose()?;

    let mut proposals = Vec::with_capacity(raw.proposals.len());
    for proposal in raw.proposals {
        let registered = operation_by_name(proposal.operation.trim())
            .ok_or(OperatorContractError::UnknownOperation)?;
        if !allowed_operations.contains(&registered.id) {
            return Err(OperatorContractError::UnknownOperation);
        }
        let target = validate_target(human_text, registered.parameter_policy(), proposal.target)?;
        proposals.push(OperatorProposal {
            operation: registered.id,
            target,
        });
    }

    validate_interaction(interaction, &proposals)?;
    validate_clarification(
        interaction,
        &proposals,
        raw.needs_clarification,
        clarification,
    )?;

    Ok(OperatorResponse {
        interaction,
        confidence: raw.confidence as u8,
        proposals,
        needs_clarification: raw.needs_clarification,
        clarification,
    })
}

fn reject_unknown_fields(value: &Value) -> Result<(), OperatorContractError> {
    let object = value
        .as_object()
        .ok_or(OperatorContractError::InvalidJson)?;
    const TOP_LEVEL_FIELDS: &[&str] = &[
        "schema",
        "interaction",
        "confidence",
        "proposals",
        "needs_clarification",
        "clarification",
    ];
    if object
        .keys()
        .any(|key| !TOP_LEVEL_FIELDS.contains(&key.as_str()))
    {
        return Err(OperatorContractError::ForbiddenField);
    }

    if let Some(proposals) = object.get("proposals").and_then(Value::as_array) {
        for proposal in proposals {
            let proposal = proposal
                .as_object()
                .ok_or(OperatorContractError::InvalidJson)?;
            if proposal
                .keys()
                .any(|key| !matches!(key.as_str(), "operation" | "target"))
            {
                return Err(OperatorContractError::ForbiddenField);
            }
        }
    }

    Ok(())
}

fn parse_interaction(value: &str) -> Result<OperatorInteraction, OperatorContractError> {
    match value.trim() {
        "observe" => Ok(OperatorInteraction::Observe),
        "operate" => Ok(OperatorInteraction::Operate),
        "diagnose" => Ok(OperatorInteraction::Diagnose),
        "converse" => Ok(OperatorInteraction::Converse),
        "clarify" => Ok(OperatorInteraction::Clarify),
        _ => Err(OperatorContractError::UnknownInteraction),
    }
}

fn parse_clarification(value: &str) -> Result<OperatorClarificationReason, OperatorContractError> {
    match value.trim() {
        "missing_target" => Ok(OperatorClarificationReason::MissingTarget),
        "ambiguous_target" => Ok(OperatorClarificationReason::AmbiguousTarget),
        "ambiguous_intent" => Ok(OperatorClarificationReason::AmbiguousIntent),
        "unsupported_operation" => Ok(OperatorClarificationReason::UnsupportedOperation),
        "insufficient_context" => Ok(OperatorClarificationReason::InsufficientContext),
        _ => Err(OperatorContractError::InvalidClarification),
    }
}

fn validate_target(
    human_text: &str,
    policy: OperationParameterPolicy,
    target: Option<String>,
) -> Result<Option<String>, OperatorContractError> {
    match policy {
        OperationParameterPolicy::None => {
            if target.is_some() {
                Err(OperatorContractError::InvalidTarget)
            } else {
                Ok(None)
            }
        }
        OperationParameterPolicy::GroundedTargetRequired => {
            let target = target.ok_or(OperatorContractError::InvalidTarget)?;
            let target = target.trim();
            if target.is_empty()
                || target.chars().count() > MAX_TARGET_CHARS
                || target.chars().any(char::is_control)
            {
                return Err(OperatorContractError::InvalidTarget);
            }
            if !target_is_grounded(human_text, target) {
                return Err(OperatorContractError::UngroundedTarget);
            }
            Ok(Some(target.to_string()))
        }
    }
}

fn target_is_grounded(human_text: &str, target: &str) -> bool {
    let human = human_text.to_lowercase();
    let target = target.trim().to_lowercase();
    !target.is_empty() && human.contains(&target)
}

fn validate_interaction(
    interaction: OperatorInteraction,
    proposals: &[OperatorProposal],
) -> Result<(), OperatorContractError> {
    match interaction {
        OperatorInteraction::Observe | OperatorInteraction::Diagnose => {
            if proposals.iter().any(|proposal| {
                operation_by_id(proposal.operation).safety != OperationSafety::ReadOnly
            }) {
                return Err(OperatorContractError::InvalidInteractionProposal);
            }
        }
        OperatorInteraction::Operate => {
            if proposals.len() > 1
                || proposals.iter().any(|proposal| {
                    operation_by_id(proposal.operation).safety == OperationSafety::ReadOnly
                })
            {
                return Err(OperatorContractError::InvalidInteractionProposal);
            }
        }
        OperatorInteraction::Converse | OperatorInteraction::Clarify => {
            if !proposals.is_empty() {
                return Err(OperatorContractError::InvalidInteractionProposal);
            }
        }
    }
    Ok(())
}

fn validate_clarification(
    interaction: OperatorInteraction,
    proposals: &[OperatorProposal],
    needs_clarification: bool,
    clarification: Option<OperatorClarificationReason>,
) -> Result<(), OperatorContractError> {
    if needs_clarification && !proposals.is_empty() {
        return Err(OperatorContractError::InvalidClarification);
    }

    match interaction {
        OperatorInteraction::Clarify => {
            if !needs_clarification || clarification.is_none() {
                return Err(OperatorContractError::InvalidClarification);
            }
        }
        _ => {
            if needs_clarification || clarification.is_some() {
                return Err(OperatorContractError::InvalidClarification);
            }
        }
    }

    Ok(())
}
