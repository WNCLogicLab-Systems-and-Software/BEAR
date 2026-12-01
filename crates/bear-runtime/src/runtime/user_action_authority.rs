use super::operation_registry::{
    OperationId, OperationParameterPolicy, OperationSafety, operation_by_id,
};

pub const MAX_USER_ACTION_TARGET_CHARS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedUserAction {
    pub operation: OperationId,
    pub target: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserActionAuthorityError {
    OperationNotUserInitiatedAction,
    MissingExplicitActionIntent,
    UngroundedTarget,
    UnsafeTarget,
    UnsafeExecutionMaterial,
}

impl std::fmt::Display for UserActionAuthorityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::OperationNotUserInitiatedAction => {
                "operation is not a registered UserInitiatedAction"
            }
            Self::MissingExplicitActionIntent => {
                "explicit action intent is absent from the original human turn"
            }
            Self::UngroundedTarget => "action target is not grounded in the original human turn",
            Self::UnsafeTarget => "unsafe target rejected before execution",
            Self::UnsafeExecutionMaterial => "unsafe execution material rejected before execution",
        })
    }
}

impl std::error::Error for UserActionAuthorityError {}

pub fn authorize_user_action(
    operation: OperationId,
    target: &str,
    original_user_turn: &str,
) -> Result<AuthorizedUserAction, UserActionAuthorityError> {
    let registered = operation_by_id(operation);
    if registered.safety != OperationSafety::UserInitiatedAction
        || registered.parameter_policy() != OperationParameterPolicy::GroundedTargetRequired
    {
        return Err(UserActionAuthorityError::OperationNotUserInitiatedAction);
    }

    let target = target.trim();
    if !safe_target(target) {
        return Err(UserActionAuthorityError::UnsafeTarget);
    }
    if !contains_case_insensitive(original_user_turn, target) {
        return Err(UserActionAuthorityError::UngroundedTarget);
    }
    if contains_unsafe_execution_material(original_user_turn) {
        return Err(UserActionAuthorityError::UnsafeExecutionMaterial);
    }
    if !has_explicit_positive_action_intent(registered.command_head, original_user_turn) {
        return Err(UserActionAuthorityError::MissingExplicitActionIntent);
    }

    Ok(AuthorizedUserAction {
        operation,
        target: target.to_string(),
    })
}

fn safe_target(target: &str) -> bool {
    if target.is_empty()
        || target.chars().count() > MAX_USER_ACTION_TARGET_CHARS
        || target.chars().any(char::is_control)
    {
        return false;
    }
    if target.starts_with('-')
        || target.contains('/')
        || target.contains('\\')
        || target.contains("://")
        || target.contains("..")
    {
        return false;
    }
    !target
        .chars()
        .any(|ch| matches!(ch, ';' | '|' | '&' | '`' | '$' | '<' | '>'))
}

fn contains_unsafe_execution_material(turn: &str) -> bool {
    let lower = turn.to_ascii_lowercase();
    lower.contains(" --")
        || lower.contains("\t--")
        || lower.contains("steam://")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("&&")
        || turn
            .chars()
            .any(|ch| matches!(ch, ';' | '|' | '`' | '$' | '<' | '>'))
        || environment_assignment_prefix(turn)
}

fn environment_assignment_prefix(turn: &str) -> bool {
    let first = turn.split_whitespace().next().unwrap_or_default();
    let Some((name, _value)) = first.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

pub(crate) fn is_explicit_surface_action_request(turn: &str) -> bool {
    let normalized = turn.trim().to_ascii_lowercase();

    if contains_negative_action_language(&normalized) {
        return false;
    }

    let tokens = tokenize(&normalized);
    let action_at = |index: usize| {
        tokens
            .get(index)
            .is_some_and(|token| matches!(token.as_str(), "open" | "launch" | "start" | "run"))
            && tokens.len() > index + 1
    };

    action_at(0)
        || (tokens.first().is_some_and(|token| token == "please") && action_at(1))
        || (tokens.len() >= 3
            && matches!(
                (tokens[0].as_str(), tokens[1].as_str()),
                ("can" | "could" | "would" | "will", "you")
            )
            && action_at(2))
}

fn has_explicit_positive_action_intent(command_head: &str, turn: &str) -> bool {
    let normalized = turn.trim().to_ascii_lowercase();
    let command_head = command_head.to_ascii_lowercase();
    if normalized == command_head || normalized.starts_with(&(command_head + " ")) {
        return true;
    }

    if contains_negative_action_language(&normalized) {
        return false;
    }

    tokenize(&normalized)
        .iter()
        .any(|token| matches!(token.as_str(), "open" | "launch" | "start" | "run"))
}

fn contains_negative_action_language(normalized: &str) -> bool {
    [
        "do not launch",
        "do not open",
        "do not start",
        "do not run",
        "don't launch",
        "don't open",
        "don't start",
        "don't run",
        "dont launch",
        "dont open",
        "dont start",
        "dont run",
        "never launch",
        "never open",
        "never start",
        "never run",
    ]
    .iter()
    .any(|phrase| normalized.contains(phrase))
}

fn tokenize(value: &str) -> Vec<String> {
    value
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '.')
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn contains_case_insensitive(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}
