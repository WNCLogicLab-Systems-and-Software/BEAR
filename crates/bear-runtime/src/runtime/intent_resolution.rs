use crate::runtime::operation_registry::{
    OperationId, OperationParameterPolicy, OperationSafety, REGISTERED_OPERATIONS,
    operation_by_alias, operation_by_id,
};
use crate::runtime::project_memory::{parse_memory_kind, validate_memory_content};
use crate::runtime::workspace_context::{WorkspaceField, validate_workspace_value};

pub const DETERMINISTIC_MIN_CONFIDENCE: u8 = 90;
pub const DETERMINISTIC_MIN_MARGIN: u8 = 8;
const TRANSPOSITION_MIN_MARGIN: u8 = 12;
const MAX_COMMAND_HEAD_CHARS: usize = 96;
const MAX_INFERRED_ARGUMENT_CHARS: usize = 1_024;
pub const AI_MUTATION_MIN_CONFIDENCE: u8 = 70;
pub const AI_READ_HIGH_CONFIDENCE: u8 = 85;
pub const AI_ACTION_MIN_CONFIDENCE: u8 = 70;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionSource {
    DeterministicTypo,
    DeterministicAlias,
    AiClassifier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentCandidate {
    pub operation: OperationId,
    pub confidence: u8,
    pub source: ResolutionSource,
    pub arguments: Option<String>,
}

pub fn resolve_registered_alias(input: &str) -> Option<IntentCandidate> {
    let trimmed = input.trim().trim_end_matches(['?', '.', '!']);
    let normalized = trimmed
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    let operation = operation_by_alias(&normalized)?;
    if !operation.is_read_only() || operation.parameter_policy() != OperationParameterPolicy::None {
        return None;
    }
    Some(IntentCandidate {
        operation: operation.id,
        confidence: 100,
        source: ResolutionSource::DeterministicAlias,
        arguments: None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadConfidence {
    Interpreted,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntentDecision {
    ExecuteRead {
        operation: OperationId,
        confidence: ReadConfidence,
        source: ResolutionSource,
    },
    ExecuteReadWithTarget {
        operation: OperationId,
        target: String,
        confidence: ReadConfidence,
        source: ResolutionSource,
    },
    ExecuteUserAction {
        operation: OperationId,
        target: String,
        source: ResolutionSource,
    },
    RefuseMutation {
        operation: OperationId,
        suggested_command: Option<String>,
        source: ResolutionSource,
    },
    Conversation,
}

pub fn resolve_command_typo(input: &str) -> Option<IntentCandidate> {
    let (head, arguments) = split_command_input(input)?;
    let normalized_head = head.to_ascii_lowercase();
    if normalized_head.chars().count() > MAX_COMMAND_HEAD_CHARS {
        return None;
    }
    if arguments.is_some_and(|value| {
        value.chars().count() > MAX_INFERRED_ARGUMENT_CHARS || value.chars().any(char::is_control)
    }) {
        return None;
    }

    let mut scored = REGISTERED_OPERATIONS
        .iter()
        .map(|operation| {
            let standard_distance = levenshtein(&normalized_head, operation.command_head);
            let transposition_distance =
                damerau_levenshtein(&normalized_head, operation.command_head);
            let distance = standard_distance.min(transposition_distance);
            let max_len = normalized_head
                .chars()
                .count()
                .max(operation.command_head.chars().count());
            let confidence = if max_len == 0 {
                100
            } else {
                (((max_len.saturating_sub(distance)) * 100) / max_len) as u8
            };
            let used_transposition = transposition_distance < standard_distance;
            (operation, confidence, used_transposition)
        })
        .collect::<Vec<_>>();

    scored.sort_by(|left, right| right.1.cmp(&left.1));
    let (best, best_confidence, used_transposition) = *scored.first()?;
    let second_confidence = scored.get(1).map(|entry| entry.1).unwrap_or(0);
    let required_margin = if used_transposition {
        TRANSPOSITION_MIN_MARGIN
    } else {
        DETERMINISTIC_MIN_MARGIN
    };

    if best_confidence < DETERMINISTIC_MIN_CONFIDENCE
        || best_confidence.saturating_sub(second_confidence) < required_margin
    {
        return None;
    }

    if matches!(
        best.safety,
        OperationSafety::ReadOnly | OperationSafety::UserInitiatedAction
    ) {
        match (best.parameter_policy(), arguments) {
            (OperationParameterPolicy::None, Some(_)) => return None,
            (OperationParameterPolicy::GroundedTargetRequired, None) => return None,
            _ => {}
        }
    }

    Some(IntentCandidate {
        operation: best.id,
        confidence: best_confidence,
        source: ResolutionSource::DeterministicTypo,
        arguments: arguments.map(str::to_string),
    })
}

pub fn decide_intent(candidate: IntentCandidate) -> IntentDecision {
    if candidate.confidence > 100 {
        return IntentDecision::Conversation;
    }

    let operation = operation_by_id(candidate.operation);
    match operation.safety {
        OperationSafety::ReadOnly => {
            let confidence = match candidate.source {
                ResolutionSource::DeterministicTypo | ResolutionSource::DeterministicAlias => {
                    ReadConfidence::High
                }
                ResolutionSource::AiClassifier
                    if candidate.confidence < AI_MUTATION_MIN_CONFIDENCE =>
                {
                    return IntentDecision::Conversation;
                }
                ResolutionSource::AiClassifier
                    if candidate.confidence < AI_READ_HIGH_CONFIDENCE =>
                {
                    ReadConfidence::Interpreted
                }
                ResolutionSource::AiClassifier => ReadConfidence::High,
            };

            match operation.parameter_policy() {
                OperationParameterPolicy::None => {
                    if candidate.arguments.is_some() {
                        return IntentDecision::Conversation;
                    }
                    IntentDecision::ExecuteRead {
                        operation: candidate.operation,
                        confidence,
                        source: candidate.source,
                    }
                }
                OperationParameterPolicy::GroundedTargetRequired => {
                    let Some(target) = candidate.arguments else {
                        return IntentDecision::Conversation;
                    };
                    IntentDecision::ExecuteReadWithTarget {
                        operation: candidate.operation,
                        target,
                        confidence,
                        source: candidate.source,
                    }
                }
            }
        }
        OperationSafety::UserInitiatedAction => {
            if candidate.source != ResolutionSource::AiClassifier
                || candidate.confidence < AI_ACTION_MIN_CONFIDENCE
            {
                return IntentDecision::Conversation;
            }
            if operation.parameter_policy() != OperationParameterPolicy::GroundedTargetRequired {
                return IntentDecision::Conversation;
            }
            let Some(target) = candidate.arguments else {
                return IntentDecision::Conversation;
            };
            IntentDecision::ExecuteUserAction {
                operation: candidate.operation,
                target,
                source: candidate.source,
            }
        }
        OperationSafety::Mutation => {
            if candidate.confidence < AI_MUTATION_MIN_CONFIDENCE {
                return IntentDecision::Conversation;
            }

            IntentDecision::RefuseMutation {
                operation: candidate.operation,
                suggested_command: grounded_mutation_command(
                    candidate.operation,
                    candidate.arguments.as_deref(),
                ),
                source: candidate.source,
            }
        }
    }
}

fn split_command_input(input: &str) -> Option<(&str, Option<&str>)> {
    let trimmed = input.trim();
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let head = parts.next()?;
    if !head.contains('.') {
        return None;
    }
    Some((
        head,
        parts
            .next()
            .map(str::trim)
            .filter(|value| !value.is_empty()),
    ))
}

fn grounded_mutation_command(operation: OperationId, arguments: Option<&str>) -> Option<String> {
    let command_head = operation_by_id(operation).command_head;
    match operation {
        OperationId::ProjectClear
        | OperationId::TaskClear
        | OperationId::PlanClear
        | OperationId::ConversationNew => {
            if arguments.is_none() {
                Some(command_head.to_string())
            } else {
                None
            }
        }
        OperationId::ProjectSet => {
            let value = validate_workspace_value(WorkspaceField::Project, arguments?).ok()?;
            Some(format!("{command_head} {value}"))
        }
        OperationId::TaskSet => {
            let value = validate_workspace_value(WorkspaceField::Task, arguments?).ok()?;
            Some(format!("{command_head} {value}"))
        }
        OperationId::ProjectMemoryForget => {
            let memory_id = arguments?.trim();
            if valid_memory_id(memory_id) {
                Some(format!("{command_head} {memory_id}"))
            } else {
                None
            }
        }
        OperationId::ProjectMemoryRemember => {
            let mut parts = arguments?.splitn(2, char::is_whitespace);
            let kind = parts.next()?;
            let content = parts.next()?.trim();
            let parsed_kind = parse_memory_kind(kind)?;
            let content = validate_memory_content(content).ok()?;
            Some(format!(
                "{command_head} {} {content}",
                memory_kind_command(parsed_kind)
            ))
        }
        OperationId::ProjectMemorySupersede => {
            let mut parts = arguments?.splitn(3, char::is_whitespace);
            let memory_id = parts.next()?.trim();
            let kind = parts.next()?.trim();
            let content = parts.next()?.trim();
            if !valid_memory_id(memory_id) {
                return None;
            }
            let parsed_kind = parse_memory_kind(kind)?;
            let content = validate_memory_content(content).ok()?;
            Some(format!(
                "{command_head} {memory_id} {} {content}",
                memory_kind_command(parsed_kind)
            ))
        }
        _ => None,
    }
}

fn memory_kind_command(kind: crate::runtime::project_memory::ProjectMemoryKind) -> &'static str {
    use crate::runtime::project_memory::ProjectMemoryKind;
    match kind {
        ProjectMemoryKind::ArchitectureDecision => "architecture",
        ProjectMemoryKind::CompletedMilestone => "milestone",
        ProjectMemoryKind::Blocker => "blocker",
        ProjectMemoryKind::NextTask => "next-task",
    }
}

fn valid_memory_id(value: &str) -> bool {
    value
        .strip_prefix("memory-")
        .is_some_and(|suffix| suffix.len() == 6 && suffix.bytes().all(|byte| byte.is_ascii_digit()))
}

fn levenshtein(left: &str, right: &str) -> usize {
    let left = left.chars().collect::<Vec<_>>();
    let right = right.chars().collect::<Vec<_>>();
    let mut previous = (0..=right.len()).collect::<Vec<_>>();
    for (left_index, left_char) in left.iter().enumerate() {
        let mut current = Vec::with_capacity(right.len() + 1);
        current.push(left_index + 1);
        for (right_index, right_char) in right.iter().enumerate() {
            let substitution_cost = if left_char == right_char { 0 } else { 1 };
            current.push(
                (previous[right_index + 1] + 1)
                    .min(current[right_index] + 1)
                    .min(previous[right_index] + substitution_cost),
            );
        }
        previous = current;
    }
    previous[right.len()]
}

fn damerau_levenshtein(left: &str, right: &str) -> usize {
    let left = left.chars().collect::<Vec<_>>();
    let right = right.chars().collect::<Vec<_>>();
    let mut matrix = vec![vec![0usize; right.len() + 1]; left.len() + 1];
    for (index, row) in matrix.iter_mut().enumerate() {
        row[0] = index;
    }
    for index in 0..=right.len() {
        matrix[0][index] = index;
    }
    for i in 1..=left.len() {
        for j in 1..=right.len() {
            let substitution_cost = if left[i - 1] == right[j - 1] { 0 } else { 1 };
            let mut distance = (matrix[i - 1][j] + 1)
                .min(matrix[i][j - 1] + 1)
                .min(matrix[i - 1][j - 1] + substitution_cost);
            if i > 1 && j > 1 && left[i - 1] == right[j - 2] && left[i - 2] == right[j - 1] {
                distance = distance.min(matrix[i - 2][j - 2] + 1);
            }
            matrix[i][j] = distance;
        }
    }
    matrix[left.len()][right.len()]
}
