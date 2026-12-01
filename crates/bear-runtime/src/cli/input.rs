use crate::cli::ai_command::AICommand;
use crate::runtime::intent_resolution::resolve_command_typo;
use crate::runtime::operating_profile::OperatingProfile;
use crate::runtime::operation_registry::{
    OperationSafety, operation_by_command_head, operation_by_id,
};
use crate::runtime::profile_automation::ProfileAutonomy;
use crate::runtime::project_memory::{ProjectMemoryKind, parse_memory_kind};
use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
use crate::runtime::resource_budget::BudgetResource;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliInput {
    Empty,
    Exit,
    Help(Option<String>),
    Version,
    HostCheck,
    CapsuleDemo,
    AgentList,
    AgentHermesStatus,
    WorkerPropose(String),
    WorkerStatus,
    WorkerReport,
    WorkerStop,
    WorkerQuarantine,
    ModelsList,
    Hello,
    ToolsList,
    SystemCheck,
    MachineStatus,
    HardwareShow,
    HardwareRefresh,
    HardwareChangeShow,
    HardwareChangeApprove,
    HardwareChangeReject,
    SoftwareStatus,
    SoftwareShow,
    SoftwareRefresh,
    ApplicationStatus(String),
    ApplicationLaunch(String),
    SteamStatus,
    SteamLibraries,
    GameStatus(String),
    GameLaunch(String),
    StateMemoryStatus,
    StateMemoryShow,
    StateMemoryConflicts,
    CapabilityStatus,
    CapabilityShow,
    CapabilityWorkloads,
    ResourcesStatus,
    ResourcesProposalShow,
    ResourcesProposalApprove,
    ResourcesProposalReject,
    ResourcesOverride {
        resource: BudgetResource,
        value: u64,
    },
    ResourcesOverrideClear {
        resource: BudgetResource,
    },
    ProfileStatus,
    ProfileRecommend,
    ProfileActivate(OperatingProfile),
    ProfileLock(u64),
    ProfileUnlock,
    ProfileAutonomySet(ProfileAutonomy),
    ConversationNew,
    ConversationStatus,
    ProjectSet(String),
    ProjectShow,
    ProjectClear,
    TaskSet(String),
    TaskShow,
    TaskClear,
    PlanShow,
    PlanClear,
    MemoryProjectStatus,
    MemoryProjectShow,
    MemoryProjectArchive,
    MemoryProjectRoot,
    MemoryProjectRemember {
        kind: ProjectMemoryKind,
        content: String,
    },
    MemoryProjectSupersede {
        memory_id: String,
        kind: ProjectMemoryKind,
        content: String,
    },
    MemoryProjectForget {
        memory_id: String,
    },
    ReadOnlyQuery(ReadOnlyRuntimeQuery),
    Invalid(String),
    Ai(AICommand),
}

pub fn parse_cli_input(input: &str) -> CliInput {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return CliInput::Empty;
    }

    if trimmed == "help" || trimmed == "?" || trimmed == "--help" {
        return CliInput::Help(None);
    }
    if trimmed == "models.list" || trimmed == "ai.models" {
        return CliInput::ModelsList;
    }
    if let Some(topic) = trimmed.strip_prefix("help ") {
        let topic = topic.trim();
        return CliInput::Help((!topic.is_empty()).then(|| topic.to_string()));
    }
    if trimmed == "version" || trimmed == "--version" || trimmed == "-v" {
        return CliInput::Version;
    }
    if trimmed == "host.check" || trimmed == "doctor" || trimmed == "system.doctor" {
        return CliInput::HostCheck;
    }
    if trimmed == "capsule.demo" || trimmed == "worker.demo" {
        return CliInput::CapsuleDemo;
    }
    if trimmed == "agent.list" || trimmed == "agents.list" {
        return CliInput::AgentList;
    }
    if trimmed == "agent.hermes.status" || trimmed == "hermes.status" {
        return CliInput::AgentHermesStatus;
    }
    if let Some(task) = trimmed.strip_prefix("worker.propose ") {
        let task = task.trim().trim_matches('"').trim_matches('\'').trim();
        if !task.is_empty() {
            return CliInput::WorkerPropose(task.to_string());
        }
        return CliInput::Invalid("Usage: worker.propose <task description>".to_string());
    }
    if trimmed == "worker.status" {
        return CliInput::WorkerStatus;
    }
    if trimmed == "worker.report" {
        return CliInput::WorkerReport;
    }
    if trimmed == "worker.stop" {
        return CliInput::WorkerStop;
    }
    if trimmed == "worker.quarantine" {
        return CliInput::WorkerQuarantine;
    }

    match trimmed {
        "exit" => return CliInput::Exit,
        "hello" => return CliInput::Hello,
        "tools.list" => return CliInput::ToolsList,
        "system.check" => return CliInput::SystemCheck,
        "machine.status" => return CliInput::MachineStatus,
        "hardware.show" => return CliInput::HardwareShow,
        "hardware.refresh" => return CliInput::HardwareRefresh,
        "hardware.change.show" => return CliInput::HardwareChangeShow,
        "hardware.change.approve" => return CliInput::HardwareChangeApprove,
        "hardware.change.reject" => return CliInput::HardwareChangeReject,
        "software.status" => return CliInput::SoftwareStatus,
        "software.show" => return CliInput::SoftwareShow,
        "software.refresh" => return CliInput::SoftwareRefresh,
        "steam.status" => return CliInput::SteamStatus,
        "steam.libraries" => return CliInput::SteamLibraries,
        "statememory status" => return CliInput::StateMemoryStatus,
        "statememory show" => return CliInput::StateMemoryShow,
        "statememory conflicts" => return CliInput::StateMemoryConflicts,
        "capability.status" => return CliInput::CapabilityStatus,
        "capability.show" => return CliInput::CapabilityShow,
        "capability.workloads" => return CliInput::CapabilityWorkloads,
        "resources.status" => return CliInput::ResourcesStatus,
        "resources.proposal.show" => return CliInput::ResourcesProposalShow,
        "resources.proposal.approve" => return CliInput::ResourcesProposalApprove,
        "resources.proposal.reject" => return CliInput::ResourcesProposalReject,
        "profile.status" => return CliInput::ProfileStatus,
        "profile.recommend" => return CliInput::ProfileRecommend,
        "profile.unlock" => return CliInput::ProfileUnlock,
        "conversation.new" => return CliInput::ConversationNew,
        "conversation.status" => return CliInput::ConversationStatus,
        "project.show" => return CliInput::ProjectShow,
        "project.clear" => return CliInput::ProjectClear,
        "task.show" => return CliInput::TaskShow,
        "task.clear" => return CliInput::TaskClear,
        "plan.show" => return CliInput::PlanShow,
        "plan.clear" => return CliInput::PlanClear,
        "memory.project.status" => return CliInput::MemoryProjectStatus,
        "memory.project.show" => return CliInput::MemoryProjectShow,
        "memory.project.archive" => return CliInput::MemoryProjectArchive,
        "memory.project.root" => return CliInput::MemoryProjectRoot,
        _ => {}
    }

    if trimmed == "statememory" || trimmed.starts_with("statememory ") {
        return CliInput::Invalid(format!("Invalid StateMemory command: {trimmed}"));
    }

    if let Some(parsed) = parse_consumer_target_command(trimmed) {
        return parsed;
    }
    if trimmed.starts_with("application.")
        || trimmed.starts_with("steam.")
        || trimmed.starts_with("game.")
    {
        return CliInput::Invalid(format!("Invalid consumer capability command: {trimmed}"));
    }

    if let Some(parsed) = parse_capability_mutation_command(trimmed) {
        return parsed;
    }

    if trimmed.starts_with("machine.") || trimmed.starts_with("hardware.") {
        if is_high_confidence_read_command_typo(trimmed) {
            return CliInput::Ai(AICommand::new(trimmed));
        }
        return CliInput::Invalid(format!("Invalid machine profile command: {trimmed}"));
    }

    if trimmed.starts_with("software.") {
        if is_high_confidence_read_command_typo(trimmed) {
            return CliInput::Ai(AICommand::new(trimmed));
        }
        return CliInput::Invalid(format!("Invalid software inventory command: {trimmed}"));
    }

    if trimmed.starts_with("capability.")
        || trimmed.starts_with("resources.")
        || trimmed.starts_with("profile.")
    {
        if is_high_confidence_read_command_typo(trimmed)
            || is_unambiguous_capability_read_typo(trimmed)
        {
            return CliInput::Ai(AICommand::new(trimmed));
        }
        return CliInput::Invalid(format!("Invalid capability profile command: {trimmed}"));
    }

    if trimmed.starts_with("memory.project.") {
        let parsed = parse_project_memory_command(trimmed);
        if matches!(&parsed, CliInput::Invalid(_))
            && is_high_confidence_registered_command_typo(trimmed)
        {
            return CliInput::Ai(AICommand::new(trimmed));
        }
        return parsed;
    }

    if let Some(value) = parse_set_command(trimmed, "project.set") {
        return CliInput::ProjectSet(value);
    }
    if let Some(value) = parse_set_command(trimmed, "task.set") {
        return CliInput::TaskSet(value);
    }

    if let Some(query) = ReadOnlyRuntimeQuery::parse(trimmed) {
        return CliInput::ReadOnlyQuery(query);
    }

    if trimmed.starts_with("ai") {
        if let Ok(command) = AICommand::from_input(trimmed) {
            return CliInput::Ai(command);
        }
    }

    CliInput::Ai(AICommand::new(trimmed))
}

fn parse_consumer_target_command(input: &str) -> Option<CliInput> {
    for (command, constructor) in [
        (
            "application.status",
            CliInput::ApplicationStatus as fn(String) -> CliInput,
        ),
        (
            "application.launch",
            CliInput::ApplicationLaunch as fn(String) -> CliInput,
        ),
        (
            "game.status",
            CliInput::GameStatus as fn(String) -> CliInput,
        ),
        (
            "game.launch",
            CliInput::GameLaunch as fn(String) -> CliInput,
        ),
    ] {
        let Some(remainder) = command_remainder(input, command) else {
            continue;
        };
        let target = strip_optional_quotes(remainder.trim()).trim();
        if target.is_empty() || target.chars().any(char::is_control) {
            return Some(CliInput::Invalid(format!(
                "Invalid consumer capability command: {input}"
            )));
        }
        return Some(constructor(target.to_string()));
    }
    None
}

fn parse_capability_mutation_command(input: &str) -> Option<CliInput> {
    if let Some(remainder) = command_remainder(input, "resources.override.clear") {
        let resource = parse_single_token(remainder).and_then(parse_budget_resource);
        return Some(resource.map_or_else(
            || invalid_capability_command(input),
            |resource| CliInput::ResourcesOverrideClear { resource },
        ));
    }

    if let Some(remainder) = command_remainder(input, "resources.override") {
        let mut arguments = remainder.split_whitespace();
        let resource = arguments.next().and_then(parse_budget_resource);
        let value = arguments.next();
        if arguments.next().is_some() {
            return Some(invalid_capability_command(input));
        }
        let Some(resource) = resource else {
            return Some(invalid_capability_command(input));
        };
        let Some(value) = value.and_then(|value| parse_resource_value(resource, value)) else {
            return Some(invalid_capability_command(input));
        };
        return Some(CliInput::ResourcesOverride { resource, value });
    }

    if let Some(remainder) = command_remainder(input, "profile.activate") {
        return Some(
            parse_single_token(remainder)
                .and_then(parse_operating_profile)
                .map_or_else(
                    || invalid_capability_command(input),
                    CliInput::ProfileActivate,
                ),
        );
    }

    if let Some(remainder) = command_remainder(input, "profile.lock") {
        let minutes = parse_single_token(remainder)
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|value| (5..=1_440).contains(value));
        return Some(
            minutes.map_or_else(|| invalid_capability_command(input), CliInput::ProfileLock),
        );
    }

    if let Some(remainder) = command_remainder(input, "profile.autonomy.set") {
        return Some(
            parse_single_token(remainder)
                .and_then(parse_profile_autonomy)
                .map_or_else(
                    || invalid_capability_command(input),
                    CliInput::ProfileAutonomySet,
                ),
        );
    }

    None
}

fn parse_budget_resource(value: &str) -> Option<BudgetResource> {
    match value.to_ascii_lowercase().as_str() {
        "cpu" => Some(BudgetResource::Cpu),
        "memory" => Some(BudgetResource::Memory),
        "gpu" => Some(BudgetResource::Gpu),
        "storage" => Some(BudgetResource::Storage),
        "network" => Some(BudgetResource::Network),
        _ => None,
    }
}

fn parse_operating_profile(value: &str) -> Option<OperatingProfile> {
    match value.to_ascii_lowercase().replace('_', "-").as_str() {
        "gaming" => Some(OperatingProfile::Gaming),
        "development" => Some(OperatingProfile::Development),
        "research" => Some(OperatingProfile::Research),
        "media" => Some(OperatingProfile::Media),
        "low-power" | "lowpower" => Some(OperatingProfile::LowPower),
        _ => None,
    }
}

fn parse_profile_autonomy(value: &str) -> Option<ProfileAutonomy> {
    match value.to_ascii_lowercase().as_str() {
        "manual" => Some(ProfileAutonomy::Manual),
        "recommend" => Some(ProfileAutonomy::Recommend),
        "automatic" => Some(ProfileAutonomy::Automatic),
        _ => None,
    }
}

fn parse_resource_value(resource: BudgetResource, value: &str) -> Option<u64> {
    match resource {
        BudgetResource::Cpu => value.parse::<u64>().ok(),
        BudgetResource::Memory | BudgetResource::Gpu | BudgetResource::Storage => {
            parse_scaled_value(
                value,
                &[
                    ("mib", 1024_u64.pow(2)),
                    ("gib", 1024_u64.pow(3)),
                    ("tib", 1024_u64.pow(4)),
                ],
            )
        }
        BudgetResource::Network => parse_scaled_value(value, &[("mbps", 1), ("gbps", 1_000)]),
    }
}

fn parse_scaled_value(value: &str, units: &[(&str, u64)]) -> Option<u64> {
    let split = value.find(|character: char| !character.is_ascii_digit())?;
    if split == 0 {
        return None;
    }
    let amount = value[..split].parse::<u64>().ok()?;
    let unit = value[split..].to_ascii_lowercase();
    let multiplier = units
        .iter()
        .find_map(|(name, multiplier)| (*name == unit).then_some(*multiplier))?;
    amount.checked_mul(multiplier)
}

fn parse_single_token(value: &str) -> Option<&str> {
    let mut tokens = value.split_whitespace();
    let token = tokens.next()?;
    tokens.next().is_none().then_some(token)
}

fn invalid_capability_command(input: &str) -> CliInput {
    CliInput::Invalid(format!("Invalid capability profile command: {input}"))
}

fn is_high_confidence_registered_command_typo(input: &str) -> bool {
    typo_candidate(input).is_some()
}

fn is_high_confidence_read_command_typo(input: &str) -> bool {
    typo_candidate(input).is_some_and(|candidate| {
        operation_by_id(candidate.operation).safety == OperationSafety::ReadOnly
    })
}

const CAPABILITY_READ_COMMAND_HEADS: [&str; 7] = [
    "capability.status",
    "capability.show",
    "capability.workloads",
    "resources.status",
    "resources.proposal.show",
    "profile.status",
    "profile.recommend",
];

fn is_unambiguous_capability_read_typo(input: &str) -> bool {
    if input.split_whitespace().count() != 1 {
        return false;
    }

    let normalized = input.to_ascii_lowercase();
    let Some((namespace, _)) = normalized.split_once('.') else {
        return false;
    };

    let mut matches = CAPABILITY_READ_COMMAND_HEADS.iter().filter(|candidate| {
        candidate
            .split_once('.')
            .is_some_and(|(candidate_namespace, _)| candidate_namespace == namespace)
            && is_one_edit_or_adjacent_transposition(&normalized, candidate)
    });

    matches.next().is_some() && matches.next().is_none()
}

fn is_one_edit_or_adjacent_transposition(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();

    if left.len() == right.len() {
        let differences = (0..left.len())
            .filter(|index| left[*index] != right[*index])
            .collect::<Vec<_>>();

        return match differences.as_slice() {
            [_] => true,
            [first, second] => {
                *second == *first + 1
                    && left[*first] == right[*second]
                    && left[*second] == right[*first]
            }
            _ => false,
        };
    }

    if left.len().checked_add(1) == Some(right.len()) {
        return is_one_insertion_apart(left, right);
    }

    if right.len().checked_add(1) == Some(left.len()) {
        return is_one_insertion_apart(right, left);
    }

    false
}

fn is_one_insertion_apart(shorter: &[u8], longer: &[u8]) -> bool {
    if shorter.len().checked_add(1) != Some(longer.len()) {
        return false;
    }

    let mut shorter_index = 0;
    let mut longer_index = 0;
    let mut skipped = false;

    while shorter_index < shorter.len() && longer_index < longer.len() {
        if shorter[shorter_index] == longer[longer_index] {
            shorter_index += 1;
            longer_index += 1;
            continue;
        }

        if skipped {
            return false;
        }

        skipped = true;
        longer_index += 1;
    }

    true
}

fn typo_candidate(input: &str) -> Option<crate::runtime::intent_resolution::IntentCandidate> {
    let command_head = input.split_whitespace().next()?;
    if operation_by_command_head(command_head).is_some() {
        return None;
    }
    resolve_command_typo(input)
}

fn parse_project_memory_command(input: &str) -> CliInput {
    if let Some(remainder) = command_remainder(input, "memory.project.remember") {
        let Some((kind, content)) = split_token(remainder) else {
            return invalid_memory_command(input);
        };
        let Some(kind) = parse_memory_kind(kind) else {
            return invalid_memory_command(input);
        };
        if content.is_empty() {
            return invalid_memory_command(input);
        }
        return CliInput::MemoryProjectRemember {
            kind,
            content: content.to_string(),
        };
    }

    if let Some(remainder) = command_remainder(input, "memory.project.supersede") {
        let Some((memory_id, remainder)) = split_token(remainder) else {
            return invalid_memory_command(input);
        };
        let Some((kind, content)) = split_token(remainder) else {
            return invalid_memory_command(input);
        };
        let Some(kind) = parse_memory_kind(kind) else {
            return invalid_memory_command(input);
        };
        if memory_id.is_empty() || content.is_empty() {
            return invalid_memory_command(input);
        }
        return CliInput::MemoryProjectSupersede {
            memory_id: memory_id.to_string(),
            kind,
            content: content.to_string(),
        };
    }

    if let Some(remainder) = command_remainder(input, "memory.project.forget") {
        let mut arguments = remainder.split_whitespace();
        let Some(memory_id) = arguments.next() else {
            return invalid_memory_command(input);
        };
        if arguments.next().is_some() {
            return invalid_memory_command(input);
        }
        return CliInput::MemoryProjectForget {
            memory_id: memory_id.to_string(),
        };
    }

    invalid_memory_command(input)
}

fn command_remainder<'a>(input: &'a str, command: &str) -> Option<&'a str> {
    let remainder = input.strip_prefix(command)?;
    if remainder.is_empty() {
        return Some("");
    }
    if !remainder.chars().next().is_some_and(char::is_whitespace) {
        return None;
    }
    Some(remainder.trim())
}

fn split_token(value: &str) -> Option<(&str, &str)> {
    let value = value.trim();
    let split = value.find(char::is_whitespace)?;
    let token = &value[..split];
    let remainder = value[split..].trim();
    Some((token, remainder))
}

fn invalid_memory_command(input: &str) -> CliInput {
    CliInput::Invalid(format!("Invalid project memory command: {input}"))
}

fn parse_set_command(input: &str, command: &str) -> Option<String> {
    if input == command {
        return Some(String::new());
    }

    let remainder = input.strip_prefix(command)?;
    let first = remainder.chars().next()?;
    if !first.is_whitespace() {
        return None;
    }

    Some(strip_optional_quotes(remainder.trim()).to_string())
}

fn strip_optional_quotes(value: &str) -> &str {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        &value[1..value.len() - 1]
    } else {
        value
    }
}
