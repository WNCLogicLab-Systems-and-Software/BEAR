/// Closed inventory of runtime operations available to adaptive intent resolution.
///
/// The registry is authoritative for operation identity, parameter policy, and safety.
/// AI providers may select an operation ID and copy grounded targets, but they cannot
/// add operations, change safety, or grant action authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationSafety {
    ReadOnly,
    UserInitiatedAction,
    Mutation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationParameterPolicy {
    None,
    GroundedTargetRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationId {
    SystemStatus,
    ResourceStatus,
    SchedulerStatus,
    CapabilitiesList,
    StateStatus,
    ConfigurationShow,
    RecoveryStatus,
    MachineStatus,
    HardwareShow,
    HardwareChangeShow,
    SoftwareStatus,
    SoftwareShow,
    ApplicationStatus,
    ApplicationLaunch,
    SteamStatus,
    SteamLibraries,
    GameStatus,
    GameLaunch,
    CapabilityStatus,
    CapabilityShow,
    CapabilityWorkloads,
    ResourcesStatus,
    ResourcesProposal,
    ProfileStatus,
    ProfileRecommend,
    ProjectMemoryStatus,
    ProjectMemoryShow,
    ProjectMemoryArchive,
    ProjectMemoryRoot,
    ProjectShow,
    TaskShow,
    PlanShow,
    ConversationStatus,
    ToolsList,
    SystemCheck,
    ProjectSet,
    ProjectClear,
    TaskSet,
    TaskClear,
    PlanClear,
    ConversationNew,
    ProjectMemoryRemember,
    ProjectMemorySupersede,
    ProjectMemoryForget,
    StateMemoryStatus,
    ModelsList,
    Help,
}

impl OperationId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemStatus => "system_status",
            Self::ResourceStatus => "resource_status",
            Self::SchedulerStatus => "scheduler_status",
            Self::CapabilitiesList => "capabilities_list",
            Self::StateStatus => "state_status",
            Self::ConfigurationShow => "configuration_show",
            Self::RecoveryStatus => "recovery_status",
            Self::MachineStatus => "machine_status",
            Self::HardwareShow => "hardware_show",
            Self::HardwareChangeShow => "hardware_change_show",
            Self::SoftwareStatus => "software_status",
            Self::SoftwareShow => "software_show",
            Self::ApplicationStatus => "application_status",
            Self::ApplicationLaunch => "application_launch",
            Self::SteamStatus => "steam_status",
            Self::SteamLibraries => "steam_libraries",
            Self::GameStatus => "game_status",
            Self::GameLaunch => "game_launch",
            Self::CapabilityStatus => "capability_status",
            Self::CapabilityShow => "capability_show",
            Self::CapabilityWorkloads => "capability_workloads",
            Self::ResourcesStatus => "resources_status",
            Self::ResourcesProposal => "resources_proposal",
            Self::ProfileStatus => "profile_status",
            Self::ProfileRecommend => "profile_recommend",
            Self::ProjectMemoryStatus => "project_memory_status",
            Self::ProjectMemoryShow => "project_memory_show",
            Self::ProjectMemoryArchive => "project_memory_archive",
            Self::ProjectMemoryRoot => "project_memory_root",
            Self::ProjectShow => "project_show",
            Self::TaskShow => "task_show",
            Self::PlanShow => "plan_show",
            Self::ConversationStatus => "conversation_status",
            Self::ToolsList => "tools_list",
            Self::SystemCheck => "system_check",
            Self::ProjectSet => "project_set",
            Self::ProjectClear => "project_clear",
            Self::TaskSet => "task_set",
            Self::TaskClear => "task_clear",
            Self::PlanClear => "plan_clear",
            Self::ConversationNew => "conversation_new",
            Self::ProjectMemoryRemember => "project_memory_remember",
            Self::ProjectMemorySupersede => "project_memory_supersede",
            Self::ProjectMemoryForget => "project_memory_forget",
            Self::StateMemoryStatus => "statememory_status",
            Self::ModelsList => "models_list",
            Self::Help => "help",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisteredOperation {
    pub id: OperationId,
    pub command: &'static str,
    pub command_head: &'static str,
    pub description: &'static str,
    pub safety: OperationSafety,
}

impl RegisteredOperation {
    pub const fn is_read_only(self) -> bool {
        matches!(self.safety, OperationSafety::ReadOnly)
    }

    pub const fn is_user_initiated_action(self) -> bool {
        matches!(self.safety, OperationSafety::UserInitiatedAction)
    }

    pub const fn parameter_policy(self) -> OperationParameterPolicy {
        match self.id {
            OperationId::ApplicationStatus
            | OperationId::ApplicationLaunch
            | OperationId::GameStatus
            | OperationId::GameLaunch => OperationParameterPolicy::GroundedTargetRequired,
            _ => OperationParameterPolicy::None,
        }
    }
}

const fn operation(
    id: OperationId,
    command: &'static str,
    command_head: &'static str,
    description: &'static str,
    safety: OperationSafety,
) -> RegisteredOperation {
    RegisteredOperation {
        id,
        command,
        command_head,
        description,
        safety,
    }
}

pub const REGISTERED_OPERATIONS: &[RegisteredOperation] = &[
    operation(
        OperationId::SystemStatus,
        "system.status",
        "system.status",
        "show overall runtime health, lifecycle state, and registered services",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ResourceStatus,
        "resource.status",
        "resource.status",
        "show current runtime resource usage and availability",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::SchedulerStatus,
        "scheduler.status",
        "scheduler.status",
        "show scheduler state, queue depth, and task execution status",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::CapabilitiesList,
        "capabilities.list",
        "capabilities.list",
        "list registered runtime capabilities and descriptions",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::StateStatus,
        "state.status",
        "state.status",
        "show persistent runtime state and recorded history",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ConfigurationShow,
        "configuration.show",
        "configuration.show",
        "show the current runtime configuration",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::RecoveryStatus,
        "recovery.status",
        "recovery.status",
        "show recovery mode, crash count, and recovery guidance",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::MachineStatus,
        "machine.status",
        "machine.status",
        "show machine-profile cache state, section availability, and pending changes",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::HardwareShow,
        "hardware.show",
        "hardware.show",
        "show the authoritative privacy-safe machine profile",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::HardwareChangeShow,
        "hardware.change.show",
        "hardware.change.show",
        "show the detailed non-sensitive diff for a pending hardware change",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::SoftwareStatus,
        "software.status",
        "software.status",
        "show software-inventory cache state, section availability, counts, and warnings",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::SoftwareShow,
        "software.show",
        "software.show",
        "show the authoritative privacy-safe software inventory summary",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ApplicationStatus,
        "application.status <name>",
        "application.status",
        "show presence/status for a trusted known application using BEAR software inventory",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ApplicationLaunch,
        "application.launch <name>",
        "application.launch",
        "launch a trusted known application only after explicit present-turn human action validation",
        OperationSafety::UserInitiatedAction,
    ),
    operation(
        OperationId::SteamStatus,
        "steam.status",
        "steam.status",
        "show whether the trusted Steam metadata integration is usable",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::SteamLibraries,
        "steam.libraries",
        "steam.libraries",
        "show privacy-safe Steam library coverage and completeness",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::GameStatus,
        "game.status <name>",
        "game.status",
        "show authoritative Steam game installation state for a grounded human target",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::GameLaunch,
        "game.launch <name>",
        "game.launch",
        "launch one unique authoritative launchable Steam record after explicit present-turn human action validation",
        OperationSafety::UserInitiatedAction,
    ),
    operation(
        OperationId::CapabilityStatus,
        "capability.status",
        "capability.status",
        "show hardware-capability evidence, proposal state, and approval authority",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::CapabilityShow,
        "capability.show",
        "capability.show",
        "show deterministic per-resource hardware capability classifications",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::CapabilityWorkloads,
        "capability.workloads",
        "capability.workloads",
        "show Gaming, Development, Research, Media, and Low-Power readiness",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ResourcesStatus,
        "resources.status",
        "resources.status",
        "show approved machine authority and current runtime capacities",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ResourcesProposal,
        "resources.proposal.show",
        "resources.proposal.show",
        "show the pending non-authoritative resource-budget proposal",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ProfileStatus,
        "profile.status",
        "profile.status",
        "show active operating profile, autonomy, cooldown, pause, and lock state",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ProfileRecommend,
        "profile.recommend",
        "profile.recommend",
        "show the current privacy-safe deterministic operating-profile recommendation",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ProjectMemoryStatus,
        "memory.project.status",
        "memory.project.status",
        "show project-memory approval and entry counts",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ProjectMemoryShow,
        "memory.project.show",
        "memory.project.show",
        "show active approved project memories",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ProjectMemoryArchive,
        "memory.project.archive",
        "memory.project.archive",
        "show archived project memories",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ProjectMemoryRoot,
        "memory.project.root",
        "memory.project.root",
        "show the approved project root and identity",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ProjectShow,
        "project.show",
        "project.show",
        "show the active workspace project",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::TaskShow,
        "task.show",
        "task.show",
        "show the current workspace task",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::PlanShow,
        "plan.show",
        "plan.show",
        "show the active proposed plan",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ConversationStatus,
        "conversation.status",
        "conversation.status",
        "show the active AI conversation status",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ToolsList,
        "tools.list",
        "tools.list",
        "list tools available to the WorkbenchOS runtime",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::SystemCheck,
        "system.check",
        "system.check",
        "run the existing read-only system information check",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ProjectSet,
        "project.set <value>",
        "project.set",
        "set the active workspace project",
        OperationSafety::Mutation,
    ),
    operation(
        OperationId::ProjectClear,
        "project.clear",
        "project.clear",
        "clear the active workspace project",
        OperationSafety::Mutation,
    ),
    operation(
        OperationId::TaskSet,
        "task.set <value>",
        "task.set",
        "set the current workspace task",
        OperationSafety::Mutation,
    ),
    operation(
        OperationId::TaskClear,
        "task.clear",
        "task.clear",
        "clear the current workspace task",
        OperationSafety::Mutation,
    ),
    operation(
        OperationId::PlanClear,
        "plan.clear",
        "plan.clear",
        "clear the active proposed plan",
        OperationSafety::Mutation,
    ),
    operation(
        OperationId::ConversationNew,
        "conversation.new",
        "conversation.new",
        "start a new AI conversation",
        OperationSafety::Mutation,
    ),
    operation(
        OperationId::ProjectMemoryRemember,
        "memory.project.remember <kind> <content>",
        "memory.project.remember",
        "propose a new durable project memory",
        OperationSafety::Mutation,
    ),
    operation(
        OperationId::ProjectMemorySupersede,
        "memory.project.supersede <memory-id> <kind> <content>",
        "memory.project.supersede",
        "propose replacing an existing project memory",
        OperationSafety::Mutation,
    ),
    operation(
        OperationId::ProjectMemoryForget,
        "memory.project.forget <memory-id>",
        "memory.project.forget",
        "propose archiving an existing project memory",
        OperationSafety::Mutation,
    ),
    operation(
        OperationId::StateMemoryStatus,
        "statememory.status",
        "statememory.status",
        "show StateMemory connection, revision, freshness, and conflict count",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::ModelsList,
        "models.list",
        "models.list",
        "list local AI models discovered by BEAR",
        OperationSafety::ReadOnly,
    ),
    operation(
        OperationId::Help,
        "help",
        "help",
        "show available BEAR commands and runtime capabilities",
        OperationSafety::ReadOnly,
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationAlias {
    pub phrase: &'static str,
    pub operation: OperationId,
}

pub const REGISTERED_OPERATION_ALIASES: &[OperationAlias] = &[
    OperationAlias {
        phrase: "show the authoritative hardware capability profile",
        operation: OperationId::CapabilityShow,
    },
    OperationAlias {
        phrase: "show workload readiness for this computer",
        operation: OperationId::CapabilityWorkloads,
    },
    OperationAlias {
        phrase: "show the current approved resource authority",
        operation: OperationId::ResourcesStatus,
    },
    OperationAlias {
        phrase: "show the pending resource budget proposal",
        operation: OperationId::ResourcesProposal,
    },
    OperationAlias {
        phrase: "show the operating profile status",
        operation: OperationId::ProfileStatus,
    },
    // Dogfooding Question 1: Hardware
    OperationAlias {
        phrase: "what hardware is installed on my computer",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "what hardware is installed on this computer",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "what hardware is installed",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "what hardware do i have",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "show installed hardware",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "show hardware info",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "show hardware",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "show my hardware",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "what are my computer hardware specs",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "what hardware do i have",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "what is my hardware",
        operation: OperationId::HardwareShow,
    },
    OperationAlias {
        phrase: "inspect hardware",
        operation: OperationId::HardwareShow,
    },
    // Dogfooding Question 2: Development Projects
    OperationAlias {
        phrase: "what do you know about my development projects",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "what do you know about my projects",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "what projects do you know about",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "show development projects",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "show project memory",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "show active projects",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "tell me about my development projects",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "tell me about my projects",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "what are my development projects",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "what are my projects",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "what projects are you aware of",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "what development projects are you aware of",
        operation: OperationId::ProjectMemoryShow,
    },
    OperationAlias {
        phrase: "what is my active workspace",
        operation: OperationId::ProjectMemoryShow,
    },
    // Dogfooding Question 3: StateMemory
    OperationAlias {
        phrase: "is statememory connected and what information does it provide",
        operation: OperationId::StateMemoryStatus,
    },
    OperationAlias {
        phrase: "is statememory connected",
        operation: OperationId::StateMemoryStatus,
    },
    OperationAlias {
        phrase: "what is statememory status",
        operation: OperationId::StateMemoryStatus,
    },
    OperationAlias {
        phrase: "show statememory status",
        operation: OperationId::StateMemoryStatus,
    },
    OperationAlias {
        phrase: "check statememory connection",
        operation: OperationId::StateMemoryStatus,
    },
    OperationAlias {
        phrase: "what information does statememory provide",
        operation: OperationId::StateMemoryStatus,
    },
    OperationAlias {
        phrase: "check statememory",
        operation: OperationId::StateMemoryStatus,
    },
    OperationAlias {
        phrase: "is statememory running",
        operation: OperationId::StateMemoryStatus,
    },
    // Dogfooding Question 4: Local AI Models
    OperationAlias {
        phrase: "what local ai models are available on my computer",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "what local ai models are available",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "what local models are available on my computer",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "what local models are available",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "what models are available",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "show available models",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "list local models",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "list models",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "list my local ai models",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "what local models do i have",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "what ai models are available on my computer",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "what ai models are available",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "what models are installed",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "show local models",
        operation: OperationId::ModelsList,
    },
    OperationAlias {
        phrase: "show installed models",
        operation: OperationId::ModelsList,
    },
    // Dogfooding Question 5: Help & Capabilities
    OperationAlias {
        phrase: "what can you currently help me with",
        operation: OperationId::Help,
    },
    OperationAlias {
        phrase: "what can you help me with",
        operation: OperationId::Help,
    },
    OperationAlias {
        phrase: "what can you do",
        operation: OperationId::Help,
    },
    OperationAlias {
        phrase: "show help",
        operation: OperationId::Help,
    },
    OperationAlias {
        phrase: "what commands can i run",
        operation: OperationId::Help,
    },
    OperationAlias {
        phrase: "what can you do for me",
        operation: OperationId::Help,
    },
    OperationAlias {
        phrase: "what are your capabilities",
        operation: OperationId::Help,
    },
    OperationAlias {
        phrase: "what capabilities do you have",
        operation: OperationId::Help,
    },
    OperationAlias {
        phrase: "how can you help me",
        operation: OperationId::Help,
    },
];

pub fn operation_by_alias(phrase: &str) -> Option<&'static RegisteredOperation> {
    let id = REGISTERED_OPERATION_ALIASES
        .iter()
        .find(|alias| alias.phrase == phrase)?
        .operation;
    Some(operation_by_id(id))
}

pub fn operation_by_id(id: OperationId) -> &'static RegisteredOperation {
    REGISTERED_OPERATIONS
        .iter()
        .find(|operation| operation.id == id)
        .expect("every OperationId must be present in REGISTERED_OPERATIONS")
}

pub fn operation_by_name(name: &str) -> Option<&'static RegisteredOperation> {
    REGISTERED_OPERATIONS
        .iter()
        .find(|operation| operation.id.as_str() == name)
}

pub fn operation_by_command_head(command_head: &str) -> Option<&'static RegisteredOperation> {
    REGISTERED_OPERATIONS
        .iter()
        .find(|operation| operation.command_head == command_head)
}
