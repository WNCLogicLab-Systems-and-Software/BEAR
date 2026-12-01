/// Core Runtime Service infrastructure for WorkbenchOS.
///
/// Contains the OS service supervisor, service registry, lifecycle manager,
/// health monitor, dependency resolver, resource manager, task scheduler,
/// capability authorization system, persistent state & configuration manager,
/// and runtime event system.
pub mod agent_adapter;
pub mod agent_worker_workflow;
pub mod ai_conversation;
pub mod authorization;
pub mod capability;
pub mod capability_context;
pub mod capability_manager;
pub mod capability_registry;
pub mod capability_store;
pub mod capsule_manager;
#[path = "../capsule_protocol.rs"]
pub(crate) mod capsule_protocol;
pub mod clock;
pub mod communication;
pub mod configuration;
pub mod consumer_capability_runtime;
pub mod containment;
pub mod containment_compiler;
pub mod containment_demo;
pub mod containment_probe;
pub mod containment_profile;
pub mod context_builder;
pub mod crypto_identity;
pub mod database;
pub mod dependency;
pub mod error;
pub mod event_bus;
pub mod event_journal;
pub mod events;
pub mod executor;
pub mod file_signing_key_provider;
pub mod first_run;
pub mod grant_scope;
pub mod hardware_capability;
pub mod hardware_capability_commands;
pub mod hardware_capability_runtime;
pub mod health;
pub mod health_monitor;
pub mod identity_attestation_broker;
pub mod inference_broker;
pub mod intent_resolution;
pub mod known_application;
pub mod lifecycle;
pub mod linux_software_probe;
pub mod linux_steam_adapter;
pub mod linux_system_probe;
pub mod local_intelligence;
pub mod machine_profile;
pub mod machine_profile_runtime;
pub mod machine_profile_service;
pub mod manager;
pub mod operating_profile;
pub mod operation_registry;
pub mod operator_contract;
pub mod pending_approval;
pub mod permission;
pub mod persistence_surface;
pub mod plan;
pub mod planning;
pub mod process_binding;
pub mod profile_automation;
pub mod profile_coordinator;
pub mod profile_recommendation;
pub mod profile_runtime;
pub mod project_awareness;
pub mod project_identity;
pub mod project_memory;
pub mod read_only_query;
pub mod registry;
pub mod requester_identity;
pub mod requester_policy;
pub mod resource_budget;
pub mod resource_manager;
pub mod resource_monitor;
pub mod resource_request;
pub mod resources;
pub mod scheduler;
pub mod service;
pub mod signing_key_provider;
pub mod software_inventory;
pub mod software_inventory_runtime;
pub mod software_inventory_service;
pub mod software_inventory_store;
pub mod state;
pub mod state_manager;
pub mod statememory_ai_context;
pub mod statememory_conflict;
pub mod statememory_protocol;
pub mod statememory_provenance;
pub mod statememory_provenance_listener;
pub mod statememory_provenance_sender;
pub mod statememory_service;
pub mod statememory_transport;
pub mod steam_inventory;
pub mod steam_vdf;
pub mod storage_root;
pub mod supervisor;
pub mod systemd_capsule_backend;
pub mod task;
pub mod task_queue;
pub mod user_action_authority;
pub mod worker_context_bundle;
pub mod worker_result;
pub mod workload_readiness;
pub mod workspace_context;
pub mod workspace_materializer;

#[cfg(test)]
mod agent_adapter_tests;
#[cfg(test)]
mod ai_conversation_tests;
#[cfg(test)]
mod capability_authority_tests;
#[cfg(test)]
mod capability_context_tests;
#[cfg(test)]
mod capability_store_tests;
#[cfg(test)]
mod capability_tests;
#[cfg(test)]
mod capsule_manager_tests;
#[cfg(test)]
mod communication_tests;
#[cfg(test)]
mod consumer_action_isolation_tests;
#[cfg(test)]
mod consumer_capability_runtime_tests;
#[cfg(test)]
mod consumer_provenance_tests;
#[cfg(test)]
mod consumer_security_tests;
#[cfg(test)]
mod containment_events_tests;
#[cfg(test)]
mod containment_probe_tests;
#[cfg(test)]
mod containment_tests;
#[cfg(test)]
mod context_builder_tests;
#[cfg(test)]
mod corrective_closure_tests;
#[cfg(test)]
mod crypto_identity_tests;
#[cfg(test)]
mod crypto_lifecycle_tests;
#[cfg(test)]
mod default_storage_tests;
#[cfg(test)]
mod event_journal_tests;
#[cfg(test)]
mod grounded_intelligence_tests;
#[cfg(test)]
mod hardware_capability_runtime_tests;
#[cfg(test)]
mod hardware_capability_tests;
#[cfg(test)]
mod inference_broker_tests;
#[cfg(test)]
mod intent_resolution_tests;
#[cfg(test)]
mod known_application_tests;
#[cfg(test)]
mod linux_software_package_tests;
#[cfg(test)]
mod linux_software_probe_tests;
#[cfg(test)]
mod linux_software_tool_tests;
#[cfg(test)]
mod linux_steam_adapter_tests;
#[cfg(test)]
mod linux_system_probe_tests;
#[cfg(test)]
mod machine_profile_runtime_tests;
#[cfg(test)]
mod machine_profile_service_tests;
#[cfg(test)]
mod machine_profile_startup_fallback_tests;
#[cfg(test)]
mod machine_profile_store_tests;
#[cfg(test)]
mod machine_profile_tests;
#[cfg(test)]
mod operating_profile_tests;
#[cfg(test)]
mod operation_registry_tests;
#[cfg(test)]
mod operator_contract_tests;
#[cfg(test)]
mod pending_approval_prompt_tests;
#[cfg(test)]
mod pending_approval_tests;
#[cfg(test)]
mod persistence_tests;
#[cfg(test)]
mod plan_tests;
#[cfg(test)]
mod planning_tests;
#[cfg(test)]
mod process_binding_tests;
#[cfg(test)]
mod profile_automation_tests;
#[cfg(test)]
mod profile_recommendation_tests;
#[cfg(test)]
mod profile_runtime_tests;
#[cfg(test)]
mod project_identity_tests;
#[cfg(test)]
mod project_memory_persistence_tests;
#[cfg(test)]
mod project_memory_tests;
#[cfg(test)]
mod read_only_query_tests;
#[cfg(test)]
mod resource_budget_tests;
#[cfg(test)]
mod resource_tests;
#[cfg(test)]
mod scheduler_tests;
#[cfg(test)]
mod software_inventory_runtime_tests;
#[cfg(test)]
mod software_inventory_service_tests;
#[cfg(test)]
mod software_inventory_store_tests;
#[cfg(test)]
mod software_inventory_tests;
#[cfg(test)]
mod statememory_ai_context_tests;
#[cfg(test)]
mod statememory_authority_tests;
#[cfg(test)]
mod statememory_conflict_tests;
#[cfg(test)]
mod statememory_live_integration_tests;
#[cfg(test)]
mod statememory_protocol_tests;
#[cfg(test)]
mod statememory_provenance_sender_tests;
#[cfg(test)]
mod statememory_provenance_serialization_tests;
#[cfg(test)]
mod statememory_provenance_tests;
#[cfg(test)]
mod statememory_registration_tests;
#[cfg(test)]
mod statememory_service_tests;
#[cfg(test)]
mod statememory_transport_tests;
#[cfg(test)]
mod statememory_worker_lifecycle_tests;
#[cfg(test)]
mod steam_inventory_tests;
#[cfg(test)]
mod steam_vdf_tests;
#[cfg(test)]
mod supervisor_tests;
#[cfg(test)]
mod systemd_capsule_backend_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trust_root_store_tests;
#[cfg(test)]
mod user_action_authority_tests;
#[cfg(test)]
mod worker_boundary_isolation_tests;
#[cfg(test)]
mod worker_context_bundle_tests;
#[cfg(test)]
mod worker_result_tests;
#[cfg(test)]
mod workload_readiness_tests;
#[cfg(test)]
mod workspace_context_tests;
#[cfg(test)]
mod workspace_materializer_tests;

pub use capability::Capability;
pub use capability_context::{
    MAX_CAPABILITY_CONTEXT_BYTES, build_capability_context, render_capability_context,
};
pub use capability_manager::{CapabilityGrant, CapabilityManager, CapabilityRequest};
pub use capability_registry::CapabilityRegistry;
pub use capability_store::{
    ApprovedBudgetStore, AutomationSettingsStore, CapabilityProfileStore, FileApprovedBudgetStore,
    FileAutomationSettingsStore, FileCapabilityProfileStore, MAX_CAPABILITY_RECORD_BYTES,
};
#[cfg(test)]
pub use capsule_manager::IsolatedTestCapsuleUnitBackend;
pub use capsule_manager::{CapsuleHandle, CapsuleLaunchRequest, CapsuleManager};
pub use communication::{
    CommunicationEdge, CommunicationEdgeKind, CommunicationEndpointClass, CommunicationPlanError,
    WorkerCommunicationPlan, communication_reason_code,
};
pub use configuration::RuntimeConfiguration;
pub use consumer_capability_runtime::{
    CONSUMER_CAPABILITY_SERVICE_NAME, ConsumerCapabilityAccess, ConsumerCapabilityRuntimeService,
};
pub use context_builder::{
    MAX_RUNTIME_CONTEXT_BYTES, MachineContextSnapshot, RuntimeContextBuilder,
    RuntimeContextSnapshot, SoftwareContextSectionStatus, SoftwareContextSnapshot,
    SoftwareManagerContext, SoftwareToolContext,
};
pub use database::{FileStateStorage, StateStorage};
pub use dependency::DependencyResolver;
pub use error::RuntimeError;
pub use event_bus::EventBus;
pub use event_journal::RuntimeEventJournal;
pub use events::{EventListener, RuntimeEvent};
pub use executor::TaskExecutor;
pub use hardware_capability::{
    CAPABILITY_RULESET_VERSION, CapabilityMeasurement, CapabilityTier,
    HARDWARE_CAPABILITY_SCHEMA_VERSION, HardwareCapabilityProfile, ResourceCapability,
    derive_hardware_capability,
};
pub use hardware_capability_commands::HardwareCapabilityCommandAccess;
pub use hardware_capability_runtime::{
    HARDWARE_CAPABILITY_SERVICE_NAME, HardwareCapabilityAccess, HardwareCapabilityRuntimeService,
};
pub use health::HealthStatus;
pub use health_monitor::HealthMonitor;
pub use known_application::{ApplicationPresence, KnownApplication, KnownApplicationStatus};
pub use lifecycle::{LifecycleManager, LifecycleState};
pub use linux_steam_adapter::{
    LaunchOutcome, SteamIntegrationState, SteamMetadataScanner, SteamScanResult,
    TrustedSteamLauncher,
};
pub use linux_system_probe::{
    AllowedCommand, CommandOutput, CommandRunner, FileSystemReader, LinuxFileSystemReader,
    LinuxSystemProbe, StrictCommandRunner,
};
pub use machine_profile::{
    BatteryInfo, CpuInfo, DisplayInfo, GpuInfo, HardwareFingerprint, MachineChangeCategory,
    MachineFieldChange, MachineProfile, MachineProfileDiff, MemoryInfo, NetworkAdapter,
    PlatformInfo, ProfileSection, StorageDevice,
};
pub use machine_profile_runtime::{
    MACHINE_PROFILE_SERVICE_NAME, MachineProfileAccess, MachineProfileRuntimeService,
};
pub use machine_profile_service::{
    FileMachineProfileStore, MAX_MACHINE_PROFILE_CACHE_BYTES, MachineProfileRefresh,
    MachineProfileService, MachineProfileStore, PROFILE_MAX_AGE_SECONDS,
    PendingMachineProfileUpdate, SystemProbe,
};
pub use manager::RuntimeManager;
pub use operating_profile::{
    LiveAllowance, OPERATING_PROFILE_RULESET_VERSION, OperatingProfile, ProfileAllocation,
    activate_profile, allocation_for, live_allowance,
};
pub use permission::{Permission, PermissionSet};
pub use plan::{
    MAX_PLAN_GOAL_CHARS, MAX_PLAN_ITEM_CHARS, MAX_PLAN_LIST_ITEMS, MAX_PLAN_STEPS, PermissionLevel,
    Plan, PlanCandidate, PlanPermission, PlanRisk, PlanStep, validate_plan_text,
};
pub use profile_automation::{
    AUTOMATIC_SWITCH_COOLDOWN_SECONDS, AutomationDecision, MANUAL_OVERRIDE_PAUSE_SECONDS,
    MAX_LOCK_MINUTES, MIN_LOCK_MINUTES, PROFILE_AUTOMATION_RULESET_VERSION,
    PROFILE_AUTOMATION_SCHEMA_VERSION, ProfileAutomationEngine, ProfileAutomationSettings,
    ProfileAutonomy, ProfileLock, REQUIRED_CONSECUTIVE_WINS, SUSTAINED_EVIDENCE_SECONDS,
};
pub use profile_coordinator::{ProfileSignalCoordinator, ProfileSignalOutcome};
pub use profile_recommendation::{
    ApplicationCategory, ApplicationIdentity, PowerState, PressureLevel, PressureSnapshot,
    ProfileRecommendation, RecommendationSignalSource, RecommendationSignals, recommend_profile,
};
pub use profile_runtime::{PROFILE_RUNTIME_SERVICE_NAME, ProfileRuntimeService};
pub use read_only_query::ReadOnlyRuntimeQuery;
pub use registry::{ServiceEntry, ServiceRegistry};
pub use resource_budget::{
    ApprovedResourceBudget, BudgetResource, RESOURCE_BUDGET_RULESET_VERSION,
    RESOURCE_BUDGET_SCHEMA_VERSION, ResourceBudgetProposal, ResourceCapacities, ceil_percent,
    physical_capacities, propose_resource_budget, subtract_floor_zero, validate_not_above_physical,
};
pub use resource_manager::{CapacityUpdate, ResourceManager};
pub use resource_monitor::ResourceMonitor;
pub use resource_request::{ResourceAllocation, ResourceRequest};
pub use resources::{ResourceState, ResourceType};
pub use scheduler::Scheduler;
pub use service::RuntimeService;
pub use software_inventory_runtime::{
    SOFTWARE_INVENTORY_SERVICE_NAME, SoftwareInventoryAccess, SoftwareInventoryRuntimeService,
};
pub use state::{
    CapabilityHistory, RecoveryMode, ResourceHistory, RuntimeState, ServiceStateRecord, TaskHistory,
};
pub use state_manager::StateManager;
pub use statememory_conflict::StateMemoryConflict;
pub use statememory_service::{
    EvidenceFreshness, STATEMEMORY_SERVICE_NAME, StateMemoryConnectionStatus,
    StateMemoryRuntimeService,
};
pub use statememory_transport::{
    StateMemoryPaths, StateMemoryTransport, StateMemoryTransportEvent,
};
pub use steam_inventory::{
    GameLookupResult, GameSummary, LaunchableSteamGame, SteamGameInstallState, SteamGameRecord,
    SteamInventory, SteamInventoryCompleteness,
};
pub use supervisor::Supervisor;
pub use task::{Task, TaskPriority, TaskStatus};
pub use task_queue::TaskQueue;
pub use user_action_authority::{
    AuthorizedUserAction, UserActionAuthorityError, authorize_user_action,
};
pub use workload_readiness::{
    WORKLOAD_RULESET_VERSION, WorkloadAssessment, WorkloadAssessments, WorkloadKind,
    WorkloadReadiness, assess_workloads,
};
pub use workspace_context::{WorkspaceContextState, WorkspaceField, WorkspaceSuggestion};

pub use worker_context_bundle::{
    MAX_WORKER_CONTEXT_BYTES, MAX_WORKER_TASK_BYTES, WORKER_CONTEXT_SCHEMA_VERSION,
    WORKER_CONTEXT_TARGET, WorkerContextBundle, WorkerContextError, WorkerRuntimeEvidence,
    WorkerStateMemoryEvidence, worker_context_reason_code,
};

pub use worker_result::{
    MAX_WORKER_RESULT_BYTES, WORKER_RESULT_DIRECTORY, WORKER_RESULT_FILENAME,
    WORKER_RESULT_SCHEMA_VERSION, WORKER_RESULT_TARGET, WorkerCheckStatus, WorkerResultCheck,
    WorkerResultError, WorkerResultOutcome, WorkerResultProposal, decode_worker_result,
    read_worker_result, worker_result_path, worker_result_reason_code,
};
