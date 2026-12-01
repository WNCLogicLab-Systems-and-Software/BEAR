use crate::runtime::health::HealthStatus;
use crate::runtime::project_memory::ProjectMemoryKind;
use crate::runtime::state::RecoveryMode;
use crate::runtime::task::TaskPriority;

mod statememory_event;
mod user_action_rejection;
pub(crate) use user_action_rejection::{canonical_user_action, user_action_rejection_reason};

/// Runtime events emitted by trusted runtime subsystems.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeEvent {
    ServiceRegistered {
        name: String,
    },
    ServiceStarted {
        name: String,
    },
    ServiceStopped {
        name: String,
    },
    ServiceFailed {
        name: String,
        error: String,
    },
    HealthChanged {
        name: String,
        old: HealthStatus,
        new: HealthStatus,
    },
    SystemHealthChanged {
        status: HealthStatus,
    },

    TaskCreated {
        task_id: String,
        name: String,
        owner: String,
    },
    TaskQueued {
        task_id: String,
        priority: TaskPriority,
    },
    TaskStarted {
        task_id: String,
        name: String,
        owner: String,
    },
    TaskCompleted {
        task_id: String,
        name: String,
    },
    TaskFailed {
        task_id: String,
        name: String,
        error: String,
    },
    TaskCancelled {
        task_id: String,
    },
    TaskWaitingForResources {
        task_id: String,
        name: String,
    },

    CapabilityRegistered {
        capability_id: String,
        name: String,
        owner: String,
    },
    CapabilityRequested {
        requester: String,
        capability_id: String,
        action: String,
    },
    CapabilityGranted {
        requester: String,
        capability_id: String,
        grant_id: String,
    },
    CapabilityDenied {
        requester: String,
        capability_id: String,
        reason: String,
    },
    CapabilityRevoked {
        requester: String,
        capability_id: String,
        grant_id: String,
    },

    // Typed BEAR authority lifecycle events. These contain stable identifiers
    // and reason codes only; resource scopes and effect payloads are excluded.
    RequesterRegistered {
        requester_uid: String,
        requester_instance_uid: String,
        requester_kind: String,
        parent_requester_uid: Option<String>,
    },
    RequesterRegistrationRejected {
        requester_kind: String,
        parent_requester_uid: Option<String>,
        reason_code: String,
    },
    RequesterPolicyRegistered {
        requester_uid: String,
        policy_version: u64,
    },
    RequesterPolicyRejected {
        requester_uid: String,
        policy_version: u64,
        reason_code: String,
    },
    CapabilityAuthorizationAllowed {
        requester_uid: String,
        capability_id: String,
        operation_id: String,
    },
    CapabilityAuthorizationRequiresApproval {
        approval_uid: String,
        requester_uid: String,
        capability_id: String,
        operation_id: String,
        policy_version: u64,
    },
    CapabilityAuthorizationDenied {
        requester_uid: String,
        capability_id: String,
        operation_id: String,
        reason_code: String,
    },
    CapabilityApprovalAccepted {
        approval_uid: String,
        requester_uid: String,
        capability_id: String,
        delegation_uid: String,
    },
    CapabilityApprovalRejected {
        approval_uid: String,
        requester_uid: String,
        capability_id: String,
        reason_code: String,
    },
    CapabilityDelegationIssued {
        delegation_uid: String,
        authority_uid: String,
        requester_uid: String,
        parent_delegation_uid: Option<String>,
        capability_id: String,
        operation_id: String,
        policy_version: u64,
    },
    CapabilityDelegationConsumed {
        delegation_uid: String,
        requester_uid: String,
        remaining_uses: u32,
    },
    CapabilityDelegationRevoked {
        delegation_uid: String,
        requester_uid: String,
        reason_code: String,
    },
    CapabilityDelegationExpired {
        delegation_uid: String,
        requester_uid: String,
    },
    CapabilityDelegationExhausted {
        delegation_uid: String,
        requester_uid: String,
    },
    RequesterQuarantined {
        requester_uid: String,
    },
    AuthorityLockdownEntered,

    TrustRootStatus {
        trust_domain_id: String,
        available: bool,
        reason_code: Option<String>,
    },
    SigningKeyRotated {
        trust_domain_id: String,
        previous_key_id: String,
        current_key_id: String,
    },
    SigningKeyRevoked {
        trust_domain_id: String,
        key_id: String,
    },
    CredentialIssued {
        credential_uid: String,
        requester_uid: String,
        key_id: String,
    },
    CredentialRevoked {
        credential_uid: String,
        requester_uid: String,
    },
    CredentialVerificationRejected {
        credential_uid: Option<String>,
        requester_uid: String,
        reason_code: String,
    },
    DelegationSigned {
        delegation_uid: String,
        requester_uid: String,
        key_id: String,
    },
    DelegationVerificationRejected {
        delegation_uid: String,
        requester_uid: String,
        reason_code: String,
    },

    // Phase 2.4C containment lifecycle events. These intentionally carry
    // stable identifiers, reviewed profile metadata, and reason codes only.
    CapsuleLaunchRequested {
        capsule_uid: String,
        requester_uid: String,
        profile_id: String,
        profile_version: u32,
    },
    CapsuleLaunchRejected {
        capsule_uid: String,
        requester_uid: String,
        profile_id: String,
        profile_version: u32,
        reason_code: String,
    },
    CapsuleStarted {
        capsule_uid: String,
        unit_name: String,
        profile_id: String,
        profile_version: u32,
    },
    CapsuleReady {
        capsule_uid: String,
        process_binding_uid: String,
        requester_uid: String,
        profile_id: String,
        profile_version: u32,
    },
    ProcessBound {
        binding_uid: String,
        capsule_uid: String,
        requester_uid: String,
    },
    CapsuleQuarantined {
        capsule_uid: String,
        requester_uid: String,
        reason_code: String,
    },
    CapsuleTerminationRequested {
        capsule_uid: String,
        reason_code: String,
    },
    CapsuleTerminated {
        capsule_uid: String,
        reason_code: String,
    },
    StaleCapsuleReconciled {
        unit_name: String,
        reason_code: String,
    },
    ContainmentControlUnavailable {
        control: String,
        reason_code: String,
    },

    StateLoaded,
    StateSaved,
    ConfigurationLoaded,
    ConfigurationChanged {
        key: String,
        value: String,
    },
    RecoveryStarted {
        mode: RecoveryMode,
        reason: String,
    },
    RecoveryCompleted {
        mode: RecoveryMode,
    },
    CrashDetected {
        consecutive_crashes: u32,
    },

    PlanProposed {
        plan_id: String,
        step_count: usize,
    },
    PlanReplaced {
        previous_plan_id: String,
        plan_id: String,
        step_count: usize,
    },
    PlanCleared {
        plan_id: String,
    },

    ProjectIdentityApproved {
        project_id: String,
    },
    ProjectMemorySuggested {
        project_id: String,
        kind: ProjectMemoryKind,
    },
    ProjectMemoryApproved {
        project_id: String,
        memory_id: String,
        kind: ProjectMemoryKind,
    },
    ProjectMemoryRejected {
        project_id: String,
        kind: ProjectMemoryKind,
    },
    ProjectMemorySuperseded {
        project_id: String,
        previous_memory_id: String,
        memory_id: String,
    },
    ProjectMemoryForgotten {
        project_id: String,
        memory_id: String,
    },

    // Hardware capability, authority, and operating-profile audit events.
    HardwareCapabilityDerived {
        available_resources: usize,
    },
    ResourceBudgetProposalCreated {
        hardware_changed: bool,
    },
    ResourceBudgetApproved {
        overridden_resources: usize,
    },
    ResourceBudgetRejected {
        reason_code: String,
    },
    ResourceOverrideSet {
        resource: String,
        value: u64,
    },
    ResourceOverrideCleared {
        resource: String,
    },
    ApprovedResourceBudgetLoaded {
        overridden_resources: usize,
    },
    LiveAllowanceReduced {
        resource: String,
    },
    LiveAllowanceRestored {
        resource: String,
    },
    ProfileRecommended {
        profile: String,
        reason_codes: Vec<String>,
    },
    ProfileActivatedManually {
        previous_profile: String,
        profile: String,
    },
    ProfileActivatedAutomatically {
        previous_profile: String,
        profile: String,
        reason_codes: Vec<String>,
    },
    ProfileActivationFailed {
        profile: String,
        reason_code: String,
    },
    ProfileAutonomyChanged {
        mode: String,
    },
    ProfileLockSet {
        profile: String,
        expires_at_unix_seconds: u64,
    },
    ProfileLockCleared,

    /// A bounded user-action denial before any effect adapter is called.
    /// Only canonical action labels and stable boundary reason codes belong here.
    UserActionRejected {
        action: String,
        reason_code: String,
    },
    /// A successful bounded consumer application launch authorized by the
    /// original human turn. Carries no executable path or command arguments.
    ApplicationLaunchSucceeded {
        application: String,
        authority: String,
    },
    /// A successful bounded native window focus that completed final
    /// post-effect validation under the original explicit human request.
    WindowFocusSucceeded {
        application: String,
        window_id: String,
        authority: String,
    },
    /// A successful Steam game launch. `app_id` originates from the trusted
    /// parsed Steam record, never model/user execution material.
    GameLaunchSucceeded {
        game: String,
        source: String,
        app_id: u32,
        authority: String,
    },

    /// Read-only evidence observed by StateMemory.
    ///
    /// This event intentionally carries only bounded provenance metadata. It does
    /// not contain before/after state, raw JSON, paths, or any authority-bearing
    /// command payload.
    StateMemoryObserved {
        event_id: String,
        revision: u64,
        category: String,
        event_type: String,
        subject: String,
    },

    AIRequestSubmitted {
        request_id: String,
        prompt: String,
    },
    AIResponseReceived {
        request_id: String,
        model: String,
        content: String,
    },
    AIRequestFailed {
        request_id: String,
        error: String,
    },
}

pub trait EventListener: Send + Sync {
    fn on_event(&self, event: &RuntimeEvent);
}
