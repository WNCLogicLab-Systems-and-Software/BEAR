use std::collections::BTreeMap;

use crate::runtime::configuration::RuntimeConfiguration;
use crate::runtime::database::StateStorage;
use crate::runtime::error::RuntimeError;
use crate::runtime::health::HealthStatus;
use crate::runtime::pending_approval::{
    ApprovalOutcome, PendingApproval, PendingProjectRootApproval,
};
use crate::runtime::project_identity::detect_current_project_root;
use crate::runtime::project_memory::{
    ProjectIdentity, ProjectMemory, ProjectMemoryCandidate, ProjectMemoryIndex,
    ProjectMemoryProposal,
};
use crate::runtime::state::{
    CapabilityHistory, RecoveryMode, RuntimeState, ServiceStateRecord, TaskHistory,
};
use crate::runtime::workspace_context::{
    WorkspaceContextState, WorkspaceField, WorkspaceSuggestion, validate_workspace_value,
};

/// Maximum consecutive unclean shutdowns before entering SafeMode.
pub const MAX_CRASH_THRESHOLD: u32 = 3;

/// Inspect persisted boot metadata without initializing a runtime or modifying storage.
/// The result is a diagnostic snapshot, not proof of exclusive ownership or permission to boot.
pub(crate) fn recovery_status(storage: &dyn StateStorage) -> Result<String, RuntimeError> {
    let state = storage.load_state()?;
    let configuration = storage.load_configuration()?;
    let state_status = match state {
        Some(state) => format!(
            "state=present\nclean_shutdown={}\nconsecutive_crashes={}\nrecovery_mode={}",
            state.clean_shutdown, state.consecutive_crashes, state.recovery_mode
        ),
        None => "state=absent".to_string(),
    };
    let config_status = match configuration {
        Some(config) => format!(
            "configuration=present\nconfigured_safe_mode={}",
            config.runtime.safe_mode
        ),
        None => "configuration=absent".to_string(),
    };
    Ok(format!(
        "BEAR recovery metadata (read-only; not a boot authorization)\n{state_status}\n{config_status}"
    ))
}

/// Manages loading, saving, checkpointing, and crash recovery of runtime state.
///
/// The StateManager sits between the RuntimeManager and the persistent storage
/// layer. During boot it loads previous state and configuration, detects crashes,
/// and decides the recovery strategy. During runtime it checkpoints important
/// state transitions. During shutdown it persists the final snapshot.
pub struct StateManager {
    state: RuntimeState,
    configuration: RuntimeConfiguration,
    workspace_context: WorkspaceContextState,
    project_memory_index: ProjectMemoryIndex,
    active_project_memory: Option<ProjectMemory>,
    pending_approval: Option<PendingApproval>,
    storage: Box<dyn StateStorage>,
    recovery_mode: RecoveryMode,
    recovery_forced_safe_mode: bool,
    initialized: bool,
}

impl StateManager {
    /// Create a new StateManager with the provided storage backend.
    pub fn new(storage: Box<dyn StateStorage>) -> Self {
        Self {
            state: RuntimeState::default(),
            configuration: RuntimeConfiguration::default(),
            workspace_context: WorkspaceContextState::default(),
            project_memory_index: empty_project_memory_index(),
            active_project_memory: None,
            pending_approval: None,
            storage,
            recovery_mode: RecoveryMode::Normal,
            recovery_forced_safe_mode: false,
            initialized: false,
        }
    }

    /// Acquire backend ownership before runtime startup or containment reconciliation.
    pub(crate) fn acquire_runtime_ownership(&mut self) -> Result<(), RuntimeError> {
        self.storage.acquire_runtime_ownership()
    }

    /// Initialize the state manager: load previous state, detect crashes, decide recovery mode.
    pub fn initialize(&mut self) -> Result<RecoveryMode, RuntimeError> {
        self.initialized = false;
        // 1. Attempt to load previous state
        let previous_state = self.storage.load_state()?;

        // 2. Attempt to load configuration, workspace context, and project-memory index.
        let loaded_config = self.storage.load_configuration()?;
        let loaded_workspace = self.storage.load_workspace_context()?;
        let loaded_project_index = self.storage.load_project_memory_index()?;

        if self.recovery_forced_safe_mode {
            self.configuration.runtime.safe_mode = false;
            self.recovery_forced_safe_mode = false;
        }
        if let Some(config) = loaded_config {
            self.configuration = config;
        }
        if let Some(workspace) = loaded_workspace {
            self.workspace_context = workspace;
        }
        self.project_memory_index = loaded_project_index.unwrap_or_else(empty_project_memory_index);
        self.active_project_memory = self.load_current_project_memory()?;
        self.pending_approval = None;

        // 3. Detect crash / recovery using the previous persisted boot marker and configuration.
        self.recovery_mode = RecoveryMode::Normal;
        self.state.consecutive_crashes = 0;
        if self.configuration.runtime.safe_mode {
            self.recovery_mode = RecoveryMode::SafeMode;
            if let Some(prev) = &previous_state {
                if !prev.clean_shutdown {
                    self.state.consecutive_crashes = prev.consecutive_crashes.saturating_add(1);
                }
            }
        } else if let Some(prev) = &previous_state {
            if !prev.clean_shutdown {
                self.state.consecutive_crashes = prev.consecutive_crashes.saturating_add(1);
                if self.state.consecutive_crashes >= MAX_CRASH_THRESHOLD {
                    self.recovery_mode = RecoveryMode::SafeMode;
                    self.recovery_forced_safe_mode = true;
                    self.configuration.runtime.safe_mode = true;
                } else {
                    self.recovery_mode = RecoveryMode::Recovering;
                }
            }
        }

        if let Some(prev) = &previous_state {
            // Carry forward cumulative history on both clean and unclean boots.
            self.state.task_history = prev.task_history.clone();
            self.state.capability_history = prev.capability_history.clone();
            self.state.last_boot_time = prev.last_boot_time;
            self.state.last_shutdown_time = prev.last_shutdown_time;
        }

        // 4. Mark new boot timestamp (epoch seconds placeholder)
        self.state.last_boot_time = current_epoch();
        self.state.clean_shutdown = false; // Assume crash until graceful shutdown
        self.state.recovery_mode = self.recovery_mode;
        self.state.system_status = HealthStatus::Initializing;

        // 5. Persist "boot started" marker so crash detection works
        self.storage.save_state(&self.state)?;

        self.initialized = true;
        Ok(self.recovery_mode)
    }

    /// Load previously persisted state, returning it if available.
    pub fn load_state(&self) -> Result<Option<RuntimeState>, RuntimeError> {
        self.storage.load_state()
    }

    /// Save current runtime state to persistent storage.
    pub fn save_state(&mut self) -> Result<(), RuntimeError> {
        self.storage.save_state(&self.state)
    }

    /// Checkpoint current state: capture a mid-session snapshot.
    pub fn checkpoint(&mut self, status: HealthStatus) -> Result<(), RuntimeError> {
        self.state.system_status = status;
        self.storage.save_state(&self.state)
    }

    /// Update service state tracking record.
    pub fn update_service_state(&mut self, record: ServiceStateRecord) {
        self.state
            .service_states
            .insert(record.service_name.clone(), record);
    }

    /// Record a service or task failure.
    pub fn record_failure(&mut self, task_name: &str) {
        self.state.task_history.total_failed += 1;
        self.state.task_history.last_failed_task = Some(task_name.to_string());
    }

    /// Record a task completion.
    pub fn record_task_completion(&mut self) {
        self.state.task_history.total_completed += 1;
    }

    /// Record a capability event (grant, deny, revoke).
    pub fn record_capability_event(&mut self, granted: bool, revoked: bool) {
        if granted {
            self.state.capability_history.grants_issued += 1;
        } else if revoked {
            self.state.capability_history.revoked_grants += 1;
        } else {
            self.state.capability_history.denied_requests += 1;
        }
    }

    /// Perform graceful shutdown: mark clean shutdown and persist final state.
    pub fn shutdown(&mut self, reason: &str) -> Result<(), RuntimeError> {
        // Publish the clean marker last, after the other persistent records succeed.
        let mut configuration = self.configuration.clone();
        if self.recovery_forced_safe_mode {
            configuration.runtime.safe_mode = false;
        }
        self.storage.save_configuration(&configuration)?;
        self.storage
            .save_workspace_context(&self.workspace_context)?;

        let mut final_state = self.state.clone();
        final_state.clean_shutdown = true;
        final_state.consecutive_crashes = 0;
        final_state.shutdown_reason = reason.to_string();
        final_state.last_shutdown_time = current_epoch();
        final_state.system_status = HealthStatus::ShuttingDown;
        final_state.recovery_mode = RecoveryMode::Normal;
        self.storage.save_state(&final_state)?;
        self.state = final_state;
        self.initialized = false;

        Ok(())
    }

    /// Access current runtime state.
    pub fn state(&self) -> &RuntimeState {
        &self.state
    }

    /// Access current runtime state mutably.
    pub fn state_mut(&mut self) -> &mut RuntimeState {
        &mut self.state
    }

    /// Access current configuration.
    pub fn configuration(&self) -> &RuntimeConfiguration {
        &self.configuration
    }

    /// Access current configuration mutably.
    pub fn configuration_mut(&mut self) -> &mut RuntimeConfiguration {
        &mut self.configuration
    }

    /// Access authoritative workspace context.
    pub fn workspace_context(&self) -> &WorkspaceContextState {
        &self.workspace_context
    }

    /// Access the active approved project memory, if the current root is approved.
    pub fn project_memory(&self) -> Option<&ProjectMemory> {
        self.active_project_memory.as_ref()
    }

    /// Access the full project-memory index mapping paths to project IDs.
    pub fn project_memory_index(&self) -> &ProjectMemoryIndex {
        &self.project_memory_index
    }

    /// Load an approved project-memory record by validated project ID without mutating state.
    pub fn load_approved_project_memory(
        &self,
        project_id: &str,
    ) -> Result<Option<ProjectMemory>, RuntimeError> {
        self.storage.load_project_memory(project_id)
    }

    /// Access the one pending approval, if any.
    pub fn pending_approval(&self) -> Option<&PendingApproval> {
        self.pending_approval.as_ref()
    }

    /// Install a pending approval without replacing an unanswered value.
    pub fn set_pending_approval(&mut self, value: PendingApproval) -> Result<(), RuntimeError> {
        if self.pending_approval.is_some() {
            return Err(RuntimeError::InvalidConfiguration(
                "Another approval is already pending".to_string(),
            ));
        }
        self.pending_approval = Some(value);
        Ok(())
    }

    /// Reject and clear the pending approval. Pending approval is session-only.
    pub fn reject_pending_approval(&mut self) -> Option<PendingApproval> {
        let pending = self.pending_approval.take();
        if let Some(PendingApproval::WorkerTaskProposal(ref proposal)) = pending {
            let _ = self
                .storage
                .record_consumed_proposal(&proposal.proposal_id, &proposal.proposal_digest);
        }
        pending
    }

    /// Persist and apply the pending approval as one explicit transaction.
    pub fn accept_pending_approval(&mut self) -> Result<Option<ApprovalOutcome>, RuntimeError> {
        let Some(pending) = self.pending_approval.clone() else {
            return Ok(None);
        };

        match pending {
            PendingApproval::WorkspaceSuggestion(suggestion) => {
                let mut next = self.workspace_context.clone();
                match suggestion.field {
                    WorkspaceField::Project => next.active_project = Some(suggestion.value.clone()),
                    WorkspaceField::Task => next.current_task = Some(suggestion.value.clone()),
                }

                self.storage.save_workspace_context(&next)?;
                self.workspace_context = next;
                self.pending_approval = None;
                Ok(Some(ApprovalOutcome::WorkspaceApplied(suggestion)))
            }
            PendingApproval::ProjectRoot(root_approval) => {
                let project_id = format!(
                    "project-{:06}",
                    self.project_memory_index.next_project_sequence
                );
                let identity = ProjectIdentity {
                    id: project_id.clone(),
                    name: root_approval.candidate.name.clone(),
                    root_path: root_approval.candidate.root_path.clone(),
                    approved_at: current_epoch(),
                };
                let project_memory = ProjectMemory {
                    schema_version: 1,
                    project: identity.clone(),
                    next_memory_sequence: 1,
                    active: vec![],
                    archived: vec![],
                };
                let mut next_index = self.project_memory_index.clone();
                next_index.next_project_sequence += 1;
                next_index
                    .projects
                    .insert(root_approval.candidate.root_path, project_id.clone());

                // Persist the complete project first, then make it discoverable in the index.
                self.storage.save_project_memory(&project_memory)?;
                self.storage.save_project_memory_index(&next_index)?;

                self.project_memory_index = next_index;
                self.active_project_memory = Some(project_memory);
                self.pending_approval = root_approval.follow_up_memory.map(|proposal| {
                    PendingApproval::ProjectMemory(ProjectMemoryCandidate {
                        project_id,
                        mutation: proposal.mutation,
                        source: proposal.source,
                    })
                });

                Ok(Some(ApprovalOutcome::ProjectIdentityApproved(identity)))
            }
            PendingApproval::ProjectMemory(candidate) => {
                let current = self.active_project_memory.as_ref().ok_or_else(|| {
                    RuntimeError::ResourceUnavailable(
                        "No approved project memory is active".to_string(),
                    )
                })?;
                let (next, change) = current.apply_candidate(&candidate, current_epoch())?;

                // Persist the cloned complete project before swapping live memory.
                self.storage.save_project_memory(&next)?;
                self.active_project_memory = Some(next);
                self.pending_approval = None;
                Ok(Some(ApprovalOutcome::ProjectMemoryChanged(change)))
            }
            PendingApproval::WorkerTaskProposal(proposal) => {
                if !proposal.is_valid_digest() {
                    self.pending_approval = None;
                    return Err(RuntimeError::InvalidConfiguration(
                        "Worker task proposal digest verification failed (tampered or corrupted)"
                            .to_string(),
                    ));
                }
                if proposal.is_expired(current_epoch()) {
                    self.pending_approval = None;
                    return Err(RuntimeError::InvalidConfiguration(
                        "Worker task proposal has expired".to_string(),
                    ));
                }
                if self
                    .storage
                    .is_proposal_consumed(&proposal.proposal_id, &proposal.proposal_digest)?
                {
                    self.pending_approval = None;
                    return Err(RuntimeError::InvalidConfiguration(format!(
                        "Worker task proposal '{}' has already been consumed (replay rejected)",
                        proposal.proposal_id
                    )));
                }

                // Record consumption in persistent storage
                self.storage
                    .record_consumed_proposal(&proposal.proposal_id, &proposal.proposal_digest)?;
                self.pending_approval = None;
                Ok(Some(ApprovalOutcome::WorkerTaskApproved(proposal)))
            }
        }
    }

    /// Prepare an unbound memory proposal for the detected current project.
    pub fn prepare_project_memory_proposal(
        &mut self,
        proposal: ProjectMemoryProposal,
    ) -> Result<PendingApproval, RuntimeError> {
        if self.pending_approval.is_some() {
            return Err(RuntimeError::InvalidConfiguration(
                "Another approval is already pending".to_string(),
            ));
        }

        let root = detect_current_project_root()?;
        let pending =
            if let Some(project_id) = self.project_memory_index.projects.get(&root.root_path) {
                let project_id = project_id.clone();
                if self
                    .active_project_memory
                    .as_ref()
                    .is_none_or(|memory| memory.project.id != project_id)
                {
                    self.active_project_memory = self.storage.load_project_memory(&project_id)?;
                }
                if self.active_project_memory.is_none() {
                    return Err(RuntimeError::ResourceUnavailable(format!(
                        "Approved project memory '{project_id}' was not found"
                    )));
                }

                PendingApproval::ProjectMemory(ProjectMemoryCandidate {
                    project_id,
                    mutation: proposal.mutation,
                    source: proposal.source,
                })
            } else {
                PendingApproval::ProjectRoot(PendingProjectRootApproval {
                    candidate: root,
                    follow_up_memory: Some(proposal),
                })
            };

        self.pending_approval = Some(pending.clone());
        Ok(pending)
    }

    /// Access the pending workspace suggestion, if the unified slot contains one.
    pub fn pending_workspace_suggestion(&self) -> Option<&WorkspaceSuggestion> {
        match self.pending_approval.as_ref() {
            Some(PendingApproval::WorkspaceSuggestion(suggestion)) => Some(suggestion),
            _ => None,
        }
    }

    /// Persist an explicit active project update.
    pub fn set_active_project(&mut self, value: &str) -> Result<(), RuntimeError> {
        let value = validate_workspace_value(WorkspaceField::Project, value)?;
        self.persist_workspace_mutation(|workspace| workspace.active_project = Some(value))
    }

    /// Persist an explicit active project clear.
    pub fn clear_active_project(&mut self) -> Result<(), RuntimeError> {
        self.persist_workspace_mutation(|workspace| workspace.active_project = None)
    }

    /// Persist an explicit current task update.
    pub fn set_current_task(&mut self, value: &str) -> Result<(), RuntimeError> {
        let value = validate_workspace_value(WorkspaceField::Task, value)?;
        self.persist_workspace_mutation(|workspace| workspace.current_task = Some(value))
    }

    /// Persist an explicit current task clear.
    pub fn clear_current_task(&mut self) -> Result<(), RuntimeError> {
        self.persist_workspace_mutation(|workspace| workspace.current_task = None)
    }

    /// Compatibility wrapper for installing a workspace suggestion.
    pub fn set_pending_workspace_suggestion(&mut self, suggestion: WorkspaceSuggestion) {
        self.pending_approval = Some(PendingApproval::WorkspaceSuggestion(suggestion));
    }

    /// Reject and clear a pending workspace suggestion without affecting other approval kinds.
    pub fn reject_workspace_suggestion(&mut self) -> Option<WorkspaceSuggestion> {
        if !matches!(
            self.pending_approval.as_ref(),
            Some(PendingApproval::WorkspaceSuggestion(_))
        ) {
            return None;
        }

        match self.pending_approval.take() {
            Some(PendingApproval::WorkspaceSuggestion(suggestion)) => Some(suggestion),
            _ => None,
        }
    }

    /// Persist and apply a pending workspace suggestion.
    pub fn accept_workspace_suggestion(
        &mut self,
    ) -> Result<Option<WorkspaceSuggestion>, RuntimeError> {
        if !matches!(
            self.pending_approval.as_ref(),
            Some(PendingApproval::WorkspaceSuggestion(_))
        ) {
            return Ok(None);
        }

        match self.accept_pending_approval()? {
            Some(ApprovalOutcome::WorkspaceApplied(suggestion)) => Ok(Some(suggestion)),
            _ => Ok(None),
        }
    }

    fn persist_workspace_mutation(
        &mut self,
        mutate: impl FnOnce(&mut WorkspaceContextState),
    ) -> Result<(), RuntimeError> {
        let mut next = self.workspace_context.clone();
        mutate(&mut next);
        self.storage.save_workspace_context(&next)?;
        self.workspace_context = next;
        self.pending_approval = None;
        Ok(())
    }

    fn load_current_project_memory(&self) -> Result<Option<ProjectMemory>, RuntimeError> {
        let root = detect_current_project_root()?;
        let Some(project_id) = self.project_memory_index.projects.get(&root.root_path) else {
            return Ok(None);
        };
        self.storage.load_project_memory(project_id)
    }

    /// Current recovery mode.
    pub fn recovery_mode(&self) -> RecoveryMode {
        self.recovery_mode
    }

    /// Number of consecutive unclean shutdowns detected.
    pub fn consecutive_crashes(&self) -> u32 {
        self.state.consecutive_crashes
    }

    /// Whether the state manager has been initialized.
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Access the task history metrics.
    pub fn task_history(&self) -> &TaskHistory {
        &self.state.task_history
    }

    /// Access the capability history metrics.
    pub fn capability_history(&self) -> &CapabilityHistory {
        &self.state.capability_history
    }
}

fn empty_project_memory_index() -> ProjectMemoryIndex {
    ProjectMemoryIndex {
        schema_version: 1,
        next_project_sequence: 1,
        projects: BTreeMap::new(),
    }
}

/// Returns a monotonic epoch timestamp (seconds since UNIX epoch).
fn current_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
