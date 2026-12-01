use std::collections::VecDeque;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use super::RuntimeError;
use super::events::{RuntimeEvent, canonical_user_action, user_action_rejection_reason};
use super::health::HealthStatus;
use super::statememory_protocol::{
    BearAckStatus, BearProvenanceAck, BearProvenanceDetails, BearProvenanceEvent,
    MAX_BEAR_PROVENANCE_BYTES,
};

pub const MAX_PROVENANCE_QUEUE_EVENTS: usize = 256;
pub const MAX_PROVENANCE_QUEUE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenancePriority {
    Routine,
    Lifecycle,
    Authority,
}

impl ProvenancePriority {
    const fn rank(self) -> u8 {
        match self {
            Self::Routine => 0,
            Self::Lifecycle => 1,
            Self::Authority => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QueuedProvenanceEvent {
    event_id: String,
    serialized: Vec<u8>,
    priority: ProvenancePriority,
}

#[derive(Debug, Default)]
pub struct ProvenanceRetryQueue {
    events: VecDeque<QueuedProvenanceEvent>,
    total_bytes: usize,
    dropped_low_priority_count: u64,
    rejected_count: u64,
    last_rejection_reason: Option<String>,
}

impl ProvenanceRetryQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(
        &mut self,
        event_id: impl Into<String>,
        serialized: Vec<u8>,
        priority: ProvenancePriority,
    ) -> Result<(), RuntimeError> {
        if serialized.is_empty() {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:empty_serialized_event".to_string(),
            ));
        }
        if serialized.len() > MAX_BEAR_PROVENANCE_BYTES {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:event_too_large".to_string(),
            ));
        }

        let event_id = event_id.into();
        if event_id.is_empty() {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:empty_event_id".to_string(),
            ));
        }

        self.total_bytes = self.total_bytes.saturating_add(serialized.len());
        self.events.push_back(QueuedProvenanceEvent {
            event_id,
            serialized,
            priority,
        });
        self.enforce_bounds();
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub const fn dropped_low_priority_count(&self) -> u64 {
        self.dropped_low_priority_count
    }

    pub const fn rejected_count(&self) -> u64 {
        self.rejected_count
    }

    pub fn last_rejection_reason(&self) -> Option<&str> {
        self.last_rejection_reason.as_deref()
    }

    pub fn contains_event_id(&self, event_id: &str) -> bool {
        self.events.iter().any(|event| event.event_id == event_id)
    }

    pub fn front_event_id(&self) -> Option<&str> {
        self.events.front().map(|event| event.event_id.as_str())
    }

    pub fn front_serialized(&self) -> Option<&[u8]> {
        self.events.front().map(|event| event.serialized.as_slice())
    }

    pub fn apply_ack(&mut self, ack: &BearProvenanceAck) -> Result<(), RuntimeError> {
        let Some(front) = self.events.front() else {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:ack_without_pending_event".to_string(),
            ));
        };

        if front.event_id != ack.event_id {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:ack_event_id_mismatch".to_string(),
            ));
        }

        let removed = self.events.pop_front().ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "statememory_provenance:ack_without_pending_event".to_string(),
            )
        })?;
        self.total_bytes = self.total_bytes.saturating_sub(removed.serialized.len());

        if ack.status == BearAckStatus::Rejected {
            self.rejected_count = self.rejected_count.saturating_add(1);
            self.last_rejection_reason = ack.reason_code.clone();
        }

        Ok(())
    }

    fn enforce_bounds(&mut self) {
        while self.events.len() > MAX_PROVENANCE_QUEUE_EVENTS
            || self.total_bytes > MAX_PROVENANCE_QUEUE_BYTES
        {
            let Some(index) = self.eviction_index() else {
                break;
            };
            let Some(removed) = self.events.remove(index) else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(removed.serialized.len());
            if removed.priority == ProvenancePriority::Routine {
                self.dropped_low_priority_count = self.dropped_low_priority_count.saturating_add(1);
            }
        }
    }

    fn eviction_index(&self) -> Option<usize> {
        let lowest_rank = self
            .events
            .iter()
            .map(|event| event.priority.rank())
            .min()?;
        self.events
            .iter()
            .position(|event| event.priority.rank() == lowest_rank)
    }
}

#[derive(Debug, Clone)]
pub struct BearEventIdGenerator {
    boot_instance: String,
    next_sequence: u64,
}

impl BearEventIdGenerator {
    pub fn new(process_id: u32, startup_unix_seconds: u64) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(process_id.to_be_bytes());
        hasher.update(startup_unix_seconds.to_be_bytes());
        let digest = hasher.finalize();
        let mut boot_instance = String::with_capacity(16);
        for byte in &digest[..8] {
            let _ = write!(&mut boot_instance, "{byte:02x}");
        }
        Self {
            boot_instance,
            next_sequence: 0,
        }
    }

    pub fn next_id(&mut self) -> String {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        format!("bear-{}-{sequence:016x}", self.boot_instance)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearProvenanceContext {
    event_id: String,
    occurred_at: String,
}

impl BearProvenanceContext {
    pub fn new(event_id: impl Into<String>, occurred_at: impl Into<String>) -> Self {
        Self {
            event_id: event_id.into(),
            occurred_at: occurred_at.into(),
        }
    }
}

pub struct BearProvenanceMapper;

impl BearProvenanceMapper {
    pub fn from_runtime_event(
        event: &RuntimeEvent,
        context: &BearProvenanceContext,
    ) -> Option<BearProvenanceEvent> {
        let (category, event_type, subject, details) = match event {
            RuntimeEvent::HealthChanged { name, old, new } => (
                "service-health",
                "service.health_changed",
                name.clone(),
                BearProvenanceDetails::ServiceHealthChanged {
                    service: name.clone(),
                    previous_status: health_status(*old).to_string(),
                    status: health_status(*new).to_string(),
                },
            ),
            RuntimeEvent::ProfileActivatedManually {
                previous_profile,
                profile,
            } => (
                "operating-profile",
                "profile.activated",
                profile.clone(),
                BearProvenanceDetails::ProfileActivated {
                    previous_profile: previous_profile.clone(),
                    profile: profile.clone(),
                    activation: "manual".to_string(),
                    reason_codes: Vec::new(),
                },
            ),
            RuntimeEvent::ProfileActivatedAutomatically {
                previous_profile,
                profile,
                reason_codes,
            } => (
                "operating-profile",
                "profile.activated",
                profile.clone(),
                BearProvenanceDetails::ProfileActivated {
                    previous_profile: previous_profile.clone(),
                    profile: profile.clone(),
                    activation: "automatic".to_string(),
                    reason_codes: reason_codes.clone(),
                },
            ),
            RuntimeEvent::ProfileAutonomyChanged { mode } => (
                "operating-profile",
                "profile.autonomy_changed",
                "operating-profile".to_string(),
                BearProvenanceDetails::ProfileAutonomyChanged { mode: mode.clone() },
            ),
            RuntimeEvent::ProfileLockSet {
                profile,
                expires_at_unix_seconds,
            } => (
                "operating-profile",
                "profile.lock_changed",
                profile.clone(),
                BearProvenanceDetails::ProfileLockChanged {
                    locked: true,
                    profile: Some(profile.clone()),
                    expires_at_unix_seconds: Some(*expires_at_unix_seconds),
                },
            ),
            RuntimeEvent::ProfileLockCleared => (
                "operating-profile",
                "profile.lock_changed",
                "operating-profile".to_string(),
                BearProvenanceDetails::ProfileLockChanged {
                    locked: false,
                    profile: None,
                    expires_at_unix_seconds: None,
                },
            ),
            RuntimeEvent::ResourceBudgetProposalCreated { hardware_changed } => (
                "resource-authority",
                "resource.budget_proposed",
                "resource-budget".to_string(),
                BearProvenanceDetails::ResourceBudgetProposed {
                    hardware_changed: *hardware_changed,
                },
            ),
            RuntimeEvent::ResourceBudgetApproved {
                overridden_resources,
            } => (
                "resource-authority",
                "resource.budget_approved",
                "resource-budget".to_string(),
                BearProvenanceDetails::ResourceBudgetApproved {
                    overridden_resources: *overridden_resources,
                },
            ),
            RuntimeEvent::ResourceBudgetRejected { reason_code } => (
                "resource-authority",
                "resource.budget_rejected",
                "resource-budget".to_string(),
                BearProvenanceDetails::ResourceBudgetRejected {
                    reason_code: reason_code.clone(),
                },
            ),
            RuntimeEvent::ResourceOverrideSet { resource, value } => (
                "resource-authority",
                "resource.authority_changed",
                resource.clone(),
                BearProvenanceDetails::ResourceAuthorityChanged {
                    resource: resource.clone(),
                    change: "override_set".to_string(),
                    value: Some(*value),
                },
            ),
            RuntimeEvent::ResourceOverrideCleared { resource } => (
                "resource-authority",
                "resource.authority_changed",
                resource.clone(),
                BearProvenanceDetails::ResourceAuthorityChanged {
                    resource: resource.clone(),
                    change: "override_cleared".to_string(),
                    value: None,
                },
            ),
            RuntimeEvent::LiveAllowanceReduced { resource } => (
                "resource-authority",
                "resource.authority_changed",
                resource.clone(),
                BearProvenanceDetails::ResourceAuthorityChanged {
                    resource: resource.clone(),
                    change: "live_allowance_reduced".to_string(),
                    value: None,
                },
            ),
            RuntimeEvent::LiveAllowanceRestored { resource } => (
                "resource-authority",
                "resource.authority_changed",
                resource.clone(),
                BearProvenanceDetails::ResourceAuthorityChanged {
                    resource: resource.clone(),
                    change: "live_allowance_restored".to_string(),
                    value: None,
                },
            ),
            RuntimeEvent::CapabilityRegistered {
                capability_id,
                name,
                owner,
            } => (
                "capability",
                "capability.available",
                capability_id.clone(),
                BearProvenanceDetails::CapabilityAvailable {
                    capability_id: capability_id.clone(),
                    name: name.clone(),
                    owner: owner.clone(),
                },
            ),
            RuntimeEvent::CapabilityGranted {
                requester,
                capability_id,
                grant_id,
            } => (
                "capability",
                "capability.approved",
                capability_id.clone(),
                BearProvenanceDetails::CapabilityApproved {
                    requester: requester.clone(),
                    capability_id: capability_id.clone(),
                    grant_id: grant_id.clone(),
                },
            ),
            RuntimeEvent::CapabilityRevoked {
                requester,
                capability_id,
                grant_id,
            } => (
                "capability",
                "capability.revoked",
                capability_id.clone(),
                BearProvenanceDetails::CapabilityRevoked {
                    requester: requester.clone(),
                    capability_id: capability_id.clone(),
                    grant_id: grant_id.clone(),
                },
            ),
            RuntimeEvent::ProjectIdentityApproved { project_id } => (
                "project",
                "project.identity_approved",
                project_id.clone(),
                BearProvenanceDetails::ProjectIdentityApproved {
                    project_id: project_id.clone(),
                },
            ),
            RuntimeEvent::ProjectMemoryApproved {
                project_id,
                memory_id,
                kind,
            } => (
                "project-memory",
                "project_memory.approved",
                project_id.clone(),
                BearProvenanceDetails::ProjectMemoryApproved {
                    project_id: project_id.clone(),
                    memory_id: memory_id.clone(),
                    kind: kind.label().to_string(),
                },
            ),
            RuntimeEvent::ProjectMemoryRejected { project_id, kind } => (
                "project-memory",
                "project_memory.rejected",
                project_id.clone(),
                BearProvenanceDetails::ProjectMemoryRejected {
                    project_id: project_id.clone(),
                    kind: kind.label().to_string(),
                },
            ),
            RuntimeEvent::ProjectMemorySuperseded {
                project_id,
                previous_memory_id,
                memory_id,
            } => (
                "project-memory",
                "project_memory.superseded",
                project_id.clone(),
                BearProvenanceDetails::ProjectMemorySuperseded {
                    project_id: project_id.clone(),
                    previous_memory_id: previous_memory_id.clone(),
                    memory_id: memory_id.clone(),
                },
            ),
            RuntimeEvent::ProjectMemoryForgotten {
                project_id,
                memory_id,
            } => (
                "project-memory",
                "project_memory.forgotten",
                project_id.clone(),
                BearProvenanceDetails::ProjectMemoryForgotten {
                    project_id: project_id.clone(),
                    memory_id: memory_id.clone(),
                },
            ),
            RuntimeEvent::UserActionRejected {
                action,
                reason_code,
            } => {
                let action = canonical_user_action(action).to_string();
                let reason_code = user_action_rejection_reason(reason_code)?.to_string();
                (
                    "user-action",
                    "user_action.rejected",
                    action.clone(),
                    BearProvenanceDetails::UserActionRejected {
                        action,
                        outcome: "rejected".to_string(),
                        reason_code,
                    },
                )
            }
            RuntimeEvent::ApplicationLaunchSucceeded {
                application,
                authority,
            } => (
                "user-action",
                "application.launch",
                application.clone(),
                BearProvenanceDetails::ApplicationLaunched {
                    application: application.clone(),
                    outcome: "succeeded".to_string(),
                    authority: authority.clone(),
                },
            ),
            RuntimeEvent::WindowFocusSucceeded {
                application,
                window_id,
                authority,
            } => (
                "user-action",
                "window.focus",
                application.clone(),
                BearProvenanceDetails::WindowFocused {
                    application: application.clone(),
                    window_id: window_id.clone(),
                    outcome: "succeeded".to_string(),
                    authority: authority.clone(),
                },
            ),
            RuntimeEvent::GameLaunchSucceeded {
                game,
                source,
                app_id,
                authority,
            } => (
                "user-action",
                "game.launch",
                game.clone(),
                BearProvenanceDetails::GameLaunched {
                    game: game.clone(),
                    source: source.clone(),
                    app_id: *app_id,
                    outcome: "succeeded".to_string(),
                    authority: authority.clone(),
                },
            ),
            _ => return None,
        };

        Some(BearProvenanceEvent {
            protocol: "bear-provenance".to_string(),
            schema_version: 1,
            event_id: context.event_id.clone(),
            origin: "bear".to_string(),
            occurred_at: context.occurred_at.clone(),
            category: category.to_string(),
            event_type: event_type.to_string(),
            subject,
            details,
        })
    }
}

const fn health_status(status: HealthStatus) -> &'static str {
    match status {
        HealthStatus::Healthy => "healthy",
        HealthStatus::Degraded => "degraded",
        HealthStatus::Failed => "failed",
        HealthStatus::Initializing => "initializing",
        HealthStatus::ShuttingDown => "shutting_down",
    }
}
