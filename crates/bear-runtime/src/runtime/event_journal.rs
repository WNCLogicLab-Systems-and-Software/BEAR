use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::runtime::events::{
    EventListener, RuntimeEvent, canonical_user_action, user_action_rejection_reason,
};
use crate::runtime::health::HealthStatus;

const MAX_JOURNAL_ENTRIES: usize = 64;
const PRIORITY_ROUTINE: u8 = 1;
const PRIORITY_IMPORTANT: u8 = 2;
const PRIORITY_CRITICAL: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
struct JournalEntry {
    sequence: u64,
    priority: u8,
    summary: String,
}

pub struct RuntimeEventJournal {
    entries: Mutex<VecDeque<JournalEntry>>,
    next_sequence: AtomicU64,
}

impl Default for RuntimeEventJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeEventJournal {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(MAX_JOURNAL_ENTRIES)),
            next_sequence: AtomicU64::new(1),
        }
    }

    pub fn summaries(&self, limit: usize) -> Vec<String> {
        if limit == 0 {
            return Vec::new();
        }
        let Ok(entries) = self.entries.lock() else {
            return Vec::new();
        };
        let mut selected = entries.iter().cloned().collect::<Vec<_>>();
        selected.sort_by(|left, right| {
            right
                .priority
                .cmp(&left.priority)
                .then_with(|| left.sequence.cmp(&right.sequence))
        });
        selected
            .into_iter()
            .take(limit)
            .map(|entry| entry.summary)
            .collect()
    }

    fn record(&self, priority: u8, summary: String) {
        let sequence = self.next_sequence.fetch_add(1, Ordering::Relaxed);
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if entries.len() == MAX_JOURNAL_ENTRIES {
            entries.pop_front();
        }
        entries.push_back(JournalEntry {
            sequence,
            priority,
            summary,
        });
    }
}

impl EventListener for RuntimeEventJournal {
    fn on_event(&self, event: &RuntimeEvent) {
        let Some((priority, summary)) = summarize_event(event) else {
            return;
        };
        self.record(priority, summary);
    }
}

fn summarize_event(event: &RuntimeEvent) -> Option<(u8, String)> {
    let result = match event {
        RuntimeEvent::ServiceRegistered { name } => {
            (PRIORITY_ROUTINE, format!("Service registered: {name}"))
        }
        RuntimeEvent::ServiceStarted { name } => {
            (PRIORITY_ROUTINE, format!("Service started: {name}"))
        }
        RuntimeEvent::ServiceStopped { name } => {
            (PRIORITY_IMPORTANT, format!("Service stopped: {name}"))
        }
        RuntimeEvent::ServiceFailed { name, error } => (
            PRIORITY_CRITICAL,
            format!("Service failed: {name} ({error})"),
        ),
        RuntimeEvent::HealthChanged { name, old, new } => (
            health_priority(*new),
            format!("Service health changed: {name} {old}->{new}"),
        ),
        RuntimeEvent::SystemHealthChanged { status } => (
            health_priority(*status),
            format!("System health changed: {status}"),
        ),
        RuntimeEvent::TaskCreated {
            task_id,
            name,
            owner,
        } => (
            PRIORITY_ROUTINE,
            format!("Task created: {name} [{task_id}] owner={owner}"),
        ),
        RuntimeEvent::TaskQueued { task_id, priority } => (
            PRIORITY_ROUTINE,
            format!("Task queued: {task_id} priority={priority:?}"),
        ),
        RuntimeEvent::TaskStarted {
            task_id,
            name,
            owner,
        } => (
            PRIORITY_ROUTINE,
            format!("Task started: {name} [{task_id}] owner={owner}"),
        ),
        RuntimeEvent::TaskCompleted { task_id, name } => (
            PRIORITY_ROUTINE,
            format!("Task completed: {name} [{task_id}]"),
        ),
        RuntimeEvent::TaskFailed {
            task_id: _,
            name,
            error,
        } => (PRIORITY_CRITICAL, format!("Task failed: {name} ({error})")),
        RuntimeEvent::TaskCancelled { task_id } => {
            (PRIORITY_IMPORTANT, format!("Task cancelled: {task_id}"))
        }
        RuntimeEvent::TaskWaitingForResources { task_id, name } => (
            PRIORITY_IMPORTANT,
            format!("Task waiting for resources: {name} [{task_id}]"),
        ),
        RuntimeEvent::CapabilityRegistered {
            capability_id,
            name,
            owner,
        } => (
            PRIORITY_ROUTINE,
            format!("Capability registered: {name} [{capability_id}] owner={owner}"),
        ),
        RuntimeEvent::CapabilityRequested {
            requester,
            capability_id,
            action,
        } => (
            PRIORITY_ROUTINE,
            format!("Capability requested: {requester} {action} {capability_id}"),
        ),
        RuntimeEvent::CapabilityGranted {
            requester,
            capability_id,
            grant_id,
        } => (
            PRIORITY_ROUTINE,
            format!("Capability granted: {requester} {capability_id} grant={grant_id}"),
        ),
        RuntimeEvent::CapabilityDenied {
            requester,
            capability_id,
            reason,
        } => (
            PRIORITY_CRITICAL,
            format!("Capability denied: {requester} {capability_id} ({reason})"),
        ),
        RuntimeEvent::CapabilityRevoked {
            requester,
            capability_id,
            grant_id,
        } => (
            PRIORITY_IMPORTANT,
            format!("Capability revoked: {requester} {capability_id} grant={grant_id}"),
        ),
        RuntimeEvent::RequesterRegistered {
            requester_uid,
            requester_instance_uid,
            requester_kind,
            parent_requester_uid,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Requester registered: {requester_uid} instance={requester_instance_uid} kind={requester_kind} parent={}",
                parent_requester_uid.as_deref().unwrap_or("none")
            ),
        ),
        RuntimeEvent::RequesterRegistrationRejected {
            requester_kind,
            parent_requester_uid,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!(
                "Requester registration rejected: kind={requester_kind} parent={} reason={reason_code}",
                parent_requester_uid.as_deref().unwrap_or("none")
            ),
        ),
        RuntimeEvent::RequesterPolicyRegistered {
            requester_uid,
            policy_version,
        } => (
            PRIORITY_IMPORTANT,
            format!("Requester policy registered: {requester_uid} version={policy_version}"),
        ),
        RuntimeEvent::RequesterPolicyRejected {
            requester_uid,
            policy_version,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!(
                "Requester policy rejected: {requester_uid} version={policy_version} reason={reason_code}"
            ),
        ),
        RuntimeEvent::CapabilityAuthorizationAllowed {
            requester_uid,
            capability_id,
            operation_id,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Capability authorization allowed: {requester_uid} {capability_id} operation={operation_id}"
            ),
        ),
        RuntimeEvent::CapabilityAuthorizationRequiresApproval {
            approval_uid,
            requester_uid,
            capability_id,
            operation_id,
            policy_version,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Capability authorization requires approval: {approval_uid} requester={requester_uid} capability={capability_id} operation={operation_id} policy={policy_version}"
            ),
        ),
        RuntimeEvent::CapabilityAuthorizationDenied {
            requester_uid,
            capability_id,
            operation_id,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!(
                "Capability authorization denied: {requester_uid} {capability_id} operation={operation_id} reason={reason_code}"
            ),
        ),
        RuntimeEvent::CapabilityApprovalAccepted {
            approval_uid,
            requester_uid,
            capability_id,
            delegation_uid,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Capability approval accepted: {approval_uid} requester={requester_uid} capability={capability_id} delegation={delegation_uid}"
            ),
        ),
        RuntimeEvent::CapabilityApprovalRejected {
            approval_uid,
            requester_uid,
            capability_id,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!(
                "Capability approval rejected: {approval_uid} requester={requester_uid} capability={capability_id} reason={reason_code}"
            ),
        ),
        RuntimeEvent::CapabilityDelegationIssued {
            delegation_uid,
            authority_uid,
            requester_uid,
            parent_delegation_uid,
            capability_id,
            operation_id,
            policy_version,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Capability delegation issued: {delegation_uid} authority={authority_uid} requester={requester_uid} parent={} capability={capability_id} operation={operation_id} policy={policy_version}",
                parent_delegation_uid.as_deref().unwrap_or("none")
            ),
        ),
        RuntimeEvent::CapabilityDelegationConsumed {
            delegation_uid,
            requester_uid,
            remaining_uses,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Capability delegation consumed: {delegation_uid} requester={requester_uid} remaining={remaining_uses}"
            ),
        ),
        RuntimeEvent::CapabilityDelegationRevoked {
            delegation_uid,
            requester_uid,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!(
                "Capability delegation revoked: {delegation_uid} requester={requester_uid} reason={reason_code}"
            ),
        ),
        RuntimeEvent::CapabilityDelegationExpired {
            delegation_uid,
            requester_uid,
        } => (
            PRIORITY_CRITICAL,
            format!("Capability delegation expired: {delegation_uid} requester={requester_uid}"),
        ),
        RuntimeEvent::CapabilityDelegationExhausted {
            delegation_uid,
            requester_uid,
        } => (
            PRIORITY_CRITICAL,
            format!("Capability delegation exhausted: {delegation_uid} requester={requester_uid}"),
        ),
        RuntimeEvent::RequesterQuarantined { requester_uid } => (
            PRIORITY_CRITICAL,
            format!("Requester quarantined: {requester_uid}"),
        ),
        RuntimeEvent::AuthorityLockdownEntered => {
            (PRIORITY_CRITICAL, "Authority lockdown entered".to_string())
        }
        RuntimeEvent::TrustRootStatus {
            trust_domain_id,
            available,
            reason_code,
        } => (
            if *available {
                PRIORITY_IMPORTANT
            } else {
                PRIORITY_CRITICAL
            },
            format!(
                "Trust root status: {trust_domain_id} available={available} reason={}",
                reason_code.as_deref().unwrap_or("none")
            ),
        ),
        RuntimeEvent::SigningKeyRotated {
            trust_domain_id,
            previous_key_id,
            current_key_id,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Signing key rotated: trust={trust_domain_id} previous={previous_key_id} current={current_key_id}"
            ),
        ),
        RuntimeEvent::SigningKeyRevoked {
            trust_domain_id,
            key_id,
        } => (
            PRIORITY_CRITICAL,
            format!("Signing key revoked: trust={trust_domain_id} key={key_id}"),
        ),
        RuntimeEvent::CredentialIssued {
            credential_uid,
            requester_uid,
            key_id,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Requester credential issued: {credential_uid} requester={requester_uid} key={key_id}"
            ),
        ),
        RuntimeEvent::CredentialRevoked {
            credential_uid,
            requester_uid,
        } => (
            PRIORITY_IMPORTANT,
            format!("Requester credential revoked: {credential_uid} requester={requester_uid}"),
        ),
        RuntimeEvent::CredentialVerificationRejected {
            credential_uid,
            requester_uid,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!(
                "Requester credential rejected: {} requester={requester_uid} reason={reason_code}",
                credential_uid.as_deref().unwrap_or("unknown")
            ),
        ),
        RuntimeEvent::DelegationSigned {
            delegation_uid,
            requester_uid,
            key_id,
        } => (
            PRIORITY_IMPORTANT,
            format!("Delegation signed: {delegation_uid} requester={requester_uid} key={key_id}"),
        ),
        RuntimeEvent::DelegationVerificationRejected {
            delegation_uid,
            requester_uid,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!(
                "Delegation verification rejected: {delegation_uid} requester={requester_uid} reason={reason_code}"
            ),
        ),
        RuntimeEvent::CapsuleLaunchRequested {
            capsule_uid,
            requester_uid,
            profile_id,
            profile_version,
        } => (
            PRIORITY_ROUTINE,
            format!(
                "Capsule launch requested: {capsule_uid} requester={requester_uid} profile={profile_id} profile={profile_version}"
            ),
        ),
        RuntimeEvent::CapsuleLaunchRejected {
            capsule_uid,
            requester_uid,
            profile_id,
            profile_version,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!(
                "Capsule launch rejected: {capsule_uid} requester={requester_uid} profile={profile_id} profile={profile_version} reason={reason_code}"
            ),
        ),
        RuntimeEvent::CapsuleStarted {
            capsule_uid,
            unit_name,
            profile_id,
            profile_version,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Capsule started: {capsule_uid} unit={unit_name} profile={profile_id} profile={profile_version}"
            ),
        ),
        RuntimeEvent::CapsuleReady {
            capsule_uid,
            process_binding_uid,
            requester_uid,
            profile_id,
            profile_version,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Capsule ready: {capsule_uid} binding={process_binding_uid} requester={requester_uid} profile={profile_id} profile={profile_version}"
            ),
        ),
        RuntimeEvent::ProcessBound {
            binding_uid,
            capsule_uid,
            requester_uid,
        } => (
            PRIORITY_IMPORTANT,
            format!("Process bound: {binding_uid} capsule={capsule_uid} requester={requester_uid}"),
        ),
        RuntimeEvent::CapsuleQuarantined {
            capsule_uid,
            requester_uid,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!(
                "Capsule quarantined: {capsule_uid} requester={requester_uid} reason={reason_code}"
            ),
        ),
        RuntimeEvent::CapsuleTerminationRequested {
            capsule_uid,
            reason_code,
        } => (
            PRIORITY_IMPORTANT,
            format!("Capsule termination requested: {capsule_uid} reason={reason_code}"),
        ),
        RuntimeEvent::CapsuleTerminated {
            capsule_uid,
            reason_code,
        } => (
            PRIORITY_IMPORTANT,
            format!("Capsule terminated: {capsule_uid} reason={reason_code}"),
        ),
        RuntimeEvent::StaleCapsuleReconciled {
            unit_name,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!("Stale capsule reconciled: unit={unit_name} reason={reason_code}"),
        ),
        RuntimeEvent::ContainmentControlUnavailable {
            control,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!("Containment control unavailable: {control} reason={reason_code}"),
        ),
        RuntimeEvent::StateLoaded => (PRIORITY_ROUTINE, "Runtime state loaded".to_string()),
        RuntimeEvent::StateSaved => (PRIORITY_ROUTINE, "Runtime state saved".to_string()),
        RuntimeEvent::ConfigurationLoaded => {
            (PRIORITY_ROUTINE, "Runtime configuration loaded".to_string())
        }
        RuntimeEvent::ConfigurationChanged { key, value } => (
            PRIORITY_IMPORTANT,
            format!("Configuration changed: {key}={value}"),
        ),
        RuntimeEvent::RecoveryStarted { mode, reason } => (
            PRIORITY_CRITICAL,
            format!("Recovery started: {mode} ({reason})"),
        ),
        RuntimeEvent::RecoveryCompleted { mode } => {
            (PRIORITY_CRITICAL, format!("Recovery completed: {mode}"))
        }
        RuntimeEvent::CrashDetected {
            consecutive_crashes,
        } => (
            PRIORITY_CRITICAL,
            format!("Crash detected: consecutive={consecutive_crashes}"),
        ),
        RuntimeEvent::PlanProposed {
            plan_id,
            step_count,
        } => (
            PRIORITY_ROUTINE,
            format!("Plan proposed: {plan_id} ({step_count} steps)"),
        ),
        RuntimeEvent::PlanReplaced {
            previous_plan_id,
            plan_id,
            step_count,
        } => (
            PRIORITY_ROUTINE,
            format!("Plan replaced: {previous_plan_id} -> {plan_id} ({step_count} steps)"),
        ),
        RuntimeEvent::PlanCleared { plan_id } => {
            (PRIORITY_ROUTINE, format!("Plan cleared: {plan_id}"))
        }
        RuntimeEvent::ProjectIdentityApproved { project_id } => (
            PRIORITY_IMPORTANT,
            format!("Project identity approved: {project_id}"),
        ),
        RuntimeEvent::ProjectMemorySuggested { project_id, kind } => (
            PRIORITY_ROUTINE,
            format!(
                "Project memory suggested: {project_id} kind={}",
                kind.label()
            ),
        ),
        RuntimeEvent::ProjectMemoryApproved {
            project_id,
            memory_id,
            kind,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Project memory approved: {project_id} {memory_id} kind={}",
                kind.label()
            ),
        ),
        RuntimeEvent::ProjectMemoryRejected { project_id, kind } => (
            PRIORITY_IMPORTANT,
            format!(
                "Project memory rejected: {project_id} kind={}",
                kind.label()
            ),
        ),
        RuntimeEvent::ProjectMemorySuperseded {
            project_id,
            previous_memory_id,
            memory_id,
        } => (
            PRIORITY_IMPORTANT,
            format!("Project memory superseded: {project_id} {previous_memory_id}->{memory_id}"),
        ),
        RuntimeEvent::ProjectMemoryForgotten {
            project_id,
            memory_id,
        } => (
            PRIORITY_IMPORTANT,
            format!("Project memory forgotten: {project_id} {memory_id}"),
        ),
        RuntimeEvent::HardwareCapabilityDerived {
            available_resources,
        } => (
            PRIORITY_ROUTINE,
            format!("Hardware capability derived: {available_resources}/5 resources available"),
        ),
        RuntimeEvent::ResourceBudgetProposalCreated { hardware_changed } => (
            PRIORITY_IMPORTANT,
            format!("Resource budget proposal created: hardware_changed={hardware_changed}"),
        ),
        RuntimeEvent::ResourceBudgetApproved {
            overridden_resources,
        } => (
            PRIORITY_IMPORTANT,
            format!("Resource budget approved: {overridden_resources} overrides"),
        ),
        RuntimeEvent::ResourceBudgetRejected { reason_code } => (
            PRIORITY_IMPORTANT,
            format!("Resource budget proposal rejected: {reason_code}"),
        ),
        RuntimeEvent::ResourceOverrideSet { resource, value } => (
            PRIORITY_IMPORTANT,
            format!("Resource override set: {resource}={value}"),
        ),
        RuntimeEvent::ResourceOverrideCleared { resource } => (
            PRIORITY_IMPORTANT,
            format!("Resource override cleared: {resource}"),
        ),
        RuntimeEvent::ApprovedResourceBudgetLoaded {
            overridden_resources,
        } => (
            PRIORITY_ROUTINE,
            format!("Approved resource budget loaded: {overridden_resources} overrides"),
        ),
        RuntimeEvent::LiveAllowanceReduced { resource } => (
            PRIORITY_IMPORTANT,
            format!("Live allowance reduced: {resource}"),
        ),
        RuntimeEvent::LiveAllowanceRestored { resource } => (
            PRIORITY_ROUTINE,
            format!("Live allowance restored: {resource}"),
        ),
        RuntimeEvent::ProfileRecommended {
            profile,
            reason_codes,
        } => (
            PRIORITY_ROUTINE,
            format!(
                "Profile recommended: {profile} ({})",
                reason_codes.join(",")
            ),
        ),
        RuntimeEvent::ProfileActivatedManually {
            previous_profile,
            profile,
        } => (
            PRIORITY_IMPORTANT,
            format!("Profile activated manually: {previous_profile}->{profile}"),
        ),
        RuntimeEvent::ProfileActivatedAutomatically {
            previous_profile,
            profile,
            reason_codes,
        } => (
            PRIORITY_IMPORTANT,
            format!(
                "Profile activated automatically: {previous_profile}->{profile} ({})",
                reason_codes.join(",")
            ),
        ),
        RuntimeEvent::ProfileActivationFailed {
            profile,
            reason_code,
        } => (
            PRIORITY_CRITICAL,
            format!("Profile activation failed: {profile} ({reason_code})"),
        ),
        RuntimeEvent::ProfileAutonomyChanged { mode } => (
            PRIORITY_IMPORTANT,
            format!("Profile autonomy changed: {mode}"),
        ),
        RuntimeEvent::ProfileLockSet {
            profile,
            expires_at_unix_seconds,
        } => (
            PRIORITY_IMPORTANT,
            format!("Profile lock set: {profile} until={expires_at_unix_seconds}"),
        ),
        RuntimeEvent::ProfileLockCleared => {
            (PRIORITY_IMPORTANT, "Profile lock cleared".to_string())
        }
        RuntimeEvent::UserActionRejected {
            action,
            reason_code,
        } => {
            let action = canonical_user_action(action);
            let reason_code = user_action_rejection_reason(reason_code)?;
            (
                PRIORITY_IMPORTANT,
                format!("User action rejected: {action} reason={reason_code}"),
            )
        }
        RuntimeEvent::ApplicationLaunchSucceeded {
            application,
            authority,
        } => (
            PRIORITY_IMPORTANT,
            format!("Application launched: {application} authority={authority}"),
        ),
        RuntimeEvent::WindowFocusSucceeded {
            application,
            window_id,
            authority,
        } => (
            PRIORITY_IMPORTANT,
            format!("Window focused: {application} window={window_id} authority={authority}"),
        ),
        RuntimeEvent::GameLaunchSucceeded {
            game,
            source,
            authority,
            ..
        } => (
            PRIORITY_IMPORTANT,
            format!("Game launched: {game} source={source} authority={authority}"),
        ),
        RuntimeEvent::StateMemoryObserved {
            category,
            event_type,
            subject,
            ..
        } => (
            PRIORITY_ROUTINE,
            format!("StateMemory observed {category} {event_type} for {subject}"),
        ),
        RuntimeEvent::AIRequestSubmitted { .. } | RuntimeEvent::AIResponseReceived { .. } => {
            return None;
        }
        RuntimeEvent::AIRequestFailed { request_id, error } => (
            PRIORITY_CRITICAL,
            format!("AI request failed: {request_id} ({error})"),
        ),
    };
    Some(result)
}

fn health_priority(status: HealthStatus) -> u8 {
    match status {
        HealthStatus::Failed | HealthStatus::Degraded => PRIORITY_CRITICAL,
        HealthStatus::ShuttingDown => PRIORITY_IMPORTANT,
        HealthStatus::Healthy | HealthStatus::Initializing => PRIORITY_ROUTINE,
    }
}
