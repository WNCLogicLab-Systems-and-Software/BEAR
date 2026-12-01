use std::fmt;

const MAX_CONTAINMENT_IDENTIFIER_BYTES: usize = 128;

macro_rules! containment_identifier {
    ($name:ident) => {
        #[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(String);

        impl $name {
            pub(crate) fn new(value: impl Into<String>) -> Result<Self, ContainmentError> {
                let value = value.into();
                validate_containment_identifier(&value)?;
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_tuple(stringify!($name))
                    .field(&self.0)
                    .finish()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

containment_identifier!(CapsuleUid);
containment_identifier!(ProcessBindingUid);
containment_identifier!(ContainmentProfileId);

fn validate_containment_identifier(value: &str) -> Result<(), ContainmentError> {
    if value.is_empty()
        || value.len() > MAX_CONTAINMENT_IDENTIFIER_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(ContainmentError::InvalidIdentifier);
    }

    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkIsolationMode {
    Offline,
    ConnectedController,
    HostCompatibility,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceAccessMode {
    PrivateMaterializedReadWrite,
    PrivateMaterializedReadOnly,
    HostWorktreeCompatibility,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceBudget {
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub cpu_weight: u16,
    pub cpu_quota_percent: u16,
    pub tasks_max: u32,
}

impl ResourceBudget {
    pub fn new(
        memory_high_bytes: u64,
        memory_max_bytes: u64,
        cpu_weight: u16,
        cpu_quota_percent: u16,
        tasks_max: u32,
    ) -> Result<Self, ContainmentError> {
        if memory_high_bytes == 0
            || memory_max_bytes == 0
            || memory_high_bytes > memory_max_bytes
            || !(1..=10_000).contains(&cpu_weight)
            || cpu_quota_percent == 0
            || tasks_max == 0
        {
            return Err(ContainmentError::InvalidResourceBudget);
        }

        Ok(Self {
            memory_high_bytes,
            memory_max_bytes,
            cpu_weight,
            cpu_quota_percent,
            tasks_max,
        })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostContainmentCapabilities {
    pub systemd_user_manager: bool,
    pub cgroup_v2: bool,
    pub landlock_abi: Option<u32>,
    pub apparmor_enabled: bool,
    pub apparmor_profile_available: bool,
    pub seccomp_available: bool,
    pub pidfd_available: bool,
    pub namespace_isolation_available: bool,
    pub no_new_privs_available: bool,
    pub private_filesystem_view_available: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainmentState {
    Planned,
    Compiling,
    Launching,
    Attesting,
    Active,
    Quarantined,
    FailedClosed,
    Terminating,
    Terminated,
}

impl ContainmentState {
    pub fn transition_to(&mut self, next: Self) -> Result<(), ContainmentError> {
        if !self.can_transition_to(next) {
            return Err(ContainmentError::InvalidStateTransition);
        }

        *self = next;
        Ok(())
    }

    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Planned, Self::Compiling)
                | (Self::Compiling, Self::Launching)
                | (Self::Compiling, Self::FailedClosed)
                | (Self::Launching, Self::Attesting)
                | (Self::Launching, Self::FailedClosed)
                | (Self::Attesting, Self::Active)
                | (Self::Attesting, Self::FailedClosed)
                | (Self::Active, Self::Quarantined)
                | (Self::Active, Self::Terminating)
                | (Self::Quarantined, Self::Terminating)
                | (Self::FailedClosed, Self::Terminated)
                | (Self::Terminating, Self::Terminated)
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainmentError {
    InvalidIdentifier,
    InvalidResourceBudget,
    InvalidStateTransition,
    InvalidCapsuleSpec,
    EnvironmentNotAllowed,
    WorkspaceSourceInvalid,
    WorkspaceMaterializationFailed,
    WorkspaceIdentityMismatch,
    WorkspaceDestroyFailed,
    WorkerContextInvalid,
    WorkerContextMaterializationFailed,
    WorkerResultUnavailable,
    WorkerResultInvalid,
    WorkerTreeNotQuiescent,
    CommunicationPlanInvalid,
    CommunicationBindingMismatch,
    CommunicationEdgeDenied,
    ContainmentProfileUnknown,
    ContainmentFeatureMissing,
    SystemdUnavailable,
    TransientUnitRejected,
    CgroupBindingMismatch,
    ProcessNotInCapsule,
    ProcessBindingMismatch,
    PeerEvidenceMalformed,
    PidfdUnavailable,
    PidfdDead,
    PeerCredentialMismatch,
    ContainmentAttestationFailed,
    LandlockUnavailable,
    LandlockAbiTooOld,
    LandlockApplyFailed,
    AppArmorProfileMissing,
    AppArmorProfileMismatch,
    SeccompUnavailable,
    NamespaceIsolationFailed,
    NoNewPrivilegesMissing,
    CapabilitySetNotEmpty,
    NetworkIsolationFailed,
    ControlChannelLost,
    StaleCapsule,
    CapsuleNotActive,
    RequesterQuarantined,
    AuthorityLockdown,
}

pub const fn containment_reason_code(error: ContainmentError) -> &'static str {
    match error {
        ContainmentError::InvalidIdentifier => "invalid_identifier",
        ContainmentError::InvalidResourceBudget => "invalid_resource_budget",
        ContainmentError::InvalidStateTransition => "invalid_state_transition",
        ContainmentError::InvalidCapsuleSpec => "invalid_capsule_spec",
        ContainmentError::EnvironmentNotAllowed => "environment_not_allowed",
        ContainmentError::WorkspaceSourceInvalid => "workspace_source_invalid",
        ContainmentError::WorkspaceMaterializationFailed => "workspace_materialization_failed",
        ContainmentError::WorkspaceIdentityMismatch => "workspace_identity_mismatch",
        ContainmentError::WorkspaceDestroyFailed => "workspace_destroy_failed",
        ContainmentError::WorkerContextInvalid => "worker_context_invalid",
        ContainmentError::WorkerContextMaterializationFailed => {
            "worker_context_materialization_failed"
        }
        ContainmentError::WorkerResultUnavailable => "worker_result_unavailable",
        ContainmentError::WorkerResultInvalid => "worker_result_invalid",
        ContainmentError::WorkerTreeNotQuiescent => "worker_tree_not_quiescent",
        ContainmentError::CommunicationPlanInvalid => "communication_plan_invalid",
        ContainmentError::CommunicationBindingMismatch => "communication_binding_mismatch",
        ContainmentError::CommunicationEdgeDenied => "communication_edge_denied",
        ContainmentError::ContainmentProfileUnknown => "containment_profile_unknown",
        ContainmentError::ContainmentFeatureMissing => "containment_feature_missing",
        ContainmentError::SystemdUnavailable => "systemd_unavailable",
        ContainmentError::TransientUnitRejected => "transient_unit_rejected",
        ContainmentError::CgroupBindingMismatch => "cgroup_binding_mismatch",
        ContainmentError::ProcessNotInCapsule => "process_not_in_capsule",
        ContainmentError::ProcessBindingMismatch => "process_binding_mismatch",
        ContainmentError::PeerEvidenceMalformed => "peer_evidence_malformed",
        ContainmentError::PidfdUnavailable => "pidfd_unavailable",
        ContainmentError::PidfdDead => "pidfd_dead",
        ContainmentError::PeerCredentialMismatch => "peer_credential_mismatch",
        ContainmentError::ContainmentAttestationFailed => "containment_attestation_failed",
        ContainmentError::LandlockUnavailable => "landlock_unavailable",
        ContainmentError::LandlockAbiTooOld => "landlock_abi_too_old",
        ContainmentError::LandlockApplyFailed => "landlock_apply_failed",
        ContainmentError::AppArmorProfileMissing => "apparmor_profile_missing",
        ContainmentError::AppArmorProfileMismatch => "apparmor_profile_mismatch",
        ContainmentError::SeccompUnavailable => "seccomp_unavailable",
        ContainmentError::NamespaceIsolationFailed => "namespace_isolation_failed",
        ContainmentError::NoNewPrivilegesMissing => "no_new_privs_missing",
        ContainmentError::CapabilitySetNotEmpty => "capability_set_not_empty",
        ContainmentError::NetworkIsolationFailed => "network_isolation_failed",
        ContainmentError::ControlChannelLost => "control_channel_lost",
        ContainmentError::StaleCapsule => "stale_capsule",
        ContainmentError::CapsuleNotActive => "capsule_not_active",
        ContainmentError::RequesterQuarantined => "requester_quarantined",
        ContainmentError::AuthorityLockdown => "authority_lockdown",
    }
}
