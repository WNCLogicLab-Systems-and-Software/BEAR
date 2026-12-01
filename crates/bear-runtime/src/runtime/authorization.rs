use crate::runtime::grant_scope::{EffectBinding, GrantLimits, ResourceScope};
use crate::runtime::operation_registry::{OperationId, OperationSafety, operation_by_id};
use crate::runtime::permission::{Permission, PermissionSet};
use crate::runtime::requester_identity::{
    RequesterIdentityRegistry, RequesterInstanceUid, RequesterUid,
};
use crate::runtime::requester_policy::{RequesterPolicyRegistry, RiskTier};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_APPROVAL_UID: AtomicU64 = AtomicU64::new(1);

/// Identifier for one exact pending approval object.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ApprovalUid(String);

impl ApprovalUid {
    pub fn from_raw(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn mint() -> Self {
        Self(format!(
            "approval-{}",
            NEXT_APPROVAL_UID.fetch_add(1, Ordering::Relaxed)
        ))
    }
}

pub fn derive_risk(operation_id: OperationId, permissions: &PermissionSet) -> RiskTier {
    if permissions.has(Permission::Administrative) {
        return RiskTier::Administrative;
    }

    if permissions.has(Permission::Execute) {
        return RiskTier::High;
    }

    let operation = operation_by_id(operation_id);

    match operation.safety {
        OperationSafety::ReadOnly => RiskTier::Low,
        OperationSafety::UserInitiatedAction => RiskTier::High,
        OperationSafety::Mutation => {
            if permissions.has(Permission::Execute)
                || permissions.has(Permission::Network)
                || permissions.has(Permission::Hardware)
                || permissions.has(Permission::ModelAccess)
            {
                RiskTier::High
            } else {
                RiskTier::Elevated
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorityMode {
    Normal,
    Quarantined { requester_uid: RequesterUid },
    Lockdown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationDenialReason {
    UnknownIdentity,
    RequesterInstanceMismatch,
    MissingPolicy,
    UnknownCapability,
    DisabledCapability,
    CapabilityPermissionsNotGranted,
    RiskExceedsPolicy,
    RequesterQuarantined,
    AuthorityLockdown,
    UnknownDelegation,
    GrantRequesterMismatch,
    GrantCapabilityMismatch,
    GrantOperationMismatch,
    GrantEffectMismatch,
    CapabilityOperationMismatch,
    GrantOutOfScope,
    GrantExpired,
    GrantExhausted,
    GrantRevoked,
    PolicyChanged,
    PolicyRemoved,
    PolicyNoLongerPermitsCapability,
    PolicyRiskReduced,
    CryptographicVerificationFailed,
    ProcessBindingFailed,
    CommunicationBindingFailed,
    CommunicationEdgeDenied,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthorizationDenial {
    pub reason: AuthorizationDenialReason,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingCapabilityApproval {
    pub approval_uid: ApprovalUid,
    pub requester_uid: RequesterUid,
    pub requester_instance_uid: RequesterInstanceUid,
    pub capability_id: String,
    pub operation_id: OperationId,
    pub resource_scope: ResourceScope,
    pub effect_binding: EffectBinding,
    pub limits: GrantLimits,
    pub risk: RiskTier,
    pub policy_version: u64,
}

impl PendingCapabilityApproval {
    #[allow(clippy::too_many_arguments)]
    pub fn matches_request(
        &self,
        requester_uid: &RequesterUid,
        requester_instance_uid: &RequesterInstanceUid,
        capability_id: &str,
        operation_id: OperationId,
        resource_scope: &ResourceScope,
        limits: GrantLimits,
        risk: RiskTier,
        policy_version: u64,
    ) -> bool {
        self.matches_request_with_effect(
            requester_uid,
            requester_instance_uid,
            capability_id,
            operation_id,
            resource_scope,
            &[],
            limits,
            risk,
            policy_version,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn matches_request_with_effect(
        &self,
        requester_uid: &RequesterUid,
        requester_instance_uid: &RequesterInstanceUid,
        capability_id: &str,
        operation_id: OperationId,
        resource_scope: &ResourceScope,
        effect_parameters: &[(&str, &[u8])],
        limits: GrantLimits,
        risk: RiskTier,
        policy_version: u64,
    ) -> bool {
        self.requester_uid == *requester_uid
            && self.requester_instance_uid == *requester_instance_uid
            && self.capability_id == capability_id
            && self.operation_id == operation_id
            && self.resource_scope == *resource_scope
            && self.effect_binding
                == EffectBinding::new(operation_id, resource_scope.clone(), effect_parameters)
            && self.limits == limits
            && self.risk == risk
            && self.policy_version == policy_version
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthorizationDecision {
    Allow,
    RequiresApproval(PendingCapabilityApproval),
    Deny(AuthorizationDenial),
}

pub fn evaluate_authorization(
    mode: &AuthorityMode,
    identities: &RequesterIdentityRegistry,
    policies: &RequesterPolicyRegistry,
    requester_uid: &RequesterUid,
    requester_instance_uid: &RequesterInstanceUid,
    capability_id: &str,
    operation_id: OperationId,
    resource_scope: &ResourceScope,
    limits: GrantLimits,
    permissions: &PermissionSet,
) -> AuthorizationDecision {
    evaluate_authorization_with_effect(
        mode,
        identities,
        policies,
        requester_uid,
        requester_instance_uid,
        capability_id,
        operation_id,
        resource_scope,
        limits,
        derive_risk(operation_id, permissions),
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_authorization_with_effect(
    mode: &AuthorityMode,
    identities: &RequesterIdentityRegistry,
    policies: &RequesterPolicyRegistry,
    requester_uid: &RequesterUid,
    requester_instance_uid: &RequesterInstanceUid,
    capability_id: &str,
    operation_id: OperationId,
    resource_scope: &ResourceScope,
    limits: GrantLimits,
    risk: RiskTier,
    effect_parameters: &[(&str, &[u8])],
) -> AuthorizationDecision {
    match mode {
        AuthorityMode::Normal => {}
        AuthorityMode::Quarantined {
            requester_uid: quarantined_uid,
        } if quarantined_uid == requester_uid => {
            return AuthorizationDecision::Deny(AuthorizationDenial {
                reason: AuthorizationDenialReason::RequesterQuarantined,
            });
        }
        AuthorityMode::Quarantined { .. } => {}
        AuthorityMode::Lockdown => {
            return AuthorizationDecision::Deny(AuthorizationDenial {
                reason: AuthorizationDenialReason::AuthorityLockdown,
            });
        }
    }

    let Some(identity) = identities.get(requester_uid) else {
        return AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::UnknownIdentity,
        });
    };

    if &identity.instance_uid != requester_instance_uid {
        return AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::RequesterInstanceMismatch,
        });
    }

    let Some(policy) = policies.get(requester_uid) else {
        return AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::MissingPolicy,
        });
    };

    if risk > policy.max_risk {
        return AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::RiskExceedsPolicy,
        });
    }

    if risk == RiskTier::Low && policy.auto_authorize_low_risk {
        return AuthorizationDecision::Allow;
    }

    let effect_binding =
        EffectBinding::new(operation_id, resource_scope.clone(), effect_parameters);

    AuthorizationDecision::RequiresApproval(PendingCapabilityApproval {
        approval_uid: ApprovalUid::mint(),
        requester_uid: requester_uid.clone(),
        requester_instance_uid: requester_instance_uid.clone(),
        capability_id: capability_id.to_string(),
        operation_id,
        resource_scope: resource_scope.clone(),
        effect_binding,
        limits,
        risk,
        policy_version: policy.policy_version,
    })
}
