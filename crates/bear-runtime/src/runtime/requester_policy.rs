use std::collections::HashMap;

use crate::runtime::permission::PermissionSet;
use crate::runtime::requester_identity::{RequesterIdentityRegistry, RequesterUid};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RiskTier {
    Low,
    Elevated,
    High,
    Administrative,
}

impl RiskTier {
    pub const fn as_str(&self) -> &'static str {
        match self {
            RiskTier::Low => "Low",
            RiskTier::Elevated => "Elevated",
            RiskTier::High => "High",
            RiskTier::Administrative => "Administrative",
        }
    }
}

impl std::str::FromStr for RiskTier {
    type Err = crate::runtime::error::RuntimeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Low" => Ok(RiskTier::Low),
            "Elevated" => Ok(RiskTier::Elevated),
            "High" => Ok(RiskTier::High),
            "Administrative" => Ok(RiskTier::Administrative),
            _ => Err(crate::runtime::error::RuntimeError::InvalidConfiguration(
                format!("unrecognized risk tier: {s}"),
            )),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequesterPolicy {
    pub requester_uid: RequesterUid,
    pub permissions: PermissionSet,
    pub max_risk: RiskTier,
    pub auto_authorize_low_risk: bool,
    pub can_create_children: bool,
    pub policy_version: u64,
}

impl RequesterPolicy {
    pub fn is_narrower_than(&self, parent: &RequesterPolicy) -> bool {
        parent.permissions.contains_all(&self.permissions)
            && self.max_risk <= parent.max_risk
            && (!self.auto_authorize_low_risk || parent.auto_authorize_low_risk)
            && (!self.can_create_children || parent.can_create_children)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequesterPolicyError {
    UnknownIdentity,
    ParentPolicyMissing,
    PermissionEscalation,
    RiskEscalation,
    AutoAuthorizationEscalation,
    ChildCreationForbidden,
    InvalidPolicyVersion,
    NonMonotonicPolicyVersion,
}

#[derive(Default)]
pub struct RequesterPolicyRegistry {
    policies: HashMap<RequesterUid, RequesterPolicy>,
}

impl RequesterPolicyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, requester_uid: &RequesterUid) -> Option<&RequesterPolicy> {
        self.policies.get(requester_uid)
    }

    pub fn remove(&mut self, requester_uid: &RequesterUid) -> Option<RequesterPolicy> {
        self.policies.remove(requester_uid)
    }

    pub fn register(
        &mut self,
        identities: &RequesterIdentityRegistry,
        policy: RequesterPolicy,
    ) -> Result<(), RequesterPolicyError> {
        if policy.policy_version == 0 {
            return Err(RequesterPolicyError::InvalidPolicyVersion);
        }

        let identity = identities
            .get(&policy.requester_uid)
            .ok_or(RequesterPolicyError::UnknownIdentity)?;

        if let Some(existing) = self.policies.get(&policy.requester_uid) {
            if policy.policy_version <= existing.policy_version {
                return Err(RequesterPolicyError::NonMonotonicPolicyVersion);
            }
        }

        if let Some(parent_uid) = &identity.parent_requester_uid {
            let parent = self
                .policies
                .get(parent_uid)
                .ok_or(RequesterPolicyError::ParentPolicyMissing)?;

            if !parent.can_create_children {
                return Err(RequesterPolicyError::ChildCreationForbidden);
            }

            if !parent.permissions.contains_all(&policy.permissions) {
                return Err(RequesterPolicyError::PermissionEscalation);
            }

            if policy.max_risk > parent.max_risk {
                return Err(RequesterPolicyError::RiskEscalation);
            }

            if policy.auto_authorize_low_risk && !parent.auto_authorize_low_risk {
                return Err(RequesterPolicyError::AutoAuthorizationEscalation);
            }
        }

        self.policies.insert(policy.requester_uid.clone(), policy);
        Ok(())
    }

    pub fn register_restored(&mut self, policy: RequesterPolicy) {
        self.policies.insert(policy.requester_uid.clone(), policy);
    }
}

#[cfg(test)]
#[path = "requester_policy_store_tests.rs"]
mod requester_policy_store_tests;
