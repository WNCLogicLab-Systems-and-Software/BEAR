use crate::runtime::operation_registry::OperationId;
use crate::runtime::requester_identity::{RequesterInstanceUid, RequesterUid};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResourceScope {
    Exact { namespace: String, value: String },
    Prefix { namespace: String, prefix: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GrantScopeError {
    NamespaceTooLong,
    ValueTooLong,
    ControlCharacter,
    InvalidTtl,
    InvalidMaxUses,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GrantLimits {
    pub ttl_seconds: u32,
    pub max_uses: u32,
}

impl GrantLimits {
    pub fn validate(&self) -> Result<(), GrantScopeError> {
        if !(1..=3600).contains(&self.ttl_seconds) {
            return Err(GrantScopeError::InvalidTtl);
        }

        if !(1..=100).contains(&self.max_uses) {
            return Err(GrantScopeError::InvalidMaxUses);
        }

        Ok(())
    }
}

impl ResourceScope {
    pub fn exact(namespace: String, value: String) -> Result<Self, GrantScopeError> {
        if namespace.len() > 64 {
            return Err(GrantScopeError::NamespaceTooLong);
        }

        if namespace.chars().any(|ch| ch.is_ascii_control()) {
            return Err(GrantScopeError::ControlCharacter);
        }

        if value.len() > 1024 {
            return Err(GrantScopeError::ValueTooLong);
        }

        if value.chars().any(|ch| ch.is_ascii_control()) {
            return Err(GrantScopeError::ControlCharacter);
        }

        Ok(Self::Exact { namespace, value })
    }

    pub fn prefix(namespace: String, prefix: String) -> Result<Self, GrantScopeError> {
        if namespace.len() > 64 {
            return Err(GrantScopeError::NamespaceTooLong);
        }

        if namespace.chars().any(|ch| ch.is_ascii_control()) {
            return Err(GrantScopeError::ControlCharacter);
        }

        if prefix.len() > 1024 {
            return Err(GrantScopeError::ValueTooLong);
        }

        if prefix.chars().any(|ch| ch.is_ascii_control()) {
            return Err(GrantScopeError::ControlCharacter);
        }

        Ok(Self::Prefix { namespace, prefix })
    }

    pub fn contains(&self, namespace: &str, value: &str) -> bool {
        match self {
            Self::Exact {
                namespace: scope_namespace,
                value: scope_value,
            } => scope_namespace == namespace && scope_value == value,
            Self::Prefix {
                namespace: scope_namespace,
                prefix,
            } => {
                if scope_namespace != namespace {
                    return false;
                }

                if value == prefix {
                    return true;
                }

                match value.strip_prefix(prefix) {
                    Some(_) if prefix.ends_with('/') => true,
                    Some(remainder) => remainder.starts_with('/'),
                    None => false,
                }
            }
        }
    }
}

const CANONICAL_GRANT_SCHEMA_VERSION: u16 = 2;
const CANONICAL_GRANT_DOMAIN: &[u8] = b"BEAR-CAPABILITY-GRANT";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalGrantPayload {
    pub delegation_uid: String,
    pub authority_uid: String,
    pub requester_uid: RequesterUid,
    pub requester_instance_uid: RequesterInstanceUid,
    pub parent_delegation_uid: Option<String>,
    pub capability_id: String,
    pub operation_id: OperationId,
    pub resource_scope: ResourceScope,
    pub policy_version: u64,
    pub granted_at: u64,
    pub expires_at: u64,
    pub issued_at_monotonic: u64,
    pub deadline_monotonic: u64,
    pub max_uses: u32,
}

impl CanonicalGrantPayload {
    pub fn fingerprint(&self) -> String {
        format!("{:x}", Sha256::digest(self.canonical_bytes()))
    }

    pub fn fingerprint_with_effect(&self, effect_binding: &EffectBinding) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.canonical_bytes());
        hasher.update(effect_binding.canonical_bytes());
        format!("{:x}", hasher.finalize())
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();

        Self::push_bytes(&mut out, CANONICAL_GRANT_DOMAIN);
        out.extend_from_slice(&CANONICAL_GRANT_SCHEMA_VERSION.to_be_bytes());

        Self::push_str(&mut out, &self.delegation_uid);
        Self::push_str(&mut out, &self.authority_uid);
        Self::push_str(&mut out, self.requester_uid.as_str());
        Self::push_str(&mut out, self.requester_instance_uid.as_str());

        match &self.parent_delegation_uid {
            Some(parent) => {
                out.push(1);
                Self::push_str(&mut out, parent);
            }
            None => out.push(0),
        }

        Self::push_str(&mut out, &self.capability_id);
        Self::push_str(&mut out, self.operation_id.as_str());

        match &self.resource_scope {
            ResourceScope::Exact { namespace, value } => {
                out.push(0);
                Self::push_str(&mut out, namespace);
                Self::push_str(&mut out, value);
            }
            ResourceScope::Prefix { namespace, prefix } => {
                out.push(1);
                Self::push_str(&mut out, namespace);
                Self::push_str(&mut out, prefix);
            }
        }

        out.extend_from_slice(&self.policy_version.to_be_bytes());
        out.extend_from_slice(&self.granted_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.issued_at_monotonic.to_be_bytes());
        out.extend_from_slice(&self.deadline_monotonic.to_be_bytes());
        out.extend_from_slice(&self.max_uses.to_be_bytes());

        out
    }

    fn push_str(out: &mut Vec<u8>, value: &str) {
        Self::push_bytes(out, value.as_bytes());
    }

    fn push_bytes(out: &mut Vec<u8>, value: &[u8]) {
        let len = value.len() as u64;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(value);
    }
}

pub const EFFECT_BINDING_SCHEMA_VERSION: u16 = 1;
const EFFECT_BINDING_DOMAIN: &[u8] = b"BEAR-EFFECT-BINDING";

/// Deterministic binding connecting human approval and temporary authority
/// to the exact effect being authorized (operation + resource + canonical parameter digest).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EffectBinding {
    pub schema_version: u16,
    pub operation_id: OperationId,
    pub resource_scope: ResourceScope,
    pub parameter_digest: String,
}

impl EffectBinding {
    pub fn new(
        operation_id: OperationId,
        resource_scope: ResourceScope,
        parameters: &[(&str, &[u8])],
    ) -> Self {
        let parameter_digest = Self::compute_parameter_digest(parameters);
        Self {
            schema_version: EFFECT_BINDING_SCHEMA_VERSION,
            operation_id,
            resource_scope,
            parameter_digest,
        }
    }

    pub fn compute_parameter_digest(parameters: &[(&str, &[u8])]) -> String {
        let mut sorted = parameters.to_vec();
        sorted.sort_by(|(left_key, left_value), (right_key, right_value)| {
            left_key
                .cmp(right_key)
                .then_with(|| left_value.cmp(right_value))
        });
        let mut hasher = Sha256::new();
        hasher.update(b"BEAR-EFFECT-PARAMS-V1");
        for (k, v) in sorted {
            hasher.update(&(k.len() as u64).to_be_bytes());
            hasher.update(k.as_bytes());
            hasher.update(&(v.len() as u64).to_be_bytes());
            hasher.update(v);
        }
        format!("{:x}", hasher.finalize())
    }

    pub fn binding_fingerprint(&self) -> String {
        format!("{:x}", Sha256::digest(self.canonical_bytes()))
    }

    pub(crate) fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(EFFECT_BINDING_DOMAIN);
        out.extend_from_slice(&self.schema_version.to_be_bytes());
        out.extend_from_slice(&(self.operation_id.as_str().len() as u64).to_be_bytes());
        out.extend_from_slice(self.operation_id.as_str().as_bytes());
        match &self.resource_scope {
            ResourceScope::Exact { namespace, value } => {
                out.push(0u8);
                out.extend_from_slice(&(namespace.len() as u64).to_be_bytes());
                out.extend_from_slice(namespace.as_bytes());
                out.extend_from_slice(&(value.len() as u64).to_be_bytes());
                out.extend_from_slice(value.as_bytes());
            }
            ResourceScope::Prefix { namespace, prefix } => {
                out.push(1u8);
                out.extend_from_slice(&(namespace.len() as u64).to_be_bytes());
                out.extend_from_slice(namespace.as_bytes());
                out.extend_from_slice(&(prefix.len() as u64).to_be_bytes());
                out.extend_from_slice(prefix.as_bytes());
            }
        }
        out.extend_from_slice(&(self.parameter_digest.len() as u64).to_be_bytes());
        out.extend_from_slice(self.parameter_digest.as_bytes());
        out
    }
}
