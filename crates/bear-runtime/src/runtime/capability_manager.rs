use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::runtime::authorization::{
    ApprovalUid, AuthorityMode, AuthorizationDecision, AuthorizationDenial,
    AuthorizationDenialReason, PendingCapabilityApproval, derive_risk,
    evaluate_authorization_with_effect,
};
use crate::runtime::capability::Capability;
use crate::runtime::capability_registry::CapabilityRegistry;
use crate::runtime::capability_store::{
    DurableRequesterPolicyState, DurableServiceRequesterPolicy,
    REQUESTER_POLICY_STORE_SCHEMA_VERSION, RequesterPolicyStore,
};
use crate::runtime::clock::{Clock, SystemMonotonicClock};
use crate::runtime::communication::CommunicationEdgeRequirement;
use crate::runtime::crypto_identity::{CredentialUid, CryptoIdentityError, SessionBindingUid};
use crate::runtime::error::RuntimeError;
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::{EventListener, RuntimeEvent};
use crate::runtime::file_signing_key_provider::FileSigningKeyProvider;
use crate::runtime::grant_scope::{
    CanonicalGrantPayload, EffectBinding, GrantLimits, ResourceScope,
};
use crate::runtime::identity_attestation_broker::{
    IdentityAttestationBroker, SignedDelegationProof, SignedSessionCredential,
};
use crate::runtime::operation_registry::{OperationId, REGISTERED_OPERATIONS};
use crate::runtime::permission::{Permission, PermissionSet};
use crate::runtime::persistence_surface::PersistenceSurfaceClassifier;
use crate::runtime::process_binding::{
    KernelPeerEvidence, ProcessBinding, ProcessEvidenceVerifier,
};
use crate::runtime::requester_identity::{
    RequesterIdentity, RequesterIdentityError, RequesterIdentityRegistry, RequesterInstanceUid,
    RequesterKind, RequesterUid,
};
use crate::runtime::requester_policy::{
    RequesterPolicy, RequesterPolicyError, RequesterPolicyRegistry, RiskTier,
};
use crate::runtime::resource_manager::ResourceManager;
use crate::runtime::signing_key_provider::{
    InMemorySigningKeyProvider, UnavailableSigningKeyProvider,
};

/// Descriptor representing a typed request to exercise a capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRequest {
    pub requester_uid: RequesterUid,
    pub requester_instance_uid: RequesterInstanceUid,
    pub capability_id: String,
    pub operation_id: OperationId,
    pub resource_scope: ResourceScope,
    pub limits: GrantLimits,
}

/// BEAR-minted identifier for one temporary capability delegation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DelegationUid(String);

impl DelegationUid {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// BEAR-minted identifier for the authority issuance represented by a grant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthorityUid(String);

impl AuthorityUid {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// Active temporary scoped authority issued by BEAR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityGrant {
    pub delegation_uid: DelegationUid,
    pub authority_uid: AuthorityUid,
    pub requester_uid: RequesterUid,
    pub requester_instance_uid: RequesterInstanceUid,
    pub parent_delegation_uid: Option<DelegationUid>,
    pub capability_id: String,
    pub operation_id: OperationId,
    pub resource_scope: ResourceScope,
    pub effect_binding: EffectBinding,
    pub policy_version: u64,
    pub granted_at: u64,
    pub expires_at: u64,
    pub issued_at_monotonic: u64,
    pub deadline_monotonic: u64,
    pub max_uses: u32,
    pub remaining_uses: u32,
    pub canonical_fingerprint: String,
    pub signed_delegation: SignedDelegationProof,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedGrantUse {
    pub delegation_uid: DelegationUid,
    pub remaining_uses: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequesterRegistrationError {
    Identity(RequesterIdentityError),
    AuthorityLockdown,
}

struct ManagedProcessAuthorization<'a> {
    binding: &'a ProcessBinding,
    evidence: &'a KernelPeerEvidence,
    verifier: &'a dyn ProcessEvidenceVerifier,
    communication_edge: &'a CommunicationEdgeRequirement,
}

impl From<RequesterIdentityError> for RequesterRegistrationError {
    fn from(error: RequesterIdentityError) -> Self {
        Self::Identity(error)
    }
}

/// Central manager overseeing capability registration, request evaluation, authorization, and grant revocation.
pub struct CapabilityManager {
    registry: CapabilityRegistry,
    requester_identities: RequesterIdentityRegistry,
    requester_policies: RequesterPolicyRegistry,
    authority_mode: AuthorityMode,
    pending_approvals: Vec<PendingCapabilityApproval>,
    active_grants: HashMap<String, CapabilityGrant>,
    clock: Arc<dyn Clock>,
    persistence_classifier: PersistenceSurfaceClassifier,
    event_bus: Arc<EventBus>,
    identity_broker: IdentityAttestationBroker,
    requester_sessions: HashMap<RequesterInstanceUid, (SessionBindingUid, SignedSessionCredential)>,
    trust_root_status_reason: Option<CryptoIdentityError>,
    next_delegation_uid: u64,
    next_authority_uid: u64,
    accepting_requests: bool,
}

impl Default for CapabilityManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CapabilityManager {
    /// Create a new CapabilityManager.
    pub fn new() -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemMonotonicClock::new());
        #[cfg(not(test))]
        let provider: Box<dyn crate::runtime::signing_key_provider::SigningKeyProvider> =
            Box::new(UnavailableSigningKeyProvider);
        #[cfg(test)]
        let provider: Box<dyn crate::runtime::signing_key_provider::SigningKeyProvider> = Box::new(
            InMemorySigningKeyProvider::generate()
                .expect("OS randomness must be available for a test signing provider"),
        );
        let broker = IdentityAttestationBroker::new(provider, clock.clone())
            .expect("OS randomness must be available to establish the broker epoch");
        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| PathBuf::from("/"));
        Self::with_identity_broker(clock, PersistenceSurfaceClassifier::new(home_dir), broker)
    }

    /// Create a manager with an injected clock. Production uses the system
    /// monotonic clock; tests use `FakeClock` so authority lifetime is
    /// deterministic and never depends on sleeps or wall-clock adjustment.
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| PathBuf::from("/"));
        Self::with_clock_and_persistence_classifier(
            clock,
            PersistenceSurfaceClassifier::new(home_dir),
        )
    }

    pub fn with_clock_and_persistence_classifier(
        clock: Arc<dyn Clock>,
        persistence_classifier: PersistenceSurfaceClassifier,
    ) -> Self {
        let provider = InMemorySigningKeyProvider::generate()
            .expect("OS randomness must be available for a test signing provider");
        let broker = IdentityAttestationBroker::new(Box::new(provider), clock.clone())
            .expect("OS randomness must be available to establish the broker epoch");
        Self::with_identity_broker(clock, persistence_classifier, broker)
    }

    pub fn with_identity_broker(
        clock: Arc<dyn Clock>,
        persistence_classifier: PersistenceSurfaceClassifier,
        identity_broker: IdentityAttestationBroker,
    ) -> Self {
        Self {
            registry: CapabilityRegistry::new(),
            requester_identities: RequesterIdentityRegistry::new(),
            requester_policies: RequesterPolicyRegistry::new(),
            authority_mode: AuthorityMode::Normal,
            pending_approvals: Vec::new(),
            active_grants: HashMap::new(),
            clock,
            persistence_classifier,
            event_bus: Arc::new(EventBus::new()),
            identity_broker,
            requester_sessions: HashMap::new(),
            trust_root_status_reason: None,
            next_delegation_uid: 1,
            next_authority_uid: 1,
            accepting_requests: true,
        }
    }

    pub fn with_trust_root_path(
        clock: Arc<dyn Clock>,
        persistence_classifier: PersistenceSurfaceClassifier,
        trust_root_path: PathBuf,
    ) -> Self {
        let (provider, trust_root_status_reason): (
            Box<dyn crate::runtime::signing_key_provider::SigningKeyProvider>,
            Option<CryptoIdentityError>,
        ) = match FileSigningKeyProvider::load(trust_root_path) {
            Ok(provider) => (Box::new(provider), None),
            Err(error) => (Box::new(UnavailableSigningKeyProvider), Some(error)),
        };
        let broker = IdentityAttestationBroker::new(provider, clock.clone())
            .expect("OS randomness must be available to establish the broker epoch");
        let mut manager = Self::with_identity_broker(clock, persistence_classifier, broker);
        manager.trust_root_status_reason = trust_root_status_reason;
        manager
    }

    pub fn bootstrap_trust_root(
        trust_root_path: PathBuf,
    ) -> Result<(), crate::runtime::crypto_identity::CryptoIdentityError> {
        FileSigningKeyProvider::bootstrap(trust_root_path).map(|_| ())
    }

    /// Access underlying capability registry.
    pub fn registry(&self) -> &CapabilityRegistry {
        &self.registry
    }

    /// Access mutable capability registry.
    pub fn registry_mut(&mut self) -> &mut CapabilityRegistry {
        &mut self.registry
    }

    /// Resolve a compatibility service name to its unique BEAR-owned identity.
    pub fn service_requester_identity(&self, display_name: &str) -> Option<RequesterIdentity> {
        self.requester_identities
            .service_by_display_name(display_name)
            .cloned()
    }

    /// Register a BEAR-owned service requester identity.
    pub fn register_service_requester(
        &mut self,
        display_name: &str,
    ) -> Result<RequesterIdentity, RequesterIdentityError> {
        let result = self.requester_identities.register_service(display_name);
        match &result {
            Ok(identity) => self.notify_requester_registered(identity),
            Err(error) => self.notify_event(&RuntimeEvent::RequesterRegistrationRejected {
                requester_kind: requester_kind_code(RequesterKind::Service).to_string(),
                parent_requester_uid: None,
                reason_code: requester_identity_error_code(*error).to_string(),
            }),
        }
        result
    }

    pub fn register_worker_requester(
        &mut self,
        parent_requester_uid: &RequesterUid,
        display_name: &str,
    ) -> Result<RequesterIdentity, RequesterRegistrationError> {
        let result = if matches!(self.authority_mode, AuthorityMode::Lockdown) {
            Err(RequesterRegistrationError::AuthorityLockdown)
        } else {
            self.requester_identities
                .register_worker(parent_requester_uid, display_name)
                .map_err(RequesterRegistrationError::from)
        };
        self.notify_requester_registration_result(
            RequesterKind::Worker,
            Some(parent_requester_uid),
            &result,
        );
        result
    }

    pub fn register_task_requester(
        &mut self,
        parent_requester_uid: &RequesterUid,
        display_name: &str,
    ) -> Result<RequesterIdentity, RequesterRegistrationError> {
        let result = if matches!(self.authority_mode, AuthorityMode::Lockdown) {
            Err(RequesterRegistrationError::AuthorityLockdown)
        } else {
            self.requester_identities
                .register_task(parent_requester_uid, display_name)
                .map_err(RequesterRegistrationError::from)
        };
        self.notify_requester_registration_result(
            RequesterKind::Task,
            Some(parent_requester_uid),
            &result,
        );
        result
    }

    /// Register or replace policy for a requester known to this manager.
    pub fn register_requester_policy(
        &mut self,
        policy: RequesterPolicy,
    ) -> Result<(), RequesterPolicyError> {
        let requester_uid = policy.requester_uid.clone();
        let policy_version = policy.policy_version;
        let replacing_existing = self.requester_policies.get(&requester_uid).is_some();
        let affected = self
            .requester_identities
            .descendants_and_self(&requester_uid);

        if let Err(error) = self
            .requester_policies
            .register(&self.requester_identities, policy)
        {
            self.notify_event(&RuntimeEvent::RequesterPolicyRejected {
                requester_uid: requester_uid.as_str().to_string(),
                policy_version,
                reason_code: requester_policy_error_code(error).to_string(),
            });
            return Err(error);
        }

        self.revoke_grants_for_requesters(&affected);
        self.pending_approvals
            .retain(|approval| !affected.contains(&approval.requester_uid));

        if replacing_existing {
            for descendant_uid in affected.iter().filter(|uid| **uid != requester_uid) {
                self.requester_policies.remove(descendant_uid);
            }
        }

        self.notify_event(&RuntimeEvent::RequesterPolicyRegistered {
            requester_uid: requester_uid.as_str().to_string(),
            policy_version,
        });

        Ok(())
    }

    /// Remove one requester policy and every descendant policy whose validity
    /// depended on it. Existing temporary authority is revoked and pending
    /// approvals are discarded; unrelated requesters are untouched.
    pub fn remove_requester_policy(&mut self, requester_uid: &RequesterUid) -> bool {
        let affected = self
            .requester_identities
            .descendants_and_self(requester_uid);
        let removed = self.requester_policies.remove(requester_uid).is_some();
        if !removed {
            return false;
        }

        for descendant_uid in affected.iter().filter(|uid| *uid != requester_uid) {
            self.requester_policies.remove(descendant_uid);
        }
        self.revoke_grants_for_requesters(&affected);
        self.pending_approvals
            .retain(|approval| !affected.contains(&approval.requester_uid));
        true
    }

    /// Persist service requester identities and policies for durable restart.
    pub fn persist_service_requesters(
        &self,
        store: &dyn RequesterPolicyStore,
    ) -> Result<(), RuntimeError> {
        let mut services = Vec::new();
        for identity in self.requester_identities.services() {
            if let Some(policy) = self.requester_policies.get(&identity.requester_uid) {
                let mut permissions: Vec<String> = policy
                    .permissions
                    .permissions()
                    .iter()
                    .map(|p| p.to_string())
                    .collect();
                permissions.sort();

                services.push(DurableServiceRequesterPolicy {
                    requester_uid: identity.requester_uid.as_str().to_string(),
                    display_name: identity.display_name.clone(),
                    permissions,
                    max_risk: policy.max_risk.as_str().to_string(),
                    auto_authorize_low_risk: policy.auto_authorize_low_risk,
                    can_create_children: policy.can_create_children,
                    policy_version: policy.policy_version,
                });
            }
        }
        services.sort_by(|a, b| a.requester_uid.cmp(&b.requester_uid));

        let state = DurableRequesterPolicyState {
            schema_version: REQUESTER_POLICY_STORE_SCHEMA_VERSION,
            services,
        };

        store.save(&state)
    }

    /// Restore service requester identities and policies following fail-closed restart.
    pub fn restore_service_requesters(
        &mut self,
        store: &dyn RequesterPolicyStore,
    ) -> Result<(), RuntimeError> {
        // Restart restoration is an atomic, fail-closed replacement. No
        // identity, policy, pending approval, or grant from a prior manager
        // state survives a missing or semantically corrupt durable record.
        self.active_grants.clear();
        self.pending_approvals.clear();
        self.requester_sessions.clear();
        self.requester_identities = RequesterIdentityRegistry::new();
        self.requester_policies = RequesterPolicyRegistry::new();

        let state_opt = store.load()?;
        let Some(state) = state_opt else {
            return Ok(());
        };

        let mut restored_identities = RequesterIdentityRegistry::new();
        let mut restored_policies = RequesterPolicyRegistry::new();

        for service in state.services {
            if service.policy_version == 0 {
                return Err(RuntimeError::InvalidConfiguration(
                    "requester policy version must be nonzero".to_string(),
                ));
            }

            let requester_uid = RequesterUid::from_raw(service.requester_uid);
            let identity = restored_identities
                .restore_service(requester_uid.clone(), &service.display_name)
                .map_err(|e| {
                    RuntimeError::InvalidConfiguration(format!(
                        "failed to restore service identity: {e:?}"
                    ))
                })?;

            let mut permissions = Vec::new();
            for p_str in service.permissions {
                let p = p_str.parse::<Permission>()?;
                permissions.push(p);
            }

            let max_risk = service.max_risk.parse::<RiskTier>()?;

            let policy = RequesterPolicy {
                requester_uid: identity.requester_uid,
                permissions: PermissionSet::from_slice(&permissions),
                max_risk,
                auto_authorize_low_risk: service.auto_authorize_low_risk,
                can_create_children: service.can_create_children,
                policy_version: service.policy_version,
            };

            restored_policies.register_restored(policy);
        }

        self.requester_identities = restored_identities;
        self.requester_policies = restored_policies;

        Ok(())
    }

    /// Enable or disable accepting new capability requests.
    pub fn set_accepting_requests(&mut self, accepting: bool) {
        self.accepting_requests = accepting;
    }

    /// Attach this manager to the shared runtime event bus.
    pub fn set_event_bus(&mut self, event_bus: Arc<EventBus>) {
        self.event_bus = event_bus;
    }

    /// Emit the current trust-root availability after listeners are attached.
    pub fn emit_trust_root_status(&self) {
        let trust = self.identity_broker.public_trust_bundle();
        let available = trust.current_key_id().is_some();
        let reason_code = if available {
            None
        } else {
            Some(
                crate::runtime::crypto_identity::crypto_identity_reason_code(
                    self.trust_root_status_reason
                        .unwrap_or(CryptoIdentityError::TrustRootUnavailable),
                )
                .to_string(),
            )
        };
        self.notify_event(&RuntimeEvent::TrustRootStatus {
            trust_domain_id: trust.trust_domain_id.as_str().to_string(),
            available,
            reason_code,
        });
    }

    /// Add an event listener to observe capability events.
    pub fn add_event_listener(&mut self, listener: Box<dyn EventListener>) {
        self.event_bus.subscribe(Arc::from(listener));
    }

    /// Notify listeners of a runtime event.
    fn notify_event(&self, event: &RuntimeEvent) {
        self.event_bus.publish(event);
    }

    fn notify_requester_registered(&self, identity: &RequesterIdentity) {
        self.notify_event(&RuntimeEvent::RequesterRegistered {
            requester_uid: identity.requester_uid.as_str().to_string(),
            requester_instance_uid: identity.instance_uid.as_str().to_string(),
            requester_kind: requester_kind_code(identity.kind).to_string(),
            parent_requester_uid: identity
                .parent_requester_uid
                .as_ref()
                .map(|uid| uid.as_str().to_string()),
        });
    }

    fn notify_requester_registration_result(
        &self,
        kind: RequesterKind,
        parent_requester_uid: Option<&RequesterUid>,
        result: &Result<RequesterIdentity, RequesterRegistrationError>,
    ) {
        match result {
            Ok(identity) => self.notify_requester_registered(identity),
            Err(error) => self.notify_event(&RuntimeEvent::RequesterRegistrationRejected {
                requester_kind: requester_kind_code(kind).to_string(),
                parent_requester_uid: parent_requester_uid.map(|uid| uid.as_str().to_string()),
                reason_code: requester_registration_error_code(*error).to_string(),
            }),
        }
    }

    fn notify_authorization_decision(
        &self,
        request: &CapabilityRequest,
        decision: &AuthorizationDecision,
    ) {
        let event = match decision {
            AuthorizationDecision::Allow => RuntimeEvent::CapabilityAuthorizationAllowed {
                requester_uid: request.requester_uid.as_str().to_string(),
                capability_id: request.capability_id.clone(),
                operation_id: request.operation_id.as_str().to_string(),
            },
            AuthorizationDecision::RequiresApproval(pending) => {
                RuntimeEvent::CapabilityAuthorizationRequiresApproval {
                    approval_uid: pending.approval_uid.as_str().to_string(),
                    requester_uid: request.requester_uid.as_str().to_string(),
                    capability_id: request.capability_id.clone(),
                    operation_id: request.operation_id.as_str().to_string(),
                    policy_version: pending.policy_version,
                }
            }
            AuthorizationDecision::Deny(denial) => RuntimeEvent::CapabilityAuthorizationDenied {
                requester_uid: request.requester_uid.as_str().to_string(),
                capability_id: request.capability_id.clone(),
                operation_id: request.operation_id.as_str().to_string(),
                reason_code: authorization_denial_reason_code(denial.reason).to_string(),
            },
        };
        self.notify_event(&event);
    }

    /// Register a capability with the manager and registry.
    pub fn register_capability(&mut self, capability: Capability) {
        let cap_id = capability.id().to_string();
        let name = capability.name().to_string();
        let owner = capability.owner_service().to_string();

        self.registry.register(capability);

        self.notify_event(&RuntimeEvent::CapabilityRegistered {
            capability_id: cap_id,
            name,
            owner,
        });
    }

    /// Evaluate a typed capability request using BEAR-owned identity,
    /// policy, capability metadata, and authority state.
    pub fn request_typed_capability(
        &mut self,
        request: CapabilityRequest,
        resource_manager: &ResourceManager,
    ) -> Result<AuthorizationDecision, RuntimeError> {
        self.request_typed_capability_with_effect(request, &[], resource_manager)
    }

    pub fn request_typed_capability_with_effect(
        &mut self,
        request: CapabilityRequest,
        effect_parameters: &[(&str, &[u8])],
        resource_manager: &ResourceManager,
    ) -> Result<AuthorizationDecision, RuntimeError> {
        request.limits.validate().map_err(|err| {
            RuntimeError::InvalidConfiguration(format!("Invalid capability grant limits: {err:?}"))
        })?;

        let cap = match self.registry.get(&request.capability_id) {
            Some(cap) => cap,
            None => {
                let decision = AuthorizationDecision::Deny(AuthorizationDenial {
                    reason: AuthorizationDenialReason::UnknownCapability,
                });
                self.notify_authorization_decision(&request, &decision);
                return Ok(decision);
            }
        };

        if !cap.is_enabled() {
            let decision = AuthorizationDecision::Deny(AuthorizationDenial {
                reason: AuthorizationDenialReason::DisabledCapability,
            });
            self.notify_authorization_decision(&request, &decision);
            return Ok(decision);
        }

        for requirement in cap.resource_requirements() {
            if let Some(state) = resource_manager.get_state(requirement.resource_type) {
                if requirement.amount > state.available_amount() {
                    return Err(RuntimeError::ResourceUnavailable(format!(
                        "Hardware resource '{}' unavailable for capability '{}' (requested {}, available {})",
                        requirement.resource_type,
                        request.capability_id,
                        requirement.amount,
                        state.available_amount()
                    )));
                }
            }
        }

        if let Some(policy) = self.requester_policies.get(&request.requester_uid) {
            if !policy.permissions.contains_all(cap.permissions()) {
                let decision = AuthorizationDecision::Deny(AuthorizationDenial {
                    reason: AuthorizationDenialReason::CapabilityPermissionsNotGranted,
                });
                self.notify_authorization_decision(&request, &decision);
                return Ok(decision);
            }
        }

        if !cap.supports_operation(request.operation_id) {
            let decision = AuthorizationDecision::Deny(AuthorizationDenial {
                reason: AuthorizationDenialReason::CapabilityOperationMismatch,
            });
            self.notify_authorization_decision(&request, &decision);
            return Ok(decision);
        }
        let derived_risk = self.risk_for_scope(
            request.operation_id,
            cap.permissions(),
            &request.resource_scope,
        );
        let effect_binding = EffectBinding::new(
            request.operation_id,
            request.resource_scope.clone(),
            effect_parameters,
        );

        let mut decision = evaluate_authorization_with_effect(
            &self.authority_mode,
            &self.requester_identities,
            &self.requester_policies,
            &request.requester_uid,
            &request.requester_instance_uid,
            &request.capability_id,
            request.operation_id,
            &request.resource_scope,
            request.limits,
            derived_risk,
            effect_parameters,
        );

        if let AuthorizationDecision::RequiresApproval(candidate) = &decision {
            if let Some(existing) = self.pending_approvals.iter().find(|existing| {
                existing.matches_request_with_effect(
                    &candidate.requester_uid,
                    &candidate.requester_instance_uid,
                    &candidate.capability_id,
                    candidate.operation_id,
                    &candidate.resource_scope,
                    effect_parameters,
                    candidate.limits,
                    candidate.risk,
                    candidate.policy_version,
                )
            }) {
                decision = AuthorizationDecision::RequiresApproval(existing.clone());
            }
        }

        self.notify_authorization_decision(&request, &decision);

        match &decision {
            AuthorizationDecision::RequiresApproval(pending) => {
                if !self.pending_approvals.contains(pending) {
                    self.pending_approvals.push(pending.clone());
                }
            }
            AuthorizationDecision::Allow => {
                let policy_version = self
                    .requester_policies
                    .get(&request.requester_uid)
                    .map(|policy| policy.policy_version)
                    .ok_or_else(|| {
                        RuntimeError::InvalidConfiguration(
                            "Authorization allowed a requester without a policy".to_string(),
                        )
                    })?;

                self.issue_scoped_grant(
                    PendingCapabilityApproval {
                        approval_uid: ApprovalUid::mint(),
                        requester_uid: request.requester_uid.clone(),
                        requester_instance_uid: request.requester_instance_uid.clone(),
                        capability_id: request.capability_id.clone(),
                        operation_id: request.operation_id,
                        resource_scope: request.resource_scope.clone(),
                        effect_binding,
                        limits: request.limits,
                        risk: derived_risk,
                        policy_version,
                    },
                    0,
                )?;
            }
            AuthorizationDecision::Deny(_) => {}
        }

        Ok(decision)
    }

    fn issue_scoped_grant(
        &mut self,
        approved: PendingCapabilityApproval,
        _caller_reported_granted_at: u64,
    ) -> Result<CapabilityGrant, RuntimeError> {
        approved.limits.validate().map_err(|err| {
            RuntimeError::PermissionDenied(format!(
                "Capability authorization contains invalid grant limits: {err:?}"
            ))
        })?;

        let granted_at = self.clock.wall_time_secs();
        let issued_at_monotonic = self.clock.monotonic_nanos();
        let ttl_nanos = u64::from(approved.limits.ttl_seconds)
            .checked_mul(1_000_000_000)
            .ok_or_else(|| {
                RuntimeError::InvalidConfiguration(
                    "Capability grant monotonic TTL overflowed".to_string(),
                )
            })?;
        let deadline_monotonic = issued_at_monotonic.checked_add(ttl_nanos).ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "Capability grant monotonic deadline overflowed".to_string(),
            )
        })?;
        let expires_at = granted_at.saturating_add(u64::from(approved.limits.ttl_seconds));

        let delegation_uid = DelegationUid(format!("delegation-{}", self.next_delegation_uid));
        self.next_delegation_uid += 1;

        let authority_uid = AuthorityUid(format!("authority-{}", self.next_authority_uid));
        self.next_authority_uid += 1;

        let canonical_payload = CanonicalGrantPayload {
            delegation_uid: delegation_uid.as_str().to_string(),
            authority_uid: authority_uid.as_str().to_string(),
            requester_uid: approved.requester_uid.clone(),
            requester_instance_uid: approved.requester_instance_uid.clone(),
            parent_delegation_uid: None,
            capability_id: approved.capability_id.clone(),
            operation_id: approved.operation_id,
            resource_scope: approved.resource_scope.clone(),
            policy_version: approved.policy_version,
            granted_at,
            expires_at,
            issued_at_monotonic,
            deadline_monotonic,
            max_uses: approved.limits.max_uses,
        };

        let effect_binding = approved.effect_binding.clone();
        let canonical_fingerprint = canonical_payload.fingerprint_with_effect(&effect_binding);
        let signed_delegation = self
            .identity_broker
            .sign_delegation(&canonical_payload, &effect_binding, &canonical_fingerprint)
            .map_err(|error| {
                RuntimeError::PermissionDenied(format!(
                    "Capability delegation signing failed: {}",
                    crate::runtime::crypto_identity::crypto_identity_reason_code(error)
                ))
            })?;
        let grant = CapabilityGrant {
            delegation_uid: delegation_uid.clone(),
            authority_uid,
            requester_uid: approved.requester_uid,
            requester_instance_uid: approved.requester_instance_uid,
            parent_delegation_uid: None,
            capability_id: approved.capability_id,
            operation_id: approved.operation_id,
            resource_scope: approved.resource_scope,
            effect_binding,
            policy_version: approved.policy_version,
            granted_at,
            expires_at,
            issued_at_monotonic,
            deadline_monotonic,
            max_uses: approved.limits.max_uses,
            remaining_uses: approved.limits.max_uses,
            canonical_fingerprint,
            signed_delegation,
            revoked: false,
        };

        self.notify_event(&RuntimeEvent::DelegationSigned {
            delegation_uid: grant.delegation_uid.as_str().to_string(),
            requester_uid: grant.requester_uid.as_str().to_string(),
            key_id: grant.signed_delegation.key_id.as_str().to_string(),
        });

        self.active_grants
            .insert(delegation_uid.as_str().to_string(), grant.clone());

        self.notify_event(&RuntimeEvent::CapabilityGranted {
            grant_id: delegation_uid.as_str().to_string(),
            requester: grant.requester_uid.as_str().to_string(),
            capability_id: grant.capability_id.clone(),
        });
        self.notify_event(&RuntimeEvent::CapabilityDelegationIssued {
            delegation_uid: grant.delegation_uid.as_str().to_string(),
            authority_uid: grant.authority_uid.as_str().to_string(),
            requester_uid: grant.requester_uid.as_str().to_string(),
            parent_delegation_uid: grant
                .parent_delegation_uid
                .as_ref()
                .map(|uid| uid.as_str().to_string()),
            capability_id: grant.capability_id.clone(),
            operation_id: grant.operation_id.as_str().to_string(),
            policy_version: grant.policy_version,
        });

        Ok(grant)
    }

    /// Consume one exact manager-owned pending approval and mint one
    /// temporary scoped capability delegation.
    pub fn approve_pending_capability(
        &mut self,
        pending: &PendingCapabilityApproval,
        granted_at: u64,
    ) -> Result<CapabilityGrant, RuntimeError> {
        let position = self
            .pending_approvals
            .iter()
            .position(|candidate| candidate == pending);
        let Some(position) = position else {
            self.notify_event(&RuntimeEvent::CapabilityApprovalRejected {
                approval_uid: pending.approval_uid.as_str().to_string(),
                requester_uid: pending.requester_uid.as_str().to_string(),
                capability_id: pending.capability_id.clone(),
                reason_code: "approval_not_pending".to_string(),
            });
            return Err(RuntimeError::PermissionDenied(
                "Capability approval is not pending or has already been consumed".to_string(),
            ));
        };

        let approved = self.pending_approvals[position].clone();
        let grant = self.issue_scoped_grant(approved, granted_at)?;

        self.pending_approvals.remove(position);
        self.notify_event(&RuntimeEvent::CapabilityApprovalAccepted {
            approval_uid: pending.approval_uid.as_str().to_string(),
            requester_uid: grant.requester_uid.as_str().to_string(),
            capability_id: grant.capability_id.clone(),
            delegation_uid: grant.delegation_uid.as_str().to_string(),
        });
        Ok(grant)
    }

    /// Evaluate and process a capability request against permissions and hardware resources.
    pub fn request_capability(
        &mut self,
        requester: &str,
        capability_id: &str,
        action: &str,
        resource_manager: &ResourceManager,
    ) -> Result<String, RuntimeError> {
        self.notify_event(&RuntimeEvent::CapabilityRequested {
            requester: requester.to_string(),
            capability_id: capability_id.to_string(),
            action: action.to_string(),
        });

        if !self.accepting_requests {
            let err_msg =
                "System is shutting down; new capability requests are disabled".to_string();
            self.notify_event(&RuntimeEvent::CapabilityDenied {
                requester: requester.to_string(),
                capability_id: capability_id.to_string(),
                reason: err_msg.clone(),
            });
            return Err(RuntimeError::PermissionDenied(err_msg));
        }

        // Resolve the compatibility name to a unique BEAR-minted service
        // identity. A caller-supplied string is never itself authority.
        let requester_identity = match self
            .requester_identities
            .service_by_display_name(requester)
            .cloned()
        {
            Some(identity) => identity,
            None => {
                let err_msg =
                    "Legacy requester is not a unique registered service identity".to_string();
                self.notify_event(&RuntimeEvent::CapabilityDenied {
                    requester: requester.to_string(),
                    capability_id: capability_id.to_string(),
                    reason: err_msg.clone(),
                });
                return Err(RuntimeError::PermissionDenied(err_msg));
            }
        };

        let cap = match self.registry.get(capability_id) {
            Some(c) => c,
            None => {
                let err_msg = format!("Capability '{}' is not registered", capability_id);
                self.notify_event(&RuntimeEvent::CapabilityDenied {
                    requester: requester.to_string(),
                    capability_id: capability_id.to_string(),
                    reason: err_msg.clone(),
                });
                return Err(RuntimeError::PermissionDenied(err_msg));
            }
        };

        if !cap.is_enabled() {
            let err_msg = format!("Capability '{}' is currently disabled", capability_id);
            self.notify_event(&RuntimeEvent::CapabilityDenied {
                requester: requester.to_string(),
                capability_id: capability_id.to_string(),
                reason: err_msg.clone(),
            });
            return Err(RuntimeError::PermissionDenied(err_msg));
        }

        // Compatibility is intentionally narrow: the capability must resolve
        // to exactly one registered operation. The legacy action string is
        // bound as an exact opaque target, never interpreted as executable
        // material or promoted to a broader prefix scope.
        let supported_operations = REGISTERED_OPERATIONS
            .iter()
            .filter(|operation| cap.supports_operation(operation.id))
            .map(|operation| operation.id)
            .collect::<Vec<_>>();
        if supported_operations.len() != 1 {
            return Err(RuntimeError::PermissionDenied(
                "Legacy capability has no unique registered operation".to_string(),
            ));
        }
        let operation_id = supported_operations[0];
        let resource_scope = ResourceScope::exact("legacy".to_string(), action.to_string())
            .map_err(|error| {
                RuntimeError::PermissionDenied(format!(
                    "Legacy capability target is invalid: {error:?}"
                ))
            })?;
        let request = CapabilityRequest {
            requester_uid: requester_identity.requester_uid.clone(),
            requester_instance_uid: requester_identity.instance_uid.clone(),
            capability_id: capability_id.to_string(),
            operation_id,
            resource_scope: resource_scope.clone(),
            limits: GrantLimits {
                ttl_seconds: 60,
                max_uses: 1,
            },
        };

        self.mint_requester_session_credential(
            &requester_identity.requester_uid,
            &requester_identity.instance_uid,
            60,
        )
        .map_err(|error| {
            RuntimeError::PermissionDenied(format!(
                "Legacy requester session could not be established: {}",
                crate::runtime::crypto_identity::crypto_identity_reason_code(error)
            ))
        })?;

        let preexisting_delegations = self
            .active_grants
            .keys()
            .cloned()
            .collect::<std::collections::HashSet<_>>();

        match self.request_typed_capability(request, resource_manager)? {
            AuthorizationDecision::Allow => self
                .active_grants
                .values()
                .find(|grant| {
                    !grant.revoked
                        && !preexisting_delegations.contains(grant.delegation_uid.as_str())
                        && grant.requester_uid == requester_identity.requester_uid
                        && grant.requester_instance_uid == requester_identity.instance_uid
                        && grant.capability_id == capability_id
                        && grant.operation_id == operation_id
                        && grant.resource_scope == resource_scope
                })
                .map(|grant| grant.delegation_uid.as_str().to_string())
                .ok_or_else(|| {
                    RuntimeError::InvalidConfiguration(
                        "Allowed compatibility request did not produce an exact grant".to_string(),
                    )
                }),
            AuthorizationDecision::RequiresApproval(_) => Err(RuntimeError::PermissionDenied(
                "Legacy capability request requires explicit typed approval".to_string(),
            )),
            AuthorizationDecision::Deny(denial) => Err(RuntimeError::PermissionDenied(format!(
                "Legacy capability request denied: {}",
                authorization_denial_reason_code(denial.reason)
            ))),
        }
    }

    pub fn authorize_legacy_grant_use(
        &mut self,
        delegation_uid: &str,
        requester: &str,
        action: &str,
    ) -> Result<AuthorizedGrantUse, AuthorizationDenial> {
        let identity = self
            .requester_identities
            .service_by_display_name(requester)
            .cloned()
            .ok_or(AuthorizationDenial {
                reason: AuthorizationDenialReason::UnknownIdentity,
            })?;
        let grant = self
            .active_grants
            .get(delegation_uid)
            .cloned()
            .ok_or(AuthorizationDenial {
                reason: AuthorizationDenialReason::UnknownDelegation,
            })?;
        let credential = self
            .requester_sessions
            .get(&identity.instance_uid)
            .map(|(_, credential)| credential.clone())
            .ok_or(AuthorizationDenial {
                reason: AuthorizationDenialReason::CryptographicVerificationFailed,
            })?;
        self.authorize_grant_use(
            &grant.delegation_uid,
            &credential,
            &identity.requester_uid,
            &identity.instance_uid,
            &grant.capability_id,
            grant.operation_id,
            "legacy",
            action,
            0,
        )
    }

    /// Consume one use of an exact scoped grant after revalidating all current
    /// authority inputs. The caller-reported timestamp is retained only for
    /// source compatibility and is never trusted for expiration decisions.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_grant_use(
        &mut self,
        delegation_uid: &DelegationUid,
        credential: &SignedSessionCredential,
        requester_uid: &RequesterUid,
        requester_instance_uid: &RequesterInstanceUid,
        capability_id: &str,
        operation_id: OperationId,
        namespace: &str,
        resource: &str,
        _caller_reported_now: u64,
    ) -> Result<AuthorizedGrantUse, AuthorizationDenial> {
        self.authorize_grant_use_with_effect(
            delegation_uid,
            credential,
            requester_uid,
            requester_instance_uid,
            capability_id,
            operation_id,
            namespace,
            resource,
            &[],
            _caller_reported_now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_grant_use_with_effect(
        &mut self,
        delegation_uid: &DelegationUid,
        credential: &SignedSessionCredential,
        requester_uid: &RequesterUid,
        requester_instance_uid: &RequesterInstanceUid,
        capability_id: &str,
        operation_id: OperationId,
        namespace: &str,
        resource: &str,
        effect_parameters: &[(&str, &[u8])],
        _caller_reported_now: u64,
    ) -> Result<AuthorizedGrantUse, AuthorizationDenial> {
        self.authorize_grant_use_internal(
            delegation_uid,
            credential,
            requester_uid,
            requester_instance_uid,
            capability_id,
            operation_id,
            namespace,
            resource,
            effect_parameters,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn authorize_managed_worker_grant_use_with_effect(
        &mut self,
        delegation_uid: &DelegationUid,
        credential: &SignedSessionCredential,
        requester_uid: &RequesterUid,
        requester_instance_uid: &RequesterInstanceUid,
        capability_id: &str,
        operation_id: OperationId,
        namespace: &str,
        resource: &str,
        effect_parameters: &[(&str, &[u8])],
        process_binding: &ProcessBinding,
        kernel_evidence: &KernelPeerEvidence,
        process_verifier: &dyn ProcessEvidenceVerifier,
        communication_edge: &CommunicationEdgeRequirement,
        _caller_reported_now: u64,
    ) -> Result<AuthorizedGrantUse, AuthorizationDenial> {
        self.authorize_grant_use_internal(
            delegation_uid,
            credential,
            requester_uid,
            requester_instance_uid,
            capability_id,
            operation_id,
            namespace,
            resource,
            effect_parameters,
            Some(ManagedProcessAuthorization {
                binding: process_binding,
                evidence: kernel_evidence,
                verifier: process_verifier,
                communication_edge,
            }),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_grant_use_internal(
        &mut self,
        delegation_uid: &DelegationUid,
        credential: &SignedSessionCredential,
        requester_uid: &RequesterUid,
        requester_instance_uid: &RequesterInstanceUid,
        capability_id: &str,
        operation_id: OperationId,
        namespace: &str,
        resource: &str,
        effect_parameters: &[(&str, &[u8])],
        managed_process: Option<ManagedProcessAuthorization<'_>>,
    ) -> Result<AuthorizedGrantUse, AuthorizationDenial> {
        let key = delegation_uid.as_str();

        let grant = self.active_grants.get(key).ok_or(AuthorizationDenial {
            reason: AuthorizationDenialReason::UnknownDelegation,
        })?;

        let session_binding = self
            .requester_sessions
            .get(requester_instance_uid)
            .map(|(binding, _)| binding)
            .ok_or(AuthorizationDenial {
                reason: AuthorizationDenialReason::CryptographicVerificationFailed,
            })?;
        if let Err(error) = self.identity_broker.verify_requester_credential(
            requester_uid,
            requester_instance_uid,
            session_binding,
            credential,
        ) {
            self.notify_event(&RuntimeEvent::CredentialVerificationRejected {
                credential_uid: Some(credential.credential_uid().as_str().to_string()),
                requester_uid: requester_uid.as_str().to_string(),
                reason_code: crate::runtime::crypto_identity::crypto_identity_reason_code(error)
                    .to_string(),
            });
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::CryptographicVerificationFailed,
            });
        }
        if let Err(error) = self.identity_broker.verify_delegation(
            &canonical_payload_for_grant(grant),
            &grant.effect_binding,
            &grant.canonical_fingerprint,
            &grant.signed_delegation,
        ) {
            self.notify_event(&RuntimeEvent::DelegationVerificationRejected {
                delegation_uid: delegation_uid.as_str().to_string(),
                requester_uid: requester_uid.as_str().to_string(),
                reason_code: crate::runtime::crypto_identity::crypto_identity_reason_code(error)
                    .to_string(),
            });
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::CryptographicVerificationFailed,
            });
        }

        if let Some(managed) = managed_process {
            if managed.binding.requester_uid != *requester_uid
                || managed.binding.requester_instance_uid != *requester_instance_uid
                || managed
                    .verifier
                    .verify_live_peer(managed.binding, managed.evidence)
                    .is_err()
            {
                return Err(AuthorizationDenial {
                    reason: AuthorizationDenialReason::ProcessBindingFailed,
                });
            }

            if let Err(error) = managed
                .binding
                .verify_communication_edge(managed.communication_edge)
            {
                let reason = match error {
                    crate::runtime::containment::ContainmentError::CommunicationEdgeDenied => {
                        AuthorizationDenialReason::CommunicationEdgeDenied
                    }
                    _ => AuthorizationDenialReason::CommunicationBindingFailed,
                };
                return Err(AuthorizationDenial { reason });
            }
        }

        if grant.revoked {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::GrantRevoked,
            });
        }

        if grant.requester_uid != *requester_uid {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::GrantRequesterMismatch,
            });
        }

        if grant.requester_instance_uid != *requester_instance_uid {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::RequesterInstanceMismatch,
            });
        }

        if matches!(self.authority_mode, AuthorityMode::Lockdown) {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::AuthorityLockdown,
            });
        }

        if matches!(
            &self.authority_mode,
            AuthorityMode::Quarantined {
                requester_uid: quarantined
            } if quarantined == requester_uid
        ) {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::RequesterQuarantined,
            });
        }

        let identity = self
            .requester_identities
            .get(requester_uid)
            .ok_or(AuthorizationDenial {
                reason: AuthorizationDenialReason::UnknownIdentity,
            })?;

        if identity.instance_uid != *requester_instance_uid {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::RequesterInstanceMismatch,
            });
        }

        let policy = self
            .requester_policies
            .get(requester_uid)
            .ok_or(AuthorizationDenial {
                reason: AuthorizationDenialReason::PolicyRemoved,
            })?;

        if grant.policy_version != policy.policy_version {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::PolicyChanged,
            });
        }

        if grant.capability_id != capability_id {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::GrantCapabilityMismatch,
            });
        }

        if grant.operation_id != operation_id {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::GrantOperationMismatch,
            });
        }

        if !grant.resource_scope.contains(namespace, resource) {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::GrantOutOfScope,
            });
        }

        let effect_binding = EffectBinding::new(
            operation_id,
            grant.resource_scope.clone(),
            effect_parameters,
        );
        if grant.effect_binding != effect_binding {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::GrantEffectMismatch,
            });
        }

        if self.clock.monotonic_nanos() >= grant.deadline_monotonic {
            self.notify_event(&RuntimeEvent::CapabilityDelegationExpired {
                delegation_uid: grant.delegation_uid.as_str().to_string(),
                requester_uid: grant.requester_uid.as_str().to_string(),
            });
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::GrantExpired,
            });
        }

        if grant.remaining_uses == 0 {
            self.notify_event(&RuntimeEvent::CapabilityDelegationExhausted {
                delegation_uid: grant.delegation_uid.as_str().to_string(),
                requester_uid: grant.requester_uid.as_str().to_string(),
            });
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::GrantExhausted,
            });
        }

        let capability = match self.registry.get(capability_id) {
            Some(capability) if capability.is_enabled() => capability,
            Some(_) => {
                return Err(AuthorizationDenial {
                    reason: AuthorizationDenialReason::DisabledCapability,
                });
            }
            None => {
                return Err(AuthorizationDenial {
                    reason: AuthorizationDenialReason::UnknownCapability,
                });
            }
        };

        if !capability.supports_operation(operation_id) {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::CapabilityOperationMismatch,
            });
        }

        if !policy.permissions.contains_all(capability.permissions()) {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::PolicyNoLongerPermitsCapability,
            });
        }

        let risk =
            self.risk_for_target(operation_id, capability.permissions(), namespace, resource);
        if risk > policy.max_risk {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::PolicyRiskReduced,
            });
        }

        let Some(grant) = self.active_grants.get_mut(key) else {
            return Err(AuthorizationDenial {
                reason: AuthorizationDenialReason::UnknownDelegation,
            });
        };

        grant.remaining_uses -= 1;
        let authorized = AuthorizedGrantUse {
            delegation_uid: grant.delegation_uid.clone(),
            remaining_uses: grant.remaining_uses,
        };
        let consumed_event = RuntimeEvent::CapabilityDelegationConsumed {
            delegation_uid: grant.delegation_uid.as_str().to_string(),
            requester_uid: grant.requester_uid.as_str().to_string(),
            remaining_uses: grant.remaining_uses,
        };
        self.notify_event(&consumed_event);

        Ok(authorized)
    }

    /// Deprecated for authorization decisions: this broad lookup is retained
    /// only for diagnostics and compatibility tests. It does not validate
    /// instance, policy, mode, operation, scope, expiration, uses, or effect.
    /// Consequential operations must call `authorize_grant_use_with_effect`.
    pub fn has_active_grant(&self, requester: &str, capability_id: &str) -> bool {
        self.active_grants.values().any(|g| {
            !g.revoked
                && g.requester_uid.as_str().eq_ignore_ascii_case(requester)
                && g.capability_id.eq_ignore_ascii_case(capability_id)
        })
    }

    /// Diagnostic snapshot only. Possession of a returned record is not
    /// authorization; consequential operations must call `authorize_grant_use`.
    pub fn active_delegations_for_diagnostics(&self) -> Vec<CapabilityGrant> {
        self.active_grants.values().cloned().collect()
    }

    pub fn mint_requester_session_credential(
        &mut self,
        requester_uid: &RequesterUid,
        requester_instance_uid: &RequesterInstanceUid,
        ttl_seconds: u32,
    ) -> Result<SignedSessionCredential, crate::runtime::crypto_identity::CryptoIdentityError> {
        let identity = self.requester_identities.get(requester_uid).ok_or(
            crate::runtime::crypto_identity::CryptoIdentityError::CredentialRequesterMismatch,
        )?;
        if &identity.instance_uid != requester_instance_uid {
            return Err(
                crate::runtime::crypto_identity::CryptoIdentityError::CredentialInstanceMismatch,
            );
        }
        let session = self.identity_broker.establish_requester_session(
            requester_uid,
            requester_instance_uid,
            ttl_seconds,
        )?;
        self.requester_sessions.insert(
            requester_instance_uid.clone(),
            (session.session_binding_uid, session.credential.clone()),
        );
        self.notify_event(&RuntimeEvent::CredentialIssued {
            credential_uid: session.credential.credential_uid().as_str().to_string(),
            requester_uid: requester_uid.as_str().to_string(),
            key_id: session.credential.key_id().as_str().to_string(),
        });
        Ok(session.credential)
    }

    pub fn revoke_requester_credential(&mut self, credential_uid: &CredentialUid) -> bool {
        let requester_uid = self
            .requester_sessions
            .values()
            .find_map(|(_, credential)| {
                (credential.credential_uid() == credential_uid)
                    .then(|| credential.requester_uid().clone())
            });
        let Some(requester_uid) = requester_uid else {
            return false;
        };
        if !self.identity_broker.revoke_credential(credential_uid) {
            return false;
        }
        self.notify_event(&RuntimeEvent::CredentialRevoked {
            credential_uid: credential_uid.as_str().to_string(),
            requester_uid: requester_uid.as_str().to_string(),
        });
        true
    }

    pub fn rotate_signing_key(
        &mut self,
    ) -> Result<(), crate::runtime::crypto_identity::CryptoIdentityError> {
        let trust_domain_id = self
            .identity_broker
            .public_trust_bundle()
            .trust_domain_id
            .as_str()
            .to_string();
        let rotation = self.identity_broker.rotate_signing_key()?;
        self.notify_event(&RuntimeEvent::SigningKeyRotated {
            trust_domain_id,
            previous_key_id: rotation.previous_key_id.as_str().to_string(),
            current_key_id: rotation.current_key_id.as_str().to_string(),
        });
        Ok(())
    }

    pub fn revoke_signing_key(
        &mut self,
        key_id: &crate::runtime::crypto_identity::KeyId,
    ) -> Result<(), crate::runtime::crypto_identity::CryptoIdentityError> {
        let trust_domain_id = self
            .identity_broker
            .public_trust_bundle()
            .trust_domain_id
            .as_str()
            .to_string();
        self.identity_broker.revoke_signing_key(key_id)?;
        self.notify_event(&RuntimeEvent::SigningKeyRevoked {
            trust_domain_id,
            key_id: key_id.as_str().to_string(),
        });
        self.requester_sessions
            .retain(|_, (_, cred)| cred.key_id() != key_id);
        Ok(())
    }

    pub fn verify_grant_provenance_for_diagnostics(
        &self,
        grant: &CapabilityGrant,
    ) -> Result<(), crate::runtime::crypto_identity::CryptoIdentityError> {
        let payload = canonical_payload_for_grant(grant);
        self.identity_broker
            .verify_delegation(
                &payload,
                &grant.effect_binding,
                &grant.canonical_fingerprint,
                &grant.signed_delegation,
            )
            .map(|_| ())
    }

    fn risk_for_scope(
        &self,
        operation_id: OperationId,
        permissions: &PermissionSet,
        scope: &ResourceScope,
    ) -> RiskTier {
        let (namespace, target) = match scope {
            ResourceScope::Exact { namespace, value } => (namespace, value),
            ResourceScope::Prefix { namespace, prefix } => (namespace, prefix),
        };
        self.risk_for_target(operation_id, permissions, namespace, target)
    }

    fn risk_for_target(
        &self,
        operation_id: OperationId,
        permissions: &PermissionSet,
        namespace: &str,
        target: &str,
    ) -> RiskTier {
        let base = derive_risk(operation_id, permissions);
        let path = Path::new(target);
        if !path.is_absolute() {
            return if matches!(namespace, "filesystem" | "path") {
                RiskTier::Administrative
            } else {
                base
            };
        }
        self.persistence_classifier
            .escalate_risk(path, base)
            .map(|(risk, _)| risk)
            .unwrap_or(RiskTier::Administrative)
    }

    /// Enter BEAR authority lockdown.
    ///
    /// Lockdown revokes all existing grants, invalidates every pending
    /// approval, and causes subsequent authorization evaluation to fail
    /// closed. This authority transition deliberately performs no OS-level
    /// shutdown or containment operation.
    pub fn enter_lockdown(&mut self) {
        if matches!(self.authority_mode, AuthorityMode::Lockdown) {
            return;
        }

        self.revoke_all_with_reason("authority_lockdown");
        self.pending_approvals.clear();
        self.authority_mode = AuthorityMode::Lockdown;
        self.notify_event(&RuntimeEvent::AuthorityLockdownEntered);
    }

    /// Quarantine one requester at the BEAR authority boundary.
    ///
    /// Existing grants are revoked, pending approvals for the requester are
    /// invalidated, and future authorization requests from that requester are
    /// denied while unrelated requesters retain their existing authority.
    pub fn quarantine_requester(&mut self, requester_uid: &RequesterUid) {
        self.revoke_all_for_requester_with_reason(requester_uid, "requester_quarantined");

        self.pending_approvals
            .retain(|pending| pending.requester_uid != *requester_uid);

        self.authority_mode = AuthorityMode::Quarantined {
            requester_uid: requester_uid.clone(),
        };
        self.notify_event(&RuntimeEvent::RequesterQuarantined {
            requester_uid: requester_uid.as_str().to_string(),
        });
    }

    /// Current authority mode (Normal, Reduced, Quarantined, Lockdown).
    pub fn authority_mode(&self) -> &AuthorityMode {
        &self.authority_mode
    }

    /// Check if runtime is in authority lockdown.
    pub fn is_lockdown(&self) -> bool {
        matches!(self.authority_mode, AuthorityMode::Lockdown)
    }

    /// Check if a specific requester is quarantined.
    pub fn is_requester_quarantined(&self, requester_uid: &RequesterUid) -> bool {
        matches!(&self.authority_mode, AuthorityMode::Quarantined { requester_uid: q } if q == requester_uid)
    }

    /// Revoke a specific capability grant while retaining a tombstone so
    /// later authorization can distinguish revoked authority from an unknown UID.
    pub fn revoke_grant(&mut self, grant_id: &str) -> Result<(), RuntimeError> {
        let grant = self.active_grants.get_mut(grant_id).ok_or_else(|| {
            RuntimeError::InvalidConfiguration(format!("Grant '{}' not found", grant_id))
        })?;

        if grant.revoked {
            return Ok(());
        }

        grant.revoked = true;

        let requester = grant.requester_uid.as_str().to_string();
        let capability_id = grant.capability_id.clone();

        self.notify_event(&RuntimeEvent::CapabilityRevoked {
            grant_id: grant_id.to_string(),
            requester: requester.clone(),
            capability_id,
        });
        self.notify_event(&RuntimeEvent::CapabilityDelegationRevoked {
            delegation_uid: grant_id.to_string(),
            requester_uid: requester,
            reason_code: "explicit_revocation".to_string(),
        });

        Ok(())
    }

    /// Revoke all grants issued to an exact requester UID while retaining
    /// revocation tombstones for exact per-use denial semantics.
    pub fn revoke_all_for_requester(&mut self, requester_uid: &RequesterUid) {
        self.revoke_all_for_requester_with_reason(requester_uid, "requester_revocation");
    }

    fn revoke_all_for_requester_with_reason(
        &mut self,
        requester_uid: &RequesterUid,
        reason_code: &str,
    ) {
        let revoked: Vec<(String, String, String)> = self
            .active_grants
            .iter_mut()
            .filter(|(_, grant)| !grant.revoked && grant.requester_uid == *requester_uid)
            .map(|(grant_id, grant)| {
                grant.revoked = true;
                (
                    grant_id.clone(),
                    grant.requester_uid.as_str().to_string(),
                    grant.capability_id.clone(),
                )
            })
            .collect();

        for (grant_id, requester, capability_id) in revoked {
            self.notify_event(&RuntimeEvent::CapabilityRevoked {
                grant_id: grant_id.clone(),
                requester: requester.clone(),
                capability_id,
            });
            self.notify_event(&RuntimeEvent::CapabilityDelegationRevoked {
                delegation_uid: grant_id,
                requester_uid: requester,
                reason_code: reason_code.to_string(),
            });
        }
    }

    fn revoke_grants_for_requesters(
        &mut self,
        requester_uids: &std::collections::HashSet<RequesterUid>,
    ) {
        let revoked: Vec<(String, String, String)> = self
            .active_grants
            .iter_mut()
            .filter(|(_, grant)| !grant.revoked && requester_uids.contains(&grant.requester_uid))
            .map(|(grant_id, grant)| {
                grant.revoked = true;
                (
                    grant_id.clone(),
                    grant.requester_uid.as_str().to_string(),
                    grant.capability_id.clone(),
                )
            })
            .collect();

        for (grant_id, requester, capability_id) in revoked {
            self.notify_event(&RuntimeEvent::CapabilityRevoked {
                grant_id: grant_id.clone(),
                requester: requester.clone(),
                capability_id,
            });
            self.notify_event(&RuntimeEvent::CapabilityDelegationRevoked {
                delegation_uid: grant_id,
                requester_uid: requester,
                reason_code: "policy_changed".to_string(),
            });
        }
    }

    /// Revoke all grants while retaining tombstones. Repeated calls are
    /// idempotent and do not emit duplicate revocation events.
    pub fn revoke_all(&mut self) {
        self.revoke_all_with_reason("bulk_revocation");
    }

    fn revoke_all_with_reason(&mut self, reason_code: &str) {
        let revoked: Vec<(String, String, String)> = self
            .active_grants
            .iter_mut()
            .filter(|(_, grant)| !grant.revoked)
            .map(|(grant_id, grant)| {
                grant.revoked = true;
                (
                    grant_id.clone(),
                    grant.requester_uid.as_str().to_string(),
                    grant.capability_id.clone(),
                )
            })
            .collect();

        for (grant_id, requester, capability_id) in revoked {
            self.notify_event(&RuntimeEvent::CapabilityRevoked {
                grant_id: grant_id.clone(),
                requester: requester.clone(),
                capability_id,
            });
            self.notify_event(&RuntimeEvent::CapabilityDelegationRevoked {
                delegation_uid: grant_id,
                requester_uid: requester,
                reason_code: reason_code.to_string(),
            });
        }
    }

    /// Count of ephemeral approvals awaiting explicit authorization.
    pub fn pending_approvals_count(&self) -> usize {
        self.pending_approvals.len()
    }

    /// Count only currently usable, non-revoked grant records.
    pub fn active_grants_count(&self) -> usize {
        self.active_grants
            .values()
            .filter(|grant| !grant.revoked)
            .count()
    }
}

fn canonical_payload_for_grant(grant: &CapabilityGrant) -> CanonicalGrantPayload {
    CanonicalGrantPayload {
        delegation_uid: grant.delegation_uid.as_str().to_string(),
        authority_uid: grant.authority_uid.as_str().to_string(),
        requester_uid: grant.requester_uid.clone(),
        requester_instance_uid: grant.requester_instance_uid.clone(),
        parent_delegation_uid: grant
            .parent_delegation_uid
            .as_ref()
            .map(|uid| uid.as_str().to_string()),
        capability_id: grant.capability_id.clone(),
        operation_id: grant.operation_id,
        resource_scope: grant.resource_scope.clone(),
        policy_version: grant.policy_version,
        granted_at: grant.granted_at,
        expires_at: grant.expires_at,
        issued_at_monotonic: grant.issued_at_monotonic,
        deadline_monotonic: grant.deadline_monotonic,
        max_uses: grant.max_uses,
    }
}

const fn requester_kind_code(kind: RequesterKind) -> &'static str {
    match kind {
        RequesterKind::Service => "service",
        RequesterKind::Worker => "worker",
        RequesterKind::Task => "task",
    }
}

const fn requester_identity_error_code(error: RequesterIdentityError) -> &'static str {
    match error {
        RequesterIdentityError::DuplicateRequesterUid => "duplicate_requester_uid",
        RequesterIdentityError::ParentNotFound => "parent_not_found",
        RequesterIdentityError::WorkerRequiresServiceParent => "worker_requires_service_parent",
        RequesterIdentityError::TaskRequiresWorkerParent => "task_requires_worker_parent",
        RequesterIdentityError::EmptyDisplayName => "empty_display_name",
        RequesterIdentityError::DisplayNameContainsControl => "display_name_contains_control",
        RequesterIdentityError::DisplayNameTooLong => "display_name_too_long",
    }
}

const fn requester_registration_error_code(error: RequesterRegistrationError) -> &'static str {
    match error {
        RequesterRegistrationError::Identity(error) => requester_identity_error_code(error),
        RequesterRegistrationError::AuthorityLockdown => "authority_lockdown",
    }
}

const fn requester_policy_error_code(error: RequesterPolicyError) -> &'static str {
    match error {
        RequesterPolicyError::UnknownIdentity => "unknown_identity",
        RequesterPolicyError::ParentPolicyMissing => "parent_policy_missing",
        RequesterPolicyError::PermissionEscalation => "permission_escalation",
        RequesterPolicyError::RiskEscalation => "risk_escalation",
        RequesterPolicyError::AutoAuthorizationEscalation => "auto_authorization_escalation",
        RequesterPolicyError::ChildCreationForbidden => "child_creation_forbidden",
        RequesterPolicyError::InvalidPolicyVersion => "invalid_policy_version",
        RequesterPolicyError::NonMonotonicPolicyVersion => "non_monotonic_policy_version",
    }
}

const fn authorization_denial_reason_code(reason: AuthorizationDenialReason) -> &'static str {
    match reason {
        AuthorizationDenialReason::UnknownIdentity => "unknown_identity",
        AuthorizationDenialReason::RequesterInstanceMismatch => "requester_instance_mismatch",
        AuthorizationDenialReason::MissingPolicy => "missing_policy",
        AuthorizationDenialReason::UnknownCapability => "unknown_capability",
        AuthorizationDenialReason::DisabledCapability => "disabled_capability",
        AuthorizationDenialReason::CapabilityPermissionsNotGranted => {
            "capability_permissions_not_granted"
        }
        AuthorizationDenialReason::RiskExceedsPolicy => "risk_exceeds_policy",
        AuthorizationDenialReason::RequesterQuarantined => "requester_quarantined",
        AuthorizationDenialReason::AuthorityLockdown => "authority_lockdown",
        AuthorizationDenialReason::UnknownDelegation => "unknown_delegation",
        AuthorizationDenialReason::GrantRequesterMismatch => "grant_requester_mismatch",
        AuthorizationDenialReason::GrantCapabilityMismatch => "grant_capability_mismatch",
        AuthorizationDenialReason::GrantOperationMismatch => "grant_operation_mismatch",
        AuthorizationDenialReason::GrantEffectMismatch => "grant_effect_mismatch",
        AuthorizationDenialReason::CapabilityOperationMismatch => "capability_operation_mismatch",
        AuthorizationDenialReason::GrantOutOfScope => "grant_out_of_scope",
        AuthorizationDenialReason::GrantExpired => "grant_expired",
        AuthorizationDenialReason::GrantExhausted => "grant_exhausted",
        AuthorizationDenialReason::GrantRevoked => "grant_revoked",
        AuthorizationDenialReason::PolicyChanged => "policy_changed",
        AuthorizationDenialReason::PolicyRemoved => "policy_removed",
        AuthorizationDenialReason::PolicyNoLongerPermitsCapability => {
            "policy_no_longer_permits_capability"
        }
        AuthorizationDenialReason::PolicyRiskReduced => "policy_risk_reduced",
        AuthorizationDenialReason::CryptographicVerificationFailed => {
            "cryptographic_verification_failed"
        }
        AuthorizationDenialReason::ProcessBindingFailed => "process_binding_failed",
        AuthorizationDenialReason::CommunicationBindingFailed => "communication_binding_failed",
        AuthorizationDenialReason::CommunicationEdgeDenied => "communication_edge_denied",
    }
}
