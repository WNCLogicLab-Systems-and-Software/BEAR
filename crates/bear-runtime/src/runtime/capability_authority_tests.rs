use crate::runtime::authorization::{
    ApprovalUid, AuthorityMode, AuthorizationDecision, AuthorizationDenial,
    AuthorizationDenialReason, derive_risk, evaluate_authorization,
};
use crate::runtime::capability::Capability;
use crate::runtime::capability_manager::{CapabilityManager, CapabilityRequest};
use crate::runtime::clock::FakeClock;
use crate::runtime::communication::{
    CommunicationEdgeKind, CommunicationEdgeRequirement, CommunicationEndpointClass,
    WorkerCommunicationPlan,
};
use crate::runtime::containment::{CapsuleUid, ProcessBindingUid};
use crate::runtime::event_bus::EventBus;
use crate::runtime::grant_scope::{
    CanonicalGrantPayload, EffectBinding, GrantLimits, GrantScopeError, ResourceScope,
};
use crate::runtime::identity_attestation_broker::IdentityAttestationBroker;
use crate::runtime::operation_registry::OperationId;
use crate::runtime::permission::{Permission, PermissionSet};
use crate::runtime::persistence_surface::PersistenceSurfaceClassifier;
use crate::runtime::process_binding::{
    KernelPeerEvidence, LinuxProcessEvidenceVerifier, ProcessBinding,
};
use crate::runtime::requester_identity::{
    RequesterIdentity, RequesterIdentityRegistry, RequesterKind,
};
use crate::runtime::requester_policy::{
    RequesterPolicy, RequesterPolicyError, RequesterPolicyRegistry, RiskTier,
};
use crate::runtime::resource_manager::ResourceManager;
use crate::runtime::signing_key_provider::UnavailableSigningKeyProvider;
use std::path::PathBuf;
use std::sync::Arc;

fn mint_test_credential(
    manager: &mut CapabilityManager,
    identity: &RequesterIdentity,
) -> crate::runtime::identity_attestation_broker::SignedSessionCredential {
    manager
        .mint_requester_session_credential(&identity.requester_uid, &identity.instance_uid, 300)
        .unwrap()
}

#[test]
fn cryptographic_grant_use_rejects_forgery_without_consuming_pending_authority() {
    let mut manager = CapabilityManager::new();
    let resources = ResourceManager::new();
    let requester = manager
        .register_service_requester("approval-invariant")
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    manager.register_capability(
        Capability::new(
            "workspace.write",
            "Workspace Write",
            "Mutate workspace state",
            "WorkspaceService",
            PermissionSet::from_slice(&[Permission::Write]),
            vec![],
        )
        .with_allowed_operations(&[OperationId::ProjectSet]),
    );
    let pending = match manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: requester.requester_uid.clone(),
                requester_instance_uid: requester.instance_uid.clone(),
                capability_id: "workspace.write".to_string(),
                operation_id: OperationId::ProjectSet,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:bear".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 2,
                },
            },
            &resources,
        )
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval, got {other:?}"),
    };

    let mut mutations = Vec::new();
    let mut changed = pending.clone();
    changed.approval_uid = ApprovalUid::from_raw("approval-forged");
    mutations.push(changed);
    let mut changed = pending.clone();
    changed.requester_uid =
        crate::runtime::requester_identity::RequesterUid::from_raw("bear-requester-forged");
    mutations.push(changed);
    let mut changed = pending.clone();
    changed.capability_id = "workspace.read".to_string();
    mutations.push(changed);
    let mut changed = pending.clone();
    changed.operation_id = OperationId::ProjectClear;
    mutations.push(changed);
    let mut changed = pending.clone();
    changed.resource_scope =
        ResourceScope::exact("workspace".to_string(), "project:other".to_string()).unwrap();
    mutations.push(changed);
    let mut changed = pending.clone();
    changed.limits.ttl_seconds += 1;
    mutations.push(changed);
    let mut changed = pending.clone();
    changed.limits.max_uses += 1;
    mutations.push(changed);
    let mut changed = pending.clone();
    changed.policy_version += 1;
    mutations.push(changed);

    for mutation in mutations {
        assert!(manager.approve_pending_capability(&mutation, 0).is_err());
        assert_eq!(manager.pending_approvals_count(), 1);
        assert_eq!(manager.active_grants_count(), 0);
    }

    let grant = manager
        .approve_pending_capability(&pending, 0)
        .expect("only the exact manager-owned approval may mint authority");
    manager
        .verify_grant_provenance_for_diagnostics(&grant)
        .unwrap();
    let credential = manager
        .mint_requester_session_credential(&grant.requester_uid, &grant.requester_instance_uid, 60)
        .unwrap();
    let forged = credential.with_one_signature_bit_flipped_for_test();
    let before = grant.remaining_uses;
    let denial = manager
        .authorize_grant_use_with_effect(
            &grant.delegation_uid,
            &forged,
            &grant.requester_uid,
            &grant.requester_instance_uid,
            &grant.capability_id,
            grant.operation_id,
            "workspace",
            "project:bear",
            &[],
            0,
        )
        .unwrap_err();
    assert_eq!(
        denial.reason,
        AuthorizationDenialReason::CryptographicVerificationFailed
    );
    assert_eq!(
        manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );

    assert!(manager.revoke_requester_credential(credential.credential_uid()));
    assert!(!manager.revoke_requester_credential(credential.credential_uid()));
    assert_eq!(
        manager
            .authorize_grant_use_with_effect(
                &grant.delegation_uid,
                &credential,
                &grant.requester_uid,
                &grant.requester_instance_uid,
                &grant.capability_id,
                grant.operation_id,
                "workspace",
                "project:bear",
                &[],
                0,
            )
            .unwrap_err()
            .reason,
        AuthorizationDenialReason::CryptographicVerificationFailed
    );
    assert_eq!(
        manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );

    let signed_key = grant.signed_delegation.key_id.clone();
    manager.rotate_signing_key().unwrap();
    let replacement_credential = manager
        .mint_requester_session_credential(&grant.requester_uid, &grant.requester_instance_uid, 60)
        .unwrap();
    manager.revoke_signing_key(&signed_key).unwrap();
    assert_eq!(
        manager
            .authorize_grant_use_with_effect(
                &grant.delegation_uid,
                &replacement_credential,
                &grant.requester_uid,
                &grant.requester_instance_uid,
                &grant.capability_id,
                grant.operation_id,
                "workspace",
                "project:bear",
                &[],
                0,
            )
            .unwrap_err()
            .reason,
        AuthorizationDenialReason::CryptographicVerificationFailed
    );
    assert_eq!(
        manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );
    assert_eq!(manager.pending_approvals_count(), 0);
    assert_eq!(manager.active_grants_count(), 1);
}

#[test]
fn signed_grant_issuance_failure_keeps_pending_approval_and_creates_no_grant() {
    let clock = Arc::new(FakeClock::new(100, 1_800_000_000));
    let broker =
        IdentityAttestationBroker::new(Box::new(UnavailableSigningKeyProvider), clock.clone())
            .unwrap();
    let mut manager = CapabilityManager::with_identity_broker(
        clock,
        PersistenceSurfaceClassifier::new(PathBuf::from("/home/test")),
        broker,
    );
    let requester = manager
        .register_service_requester("signing-failure")
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    manager.register_capability(
        Capability::new(
            "signing.failure.write",
            "Signing Failure",
            "Test signing failure",
            "TestService",
            PermissionSet::from_slice(&[Permission::Write]),
            vec![],
        )
        .with_allowed_operations(&[OperationId::ProjectSet]),
    );
    let pending = match manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: requester.requester_uid,
                requester_instance_uid: requester.instance_uid,
                capability_id: "signing.failure.write".to_string(),
                operation_id: OperationId::ProjectSet,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:signing".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &ResourceManager::new(),
        )
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval, got {other:?}"),
    };
    assert!(manager.approve_pending_capability(&pending, 0).is_err());
    assert_eq!(manager.active_grants_count(), 0);
    assert_eq!(manager.pending_approvals_count(), 1);
}

#[test]
fn capability_manager_emits_authority_lifecycle_events_without_sensitive_scope_data() {
    let clock = Arc::new(FakeClock::new(100, 1_800_000_000));
    let bus = Arc::new(EventBus::new());
    let mut manager = CapabilityManager::with_clock(clock.clone());
    manager.set_event_bus(bus.clone());
    let resources = ResourceManager::new();

    let requester = manager
        .register_service_requester("private display name")
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    let rejected_policy = manager.register_requester_policy(RequesterPolicy {
        requester_uid: requester.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Write]),
        max_risk: RiskTier::Elevated,
        auto_authorize_low_risk: false,
        can_create_children: false,
        policy_version: 1,
    });
    assert_eq!(
        rejected_policy.unwrap_err(),
        RequesterPolicyError::NonMonotonicPolicyVersion
    );

    manager.register_capability(
        Capability::new(
            "workspace.write",
            "Workspace Write",
            "Mutate workspace state",
            "WorkspaceService",
            PermissionSet::from_slice(&[Permission::Write]),
            vec![],
        )
        .with_allowed_operations(&[OperationId::ProjectSet]),
    );
    let scope_secret = "/home/test-user/Projects/private/plan.md";
    let request = CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "workspace.write".to_string(),
        operation_id: OperationId::ProjectSet,
        resource_scope: ResourceScope::exact("filesystem".to_string(), scope_secret.to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };
    let pending = match manager
        .request_typed_capability_with_effect(
            request,
            &[("content", b"top-secret-effect-payload")],
            &resources,
        )
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval, got {other:?}"),
    };
    let grant = manager.approve_pending_capability(&pending, 0).unwrap();
    let credential = mint_test_credential(&mut manager, &requester);
    assert!(
        manager.approve_pending_capability(&pending, 0).is_err(),
        "approval replay must be rejected and journaled"
    );
    manager
        .authorize_grant_use_with_effect(
            &grant.delegation_uid,
            &credential,
            &requester.requester_uid,
            &requester.instance_uid,
            "workspace.write",
            OperationId::ProjectSet,
            "filesystem",
            scope_secret,
            &[("content", b"top-secret-effect-payload")],
            0,
        )
        .unwrap();
    assert_eq!(
        manager
            .authorize_grant_use_with_effect(
                &grant.delegation_uid,
                &credential,
                &requester.requester_uid,
                &requester.instance_uid,
                "workspace.write",
                OperationId::ProjectSet,
                "filesystem",
                scope_secret,
                &[("content", b"top-secret-effect-payload")],
                0,
            )
            .unwrap_err()
            .reason,
        AuthorizationDenialReason::GrantExhausted
    );

    let expiring_request = CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "workspace.write".to_string(),
        operation_id: OperationId::ProjectSet,
        resource_scope: ResourceScope::exact("workspace".to_string(), "project:bear".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 1,
            max_uses: 1,
        },
    };
    let expiring = match manager
        .request_typed_capability(expiring_request, &resources)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval, got {other:?}"),
    };
    let expiring_grant = manager.approve_pending_capability(&expiring, 0).unwrap();
    clock.advance_monotonic_only(1);
    assert_eq!(
        manager
            .authorize_grant_use(
                &expiring_grant.delegation_uid,
                &credential,
                &requester.requester_uid,
                &requester.instance_uid,
                "workspace.write",
                OperationId::ProjectSet,
                "workspace",
                "project:bear",
                0,
            )
            .unwrap_err()
            .reason,
        AuthorizationDenialReason::GrantExpired
    );

    let reader = manager
        .register_service_requester("private reader")
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: reader.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: true,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    manager.register_capability(
        Capability::new(
            "workspace.read",
            "Workspace Read",
            "Read workspace state",
            "WorkspaceService",
            PermissionSet::from_slice(&[Permission::Read]),
            vec![],
        )
        .with_allowed_operations(&[OperationId::ProjectShow]),
    );
    let allowed = manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: reader.requester_uid.clone(),
                requester_instance_uid: reader.instance_uid.clone(),
                capability_id: "workspace.read".to_string(),
                operation_id: OperationId::ProjectShow,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:bear".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &resources,
        )
        .unwrap();
    assert_eq!(allowed, AuthorizationDecision::Allow);
    let denied = manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: reader.requester_uid.clone(),
                requester_instance_uid: reader.instance_uid.clone(),
                capability_id: "unknown.read".to_string(),
                operation_id: OperationId::ProjectShow,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:bear".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &resources,
        )
        .unwrap();
    assert_eq!(
        denied,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::UnknownCapability,
        })
    );
    manager.quarantine_requester(&requester.requester_uid);
    manager.enter_lockdown();
    assert!(
        manager
            .register_worker_requester(&requester.requester_uid, "blocked worker")
            .is_err()
    );

    let joined = bus.recent_summaries(64).join("\n");
    for expected in [
        "Requester registered:",
        "Requester policy registered:",
        "Requester policy rejected:",
        "Capability authorization requires approval:",
        "Capability authorization allowed:",
        "Capability authorization denied:",
        "Capability approval accepted:",
        "Capability approval rejected:",
        "Capability delegation issued:",
        "Capability delegation consumed:",
        "Capability delegation exhausted:",
        "Capability delegation expired:",
        "Requester quarantined:",
        "Authority lockdown entered",
        "Requester registration rejected:",
    ] {
        assert!(joined.contains(expected), "missing {expected} in {joined}");
    }
    for secret in [
        "private display name",
        "blocked worker",
        scope_secret,
        "top-secret-effect-payload",
    ] {
        assert!(
            !joined.contains(secret),
            "journal leaked {secret}: {joined}"
        );
    }
}

#[test]
fn effect_binding_is_canonical_and_changes_with_operation_target_scope_or_arguments() {
    let scope = ResourceScope::exact("workspace".to_string(), "project:bear".to_string()).unwrap();
    let reordered_a = EffectBinding::new(
        OperationId::ProjectSet,
        scope.clone(),
        &[("mode", b"safe"), ("target", b"src/lib.rs")],
    );
    let reordered_b = EffectBinding::new(
        OperationId::ProjectSet,
        scope.clone(),
        &[("target", b"src/lib.rs"), ("mode", b"safe")],
    );
    assert_eq!(reordered_a, reordered_b);
    assert_eq!(
        reordered_a.binding_fingerprint(),
        reordered_b.binding_fingerprint()
    );

    let argument_change = EffectBinding::new(
        OperationId::ProjectSet,
        scope.clone(),
        &[("mode", b"force"), ("target", b"src/lib.rs")],
    );
    let target_change = EffectBinding::new(
        OperationId::ProjectSet,
        scope.clone(),
        &[("mode", b"safe"), ("target", b"src/main.rs")],
    );
    let operation_change = EffectBinding::new(
        OperationId::CapabilityShow,
        scope.clone(),
        &[("mode", b"safe"), ("target", b"src/lib.rs")],
    );
    let scope_change = EffectBinding::new(
        OperationId::ProjectSet,
        ResourceScope::exact("workspace".to_string(), "project:other".to_string()).unwrap(),
        &[("mode", b"safe"), ("target", b"src/lib.rs")],
    );
    for changed in [
        argument_change,
        target_change,
        operation_change,
        scope_change,
    ] {
        assert_ne!(
            reordered_a.binding_fingerprint(),
            changed.binding_fingerprint()
        );
    }
}

#[test]
fn approval_for_effect_a_cannot_authorize_effect_b() {
    let mut manager = CapabilityManager::new();
    let resource_manager = ResourceManager::new();
    let requester = manager
        .register_service_requester("effect-bound-service")
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    manager.register_capability(Capability::new(
        "workspace.write",
        "Workspace Write",
        "Mutate workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));
    let request = CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "workspace.write".to_string(),
        operation_id: OperationId::ProjectSet,
        resource_scope: ResourceScope::exact("workspace".to_string(), "project:bear".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };
    let effect_a = [("content", b"approved".as_slice())];
    let pending = match manager
        .request_typed_capability_with_effect(request, &effect_a, &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };
    let grant = manager.approve_pending_capability(&pending, 0).unwrap();
    let credential = mint_test_credential(&mut manager, &requester);
    assert!(pending.matches_request_with_effect(
        &requester.requester_uid,
        &requester.instance_uid,
        "workspace.write",
        OperationId::ProjectSet,
        &pending.resource_scope,
        &effect_a,
        pending.limits,
        pending.risk,
        pending.policy_version,
    ));

    let denied = manager.authorize_grant_use_with_effect(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &requester.instance_uid,
        "workspace.write",
        OperationId::ProjectSet,
        "workspace",
        "project:bear",
        &[("content", b"changed")],
        0,
    );
    assert_eq!(
        denied.unwrap_err().reason,
        AuthorizationDenialReason::GrantEffectMismatch
    );

    assert!(
        manager
            .authorize_grant_use_with_effect(
                &grant.delegation_uid,
                &credential,
                &requester.requester_uid,
                &requester.instance_uid,
                "workspace.write",
                OperationId::ProjectSet,
                "workspace",
                "project:bear",
                &effect_a,
                0,
            )
            .is_ok(),
        "a failed effect mismatch must consume zero grant uses"
    );
}

#[test]
fn capability_operation_pair_must_match_effect_class() {
    let mut manager = CapabilityManager::new();
    let resources = ResourceManager::new();
    let requester = manager.register_service_requester("pair-check").unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Administrative,
            auto_authorize_low_risk: true,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    manager.register_capability(Capability::new(
        "workspace.write",
        "Workspace Write",
        "Mutate workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let decision = manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: requester.requester_uid,
                requester_instance_uid: requester.instance_uid,
                capability_id: "workspace.write".to_string(),
                operation_id: OperationId::CapabilityShow,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:bear".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &resources,
        )
        .unwrap();
    assert_eq!(
        decision,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::CapabilityOperationMismatch,
        })
    );
}

#[test]
fn persistence_target_escalation_is_part_of_authorization_risk() {
    let clock = Arc::new(FakeClock::new(0, 1_800_000_000));
    let classifier = PersistenceSurfaceClassifier::new(PathBuf::from("/home/user"));
    let mut manager = CapabilityManager::with_clock_and_persistence_classifier(clock, classifier);
    let resources = ResourceManager::new();
    let requester = manager
        .register_service_requester("persistence-check")
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::High,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    manager.register_capability(Capability::new(
        "filesystem.write",
        "Filesystem Write",
        "Write one resolved target",
        "FilesystemService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let request_for = |target: &str| CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "filesystem.write".to_string(),
        operation_id: OperationId::ProjectSet,
        resource_scope: ResourceScope::exact("filesystem".to_string(), target.to_string()).unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    assert!(matches!(
        manager
            .request_typed_capability(request_for("/home/user/project/src/lib.rs"), &resources)
            .unwrap(),
        AuthorizationDecision::RequiresApproval(_)
    ));
    assert_eq!(
        manager
            .request_typed_capability(request_for("/home/user/.bashrc"), &resources)
            .unwrap(),
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::RiskExceedsPolicy,
        })
    );
    assert_eq!(
        manager
            .request_typed_capability(request_for("relative/.bashrc"), &resources)
            .unwrap(),
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::RiskExceedsPolicy,
        }),
        "filesystem targets must be trusted absolute resolved identities"
    );
}

#[test]
fn monotonic_authority_expiry_ignores_wall_clock_and_denies_at_deadline() {
    let clock = Arc::new(FakeClock::new(500, 1_800_000_000));
    let mut manager = CapabilityManager::with_clock(clock.clone());
    let resource_manager = ResourceManager::new();
    let requester = manager
        .register_service_requester("monotonic-expiry-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    manager.register_capability(Capability::new(
        "workspace.write",
        "Workspace Write",
        "Mutate workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let pending = match manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: requester.requester_uid.clone(),
                requester_instance_uid: requester.instance_uid.clone(),
                capability_id: "workspace.write".to_string(),
                operation_id: OperationId::ProjectSet,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:bear".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 3,
                },
            },
            &resource_manager,
        )
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };
    let grant = manager
        .approve_pending_capability(&pending, u64::MAX)
        .unwrap();
    let credential = mint_test_credential(&mut manager, &requester);

    clock.set_wall_time(9_000_000_000);
    clock.advance_monotonic_only(59);
    assert!(
        manager
            .authorize_grant_use(
                &grant.delegation_uid,
                &credential,
                &requester.requester_uid,
                &requester.instance_uid,
                "workspace.write",
                OperationId::ProjectSet,
                "workspace",
                "project:bear",
                u64::MAX,
            )
            .is_ok(),
        "wall-clock movement must not expire or extend authority before the monotonic deadline"
    );

    clock.set_wall_time(1);
    clock.advance_monotonic_only(1);
    assert_eq!(
        manager
            .authorize_grant_use(
                &grant.delegation_uid,
                &credential,
                &requester.requester_uid,
                &requester.instance_uid,
                "workspace.write",
                OperationId::ProjectSet,
                "workspace",
                "project:bear",
                0,
            )
            .unwrap_err()
            .reason,
        AuthorizationDenialReason::GrantExpired,
        "authority must be invalid exactly at the monotonic deadline"
    );
}

#[test]
fn requester_identity_service_worker_task_lineage_is_explicit() {
    let mut registry = RequesterIdentityRegistry::new();

    let service = registry.register_service("AISystemService").unwrap();
    let worker = registry
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();
    let task = registry
        .register_task(&worker.requester_uid, "task-001")
        .unwrap();

    assert_eq!(service.kind, RequesterKind::Service);
    assert_eq!(service.parent_requester_uid, None);

    assert_eq!(worker.kind, RequesterKind::Worker);
    assert_eq!(
        worker.parent_requester_uid.as_ref(),
        Some(&service.requester_uid)
    );

    assert_eq!(task.kind, RequesterKind::Task);
    assert_eq!(
        task.parent_requester_uid.as_ref(),
        Some(&worker.requester_uid)
    );
}

#[test]
fn requester_identity_task_cannot_parent_worker() {
    let mut registry = RequesterIdentityRegistry::new();

    let service = registry.register_service("AISystemService").unwrap();
    let worker = registry
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();
    let task = registry
        .register_task(&worker.requester_uid, "task-001")
        .unwrap();

    let result = registry.register_worker(&task.requester_uid, "illegal-worker");

    assert!(result.is_err());
}

#[test]
fn requester_identity_task_cannot_parent_task() {
    let mut registry = RequesterIdentityRegistry::new();

    let service = registry.register_service("AISystemService").unwrap();
    let worker = registry
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();
    let task = registry
        .register_task(&worker.requester_uid, "task-001")
        .unwrap();

    let result = registry.register_task(&task.requester_uid, "illegal-child-task");

    assert!(result.is_err());
}

#[test]
fn requester_identity_service_cannot_parent_task() {
    let mut registry = RequesterIdentityRegistry::new();

    let service = registry.register_service("AISystemService").unwrap();

    let result = registry.register_task(&service.requester_uid, "illegal-task");

    assert!(result.is_err());
}

#[test]
fn requester_identity_rejects_empty_display_name() {
    let mut registry = RequesterIdentityRegistry::new();

    let result = registry.register_service("");

    assert!(result.is_err());
}

#[test]
fn requester_identity_rejects_ascii_control_characters() {
    let mut registry = RequesterIdentityRegistry::new();

    let newline = registry.register_service("agent\nspoof");
    let tab = registry.register_service("agent\tspoof");

    assert!(newline.is_err());
    assert!(tab.is_err());
}

#[test]
fn requester_identity_rejects_display_name_over_128_bytes() {
    let mut registry = RequesterIdentityRegistry::new();

    let too_long = "a".repeat(129);

    let result = registry.register_service(&too_long);

    assert!(result.is_err());
}

#[test]
fn requester_identity_instance_uid_changes_across_fresh_registries() {
    let mut first_registry = RequesterIdentityRegistry::new();
    let mut second_registry = RequesterIdentityRegistry::new();

    let first = first_registry.register_service("AISystemService").unwrap();
    let second = second_registry.register_service("AISystemService").unwrap();

    assert_ne!(first.instance_uid, second.instance_uid);
}

#[test]
fn requester_identity_worker_cannot_parent_worker() {
    let mut registry = RequesterIdentityRegistry::new();

    let service = registry.register_service("AISystemService").unwrap();
    let worker = registry
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let result = registry.register_worker(&worker.requester_uid, "illegal-child-worker");

    assert!(result.is_err());
}

#[test]
fn requester_identity_rejects_parent_from_another_registry() {
    let mut first_registry = RequesterIdentityRegistry::new();
    let mut second_registry = RequesterIdentityRegistry::new();

    let foreign_service = first_registry.register_service("ForeignService").unwrap();

    let result = second_registry.register_worker(&foreign_service.requester_uid, "illegal-worker");

    assert!(result.is_err());
}

#[test]
fn requester_identity_uid_does_not_collide_across_fresh_registries() {
    let mut first_registry = RequesterIdentityRegistry::new();
    let mut second_registry = RequesterIdentityRegistry::new();

    let first = first_registry.register_service("AISystemService").unwrap();
    let second = second_registry.register_service("AISystemService").unwrap();

    assert_ne!(first.requester_uid, second.requester_uid);
}

#[test]
fn requester_identity_missing_parent_returns_typed_error() {
    let mut first_registry = RequesterIdentityRegistry::new();
    let mut second_registry = RequesterIdentityRegistry::new();

    let foreign_service = first_registry.register_service("ForeignService").unwrap();

    let result = second_registry.register_worker(&foreign_service.requester_uid, "worker");

    assert_eq!(
        result.unwrap_err(),
        crate::runtime::requester_identity::RequesterIdentityError::ParentNotFound
    );
}

#[test]
fn requester_policy_child_permission_subset_is_narrower_than_parent() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let parent = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read, Permission::Network]),
        max_risk: RiskTier::Elevated,
        auto_authorize_low_risk: true,
        can_create_children: true,
        policy_version: 1,
    };

    let child = RequesterPolicy {
        requester_uid: worker.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: false,
        policy_version: 1,
    };

    assert!(child.is_narrower_than(&parent));
}

#[test]
fn requester_policy_rejects_child_with_extra_permission() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let parent = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Elevated,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    let child = RequesterPolicy {
        requester_uid: worker.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read, Permission::Network]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: false,
        policy_version: 1,
    };

    let mut policies = RequesterPolicyRegistry::new();

    policies.register(&identities, parent).unwrap();

    let result = policies.register(&identities, child);

    assert_eq!(
        result.unwrap_err(),
        RequesterPolicyError::PermissionEscalation
    );
}

#[test]
fn requester_policy_rejects_child_with_higher_max_risk() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let parent = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    let child = RequesterPolicy {
        requester_uid: worker.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Elevated,
        auto_authorize_low_risk: false,
        can_create_children: false,
        policy_version: 1,
    };

    let mut policies = RequesterPolicyRegistry::new();

    policies.register(&identities, parent).unwrap();

    let result = policies.register(&identities, child);

    assert_eq!(result.unwrap_err(), RequesterPolicyError::RiskEscalation);
}

#[test]
fn requester_policy_rejects_child_auto_authorization_escalation() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let parent = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    let child = RequesterPolicy {
        requester_uid: worker.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: true,
        can_create_children: false,
        policy_version: 1,
    };

    let mut policies = RequesterPolicyRegistry::new();

    policies.register(&identities, parent).unwrap();

    let result = policies.register(&identities, child);

    assert_eq!(
        result.unwrap_err(),
        RequesterPolicyError::AutoAuthorizationEscalation
    );
}

#[test]
fn requester_policy_rejects_child_when_parent_forbids_children() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let parent = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: false,
        policy_version: 1,
    };

    let child = RequesterPolicy {
        requester_uid: worker.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: false,
        policy_version: 1,
    };

    let mut policies = RequesterPolicyRegistry::new();

    policies.register(&identities, parent).unwrap();

    let result = policies.register(&identities, child);

    assert_eq!(
        result.unwrap_err(),
        RequesterPolicyError::ChildCreationForbidden
    );
}

#[test]
fn requester_policy_rejects_zero_policy_version() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();

    let policy = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 0,
    };

    let mut policies = RequesterPolicyRegistry::new();

    let result = policies.register(&identities, policy);

    assert_eq!(
        result.unwrap_err(),
        RequesterPolicyError::InvalidPolicyVersion
    );
}

#[test]
fn requester_policy_rejects_non_monotonic_replacement_version() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();

    let original = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    let replacement = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    let mut policies = RequesterPolicyRegistry::new();

    policies.register(&identities, original).unwrap();

    let result = policies.register(&identities, replacement);

    assert_eq!(
        result.unwrap_err(),
        RequesterPolicyError::NonMonotonicPolicyVersion
    );
}

#[test]
fn requester_policy_helper_rejects_higher_risk_as_narrower() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let parent = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    let child = RequesterPolicy {
        requester_uid: worker.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Elevated,
        auto_authorize_low_risk: false,
        can_create_children: false,
        policy_version: 1,
    };

    assert!(!child.is_narrower_than(&parent));
}

#[test]
fn requester_policy_helper_rejects_auto_authorization_escalation() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let parent = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    let child = RequesterPolicy {
        requester_uid: worker.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: true,
        can_create_children: false,
        policy_version: 1,
    };

    assert!(!child.is_narrower_than(&parent));
}

#[test]
fn requester_policy_helper_rejects_child_creation_escalation() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let parent = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: false,
        policy_version: 1,
    };

    let child = RequesterPolicy {
        requester_uid: worker.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    assert!(!child.is_narrower_than(&parent));
}

#[test]
fn requester_policy_registration_requires_known_identity() {
    let mut foreign_identities = RequesterIdentityRegistry::new();
    let identities = RequesterIdentityRegistry::new();

    let foreign_service = foreign_identities
        .register_service("ForeignService")
        .unwrap();

    let policy = RequesterPolicy {
        requester_uid: foreign_service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    let mut policies = RequesterPolicyRegistry::new();

    let result = policies.register(&identities, policy);

    assert_eq!(result.unwrap_err(), RequesterPolicyError::UnknownIdentity);
}

#[test]
fn requester_policy_accepts_strictly_higher_replacement_version() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();

    let original = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 1,
    };

    let replacement = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: true,
        policy_version: 2,
    };

    let mut policies = RequesterPolicyRegistry::new();

    policies.register(&identities, original).unwrap();

    let result = policies.register(&identities, replacement);

    assert!(result.is_ok());
}

#[test]
fn requester_policy_registry_accepts_narrowed_child_policy() {
    let mut identities = RequesterIdentityRegistry::new();

    let service = identities.register_service("AISystemService").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "qwen-worker")
        .unwrap();

    let parent = RequesterPolicy {
        requester_uid: service.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read, Permission::Network]),
        max_risk: RiskTier::Elevated,
        auto_authorize_low_risk: true,
        can_create_children: true,
        policy_version: 1,
    };

    let child = RequesterPolicy {
        requester_uid: worker.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: false,
        can_create_children: false,
        policy_version: 1,
    };

    let mut policies = RequesterPolicyRegistry::new();

    policies.register(&identities, parent).unwrap();

    let result = policies.register(&identities, child);

    assert!(result.is_ok());
}

#[test]
fn grant_scope_rejects_namespace_over_64_bytes() {
    let namespace = "n".repeat(65);

    let result = ResourceScope::exact(namespace, "rack:10".to_string());

    assert_eq!(result.unwrap_err(), GrantScopeError::NamespaceTooLong);
}

#[test]
fn grant_scope_rejects_exact_value_over_1024_bytes() {
    let value = "v".repeat(1025);

    let result = ResourceScope::exact("rack".to_string(), value);

    assert_eq!(result.unwrap_err(), GrantScopeError::ValueTooLong);
}

#[test]
fn grant_scope_rejects_prefix_over_1024_bytes() {
    let prefix = "p".repeat(1025);

    let result = ResourceScope::prefix("rack".to_string(), prefix);

    assert_eq!(result.unwrap_err(), GrantScopeError::ValueTooLong);
}

#[test]
fn grant_scope_rejects_control_characters_in_namespace() {
    let result = ResourceScope::exact("rack\nscope".to_string(), "rack:10".to_string());

    assert_eq!(result.unwrap_err(), GrantScopeError::ControlCharacter);
}

#[test]
fn grant_scope_rejects_control_characters_in_exact_value() {
    let result = ResourceScope::exact("rack".to_string(), "rack:\n10".to_string());

    assert_eq!(result.unwrap_err(), GrantScopeError::ControlCharacter);
}

#[test]
fn grant_scope_rejects_control_characters_in_prefix() {
    let result = ResourceScope::prefix("rack".to_string(), "rack:\n".to_string());

    assert_eq!(result.unwrap_err(), GrantScopeError::ControlCharacter);
}

#[test]
fn grant_scope_exact_contains_only_exact_resource() {
    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();

    assert!(scope.contains("rack", "rack:10"));
    assert!(!scope.contains("rack", "rack:11"));
    assert!(!scope.contains("site", "rack:10"));
}

#[test]
fn grant_scope_prefix_contains_only_matching_namespace_and_prefix() {
    let scope = ResourceScope::prefix("rack".to_string(), "rack:10/".to_string()).unwrap();

    assert!(scope.contains("rack", "rack:10/miner:1"));
    assert!(scope.contains("rack", "rack:10/pdu:2"));
    assert!(!scope.contains("rack", "rack:100/miner:1"));
    assert!(!scope.contains("rack", "rack:11/miner:1"));
    assert!(!scope.contains("site", "rack:10/miner:1"));
}

#[test]
fn grant_limits_reject_zero_ttl() {
    let limits = GrantLimits {
        ttl_seconds: 0,
        max_uses: 1,
    };

    assert_eq!(limits.validate().unwrap_err(), GrantScopeError::InvalidTtl);
}

#[test]
fn grant_limits_reject_zero_max_uses() {
    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 0,
    };

    assert_eq!(
        limits.validate().unwrap_err(),
        GrantScopeError::InvalidMaxUses
    );
}

#[test]
fn grant_limits_reject_ttl_over_3600_seconds() {
    let limits = GrantLimits {
        ttl_seconds: 3601,
        max_uses: 1,
    };

    assert_eq!(limits.validate().unwrap_err(), GrantScopeError::InvalidTtl);
}

#[test]
fn grant_limits_reject_max_uses_over_100() {
    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 101,
    };

    assert_eq!(
        limits.validate().unwrap_err(),
        GrantScopeError::InvalidMaxUses
    );
}

#[test]
fn grant_canonical_bytes_are_deterministic() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities.register_service("canonical-test").unwrap();

    let payload = CanonicalGrantPayload {
        delegation_uid: "delegation-1".to_string(),
        authority_uid: "bear-authority-1".to_string(),
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        parent_delegation_uid: None,
        capability_id: "capability.read".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap(),
        policy_version: 7,
        granted_at: 1_800_000_000,
        expires_at: 1_800_000_060,
        issued_at_monotonic: 500_000_000_000,
        deadline_monotonic: 560_000_000_000,
        max_uses: 3,
    };

    let first = payload.canonical_bytes();
    let second = payload.canonical_bytes();

    assert_eq!(first, second);
    assert!(!first.is_empty());
}

#[test]
fn grant_fingerprint_is_stable_sha256_hex() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities.register_service("fingerprint-test").unwrap();

    let payload = CanonicalGrantPayload {
        delegation_uid: "delegation-1".to_string(),
        authority_uid: "bear-authority-1".to_string(),
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        parent_delegation_uid: None,
        capability_id: "capability.read".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap(),
        policy_version: 7,
        granted_at: 1_800_000_000,
        expires_at: 1_800_000_060,
        issued_at_monotonic: 500_000_000_000,
        deadline_monotonic: 560_000_000_000,
        max_uses: 3,
    };

    let first = payload.fingerprint();
    let second = payload.fingerprint();

    assert_eq!(first, second);
    assert_eq!(first.len(), 64);
    assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

#[test]
fn grant_fingerprint_changes_when_any_immutable_field_changes() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities.register_service("fingerprint-base").unwrap();
    let alternate = identities
        .register_service("fingerprint-alternate")
        .unwrap();

    let base = CanonicalGrantPayload {
        delegation_uid: "delegation-1".to_string(),
        authority_uid: "bear-authority-1".to_string(),
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        parent_delegation_uid: None,
        capability_id: "capability.read".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap(),
        policy_version: 7,
        granted_at: 1_800_000_000,
        expires_at: 1_800_000_060,
        issued_at_monotonic: 500_000_000_000,
        deadline_monotonic: 560_000_000_000,
        max_uses: 3,
    };

    let expected = base.fingerprint();

    let mut changed = base.clone();
    changed.delegation_uid = "delegation-2".to_string();
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.authority_uid = "bear-authority-2".to_string();
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.requester_uid = alternate.requester_uid.clone();
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.requester_instance_uid = alternate.instance_uid.clone();
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.parent_delegation_uid = Some("parent-delegation-1".to_string());
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.capability_id = "capability.write".to_string();
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.operation_id = OperationId::CapabilityWorkloads;
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.resource_scope =
        ResourceScope::prefix("rack".to_string(), "rack:10/".to_string()).unwrap();
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.policy_version = 8;
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.granted_at = 1_800_000_001;
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.expires_at = 1_800_000_061;
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.issued_at_monotonic = 501_000_000_000;
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.deadline_monotonic = 561_000_000_000;
    assert_ne!(expected, changed.fingerprint());

    let mut changed = base.clone();
    changed.max_uses = 4;
    assert_ne!(expected, changed.fingerprint());
}

#[test]
fn grant_scope_prefix_prevents_sibling_escape() {
    let scope = ResourceScope::prefix("rack".to_string(), "rack:10".to_string()).unwrap();

    assert!(scope.contains("rack", "rack:10"));
    assert!(scope.contains("rack", "rack:10/miner:1"));
    assert!(scope.contains("rack", "rack:10/pdu:2"));

    assert!(!scope.contains("rack", "rack:100"));
    assert!(!scope.contains("rack", "rack:100/miner:1"));
    assert!(!scope.contains("rack", "rack:101/miner:1"));
}

#[test]
fn grant_canonical_payload_uses_typed_requester_and_operation_identity() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities.register_service("canonical-test").unwrap();

    let payload = CanonicalGrantPayload {
        delegation_uid: "delegation-1".to_string(),
        authority_uid: "bear-authority-1".to_string(),
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        parent_delegation_uid: None,
        capability_id: "capability.read".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap(),
        policy_version: 1,
        granted_at: 1_800_000_000,
        expires_at: 1_800_000_060,
        issued_at_monotonic: 500_000_000_000,
        deadline_monotonic: 560_000_000_000,
        max_uses: 1,
    };

    assert!(!payload.canonical_bytes().is_empty());
}

#[test]
fn authorization_risk_is_runtime_derived_from_operation_and_permissions() {
    let read = PermissionSet::from_slice(&[Permission::Read]);
    assert_eq!(
        derive_risk(OperationId::CapabilityShow, &read),
        RiskTier::Low
    );

    let write = PermissionSet::from_slice(&[Permission::Write]);
    assert_eq!(
        derive_risk(OperationId::ProjectSet, &write),
        RiskTier::Elevated
    );

    let execute = PermissionSet::from_slice(&[Permission::Execute]);
    assert_eq!(
        derive_risk(OperationId::ApplicationLaunch, &execute),
        RiskTier::High
    );

    let administrative = PermissionSet::from_slice(&[Permission::Administrative]);
    assert_eq!(
        derive_risk(OperationId::CapabilityShow, &administrative),
        RiskTier::Administrative
    );
}

#[test]
fn authorization_denies_unknown_requester_identity() {
    let known_identities = RequesterIdentityRegistry::new();
    let mut foreign_identities = RequesterIdentityRegistry::new();
    let foreign_requester = foreign_identities
        .register_service("foreign-requester")
        .unwrap();

    let policies = RequesterPolicyRegistry::default();
    let permissions = PermissionSet::from_slice(&[Permission::Read]);

    let scope = ResourceScope::exact("test".to_string(), "resource".to_string()).unwrap();
    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let decision = evaluate_authorization(
        &AuthorityMode::Normal,
        &known_identities,
        &policies,
        &foreign_requester.requester_uid,
        &foreign_requester.instance_uid,
        "capability.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        &permissions,
    );

    assert_eq!(
        decision,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::UnknownIdentity,
        })
    );
}

#[test]
fn authorization_denies_known_requester_without_policy() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities.register_service("known-requester").unwrap();

    let policies = RequesterPolicyRegistry::default();
    let permissions = PermissionSet::from_slice(&[Permission::Read]);

    let scope = ResourceScope::exact("test".to_string(), "resource".to_string()).unwrap();
    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let decision = evaluate_authorization(
        &AuthorityMode::Normal,
        &identities,
        &policies,
        &requester.requester_uid,
        &requester.instance_uid,
        "capability.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        &permissions,
    );

    assert_eq!(
        decision,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::MissingPolicy,
        })
    );
}

#[test]
fn authorization_denies_operation_risk_above_requester_policy() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities.register_service("low-risk-requester").unwrap();

    let permissions = PermissionSet::from_slice(&[Permission::Read, Permission::Write]);

    let mut policies = RequesterPolicyRegistry::new();
    policies
        .register(
            &identities,
            RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: permissions.clone(),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            },
        )
        .unwrap();

    let scope = ResourceScope::exact("test".to_string(), "resource".to_string()).unwrap();
    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let decision = evaluate_authorization(
        &AuthorityMode::Normal,
        &identities,
        &policies,
        &requester.requester_uid,
        &requester.instance_uid,
        "capability.write",
        OperationId::ProjectSet,
        &scope,
        limits,
        &permissions,
    );

    assert_eq!(
        decision,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::RiskExceedsPolicy,
        })
    );
}

#[test]
fn authorization_low_read_requires_approval_without_auto_authorize() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities
        .register_service("manual-read-requester")
        .unwrap();

    let permissions = PermissionSet::from_slice(&[Permission::Read]);

    let mut policies = RequesterPolicyRegistry::new();
    policies
        .register(
            &identities,
            RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: permissions.clone(),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: false,
                can_create_children: false,
                policy_version: 1,
            },
        )
        .unwrap();

    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();

    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let decision = evaluate_authorization(
        &AuthorityMode::Normal,
        &identities,
        &policies,
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        &permissions,
    );

    assert!(matches!(
        decision,
        AuthorizationDecision::RequiresApproval(_)
    ));
}

#[test]
fn authorization_low_read_allows_only_with_auto_authorize_policy() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities
        .register_service("automatic-read-requester")
        .unwrap();

    let permissions = PermissionSet::from_slice(&[Permission::Read]);

    let mut policies = RequesterPolicyRegistry::new();
    policies
        .register(
            &identities,
            RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: permissions.clone(),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            },
        )
        .unwrap();

    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();

    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let decision = evaluate_authorization(
        &AuthorityMode::Normal,
        &identities,
        &policies,
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        &permissions,
    );

    assert_eq!(decision, AuthorizationDecision::Allow);
}

#[test]
fn authorization_pending_approval_binds_every_material_field() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities.register_service("approval-requester").unwrap();
    let alternate = identities.register_service("alternate-requester").unwrap();

    let permissions = PermissionSet::from_slice(&[Permission::Read]);

    let mut policies = RequesterPolicyRegistry::new();
    policies
        .register(
            &identities,
            RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: permissions.clone(),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: false,
                can_create_children: false,
                policy_version: 7,
            },
        )
        .unwrap();

    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();

    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let decision = evaluate_authorization(
        &AuthorityMode::Normal,
        &identities,
        &policies,
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        &permissions,
    );

    let AuthorizationDecision::RequiresApproval(approval) = decision else {
        panic!("expected pending approval");
    };

    assert!(approval.matches_request(
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        RiskTier::Low,
        7,
    ));

    assert!(!approval.matches_request(
        &alternate.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        RiskTier::Low,
        7,
    ));

    assert!(!approval.matches_request(
        &requester.requester_uid,
        &alternate.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        RiskTier::Low,
        7,
    ));

    assert!(!approval.matches_request(
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.write",
        OperationId::CapabilityShow,
        &scope,
        limits,
        RiskTier::Low,
        7,
    ));

    assert!(!approval.matches_request(
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::ConfigurationShow,
        &scope,
        limits,
        RiskTier::Low,
        7,
    ));

    let other_scope = ResourceScope::exact("rack".to_string(), "rack:11".to_string()).unwrap();

    assert!(!approval.matches_request(
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &other_scope,
        limits,
        RiskTier::Low,
        7,
    ));

    let other_limits = GrantLimits {
        ttl_seconds: 120,
        max_uses: 1,
    };

    assert!(!approval.matches_request(
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        other_limits,
        RiskTier::Low,
        7,
    ));

    assert!(!approval.matches_request(
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        RiskTier::Elevated,
        7,
    ));

    assert!(!approval.matches_request(
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        RiskTier::Low,
        8,
    ));
}

#[test]
fn authorization_non_low_risk_always_requires_approval() {
    let cases = [
        (
            "elevated",
            PermissionSet::from_slice(&[Permission::Write]),
            OperationId::ProjectSet,
            RiskTier::Elevated,
        ),
        (
            "high",
            PermissionSet::from_slice(&[Permission::Execute]),
            OperationId::ApplicationLaunch,
            RiskTier::High,
        ),
        (
            "administrative",
            PermissionSet::from_slice(&[Permission::Administrative]),
            OperationId::CapabilityShow,
            RiskTier::Administrative,
        ),
    ];

    for (name, permissions, operation_id, expected_risk) in cases {
        let mut identities = RequesterIdentityRegistry::new();
        let requester = identities.register_service(name).unwrap();

        let mut policies = RequesterPolicyRegistry::new();
        policies
            .register(
                &identities,
                RequesterPolicy {
                    requester_uid: requester.requester_uid.clone(),
                    permissions: permissions.clone(),
                    max_risk: expected_risk,
                    auto_authorize_low_risk: true,
                    can_create_children: false,
                    policy_version: 1,
                },
            )
            .unwrap();

        let scope = ResourceScope::exact("test".to_string(), "resource".to_string()).unwrap();

        let limits = GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        };

        let decision = evaluate_authorization(
            &AuthorityMode::Normal,
            &identities,
            &policies,
            &requester.requester_uid,
            &requester.instance_uid,
            "capability.test",
            operation_id,
            &scope,
            limits,
            &permissions,
        );

        let AuthorizationDecision::RequiresApproval(approval) = decision else {
            panic!("{name} request must require approval");
        };

        assert_eq!(approval.risk, expected_risk);
    }
}

#[test]
fn authorization_denies_quarantined_requester() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities
        .register_service("quarantined-requester")
        .unwrap();

    let permissions = PermissionSet::from_slice(&[Permission::Read]);

    let mut policies = RequesterPolicyRegistry::new();
    policies
        .register(
            &identities,
            RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: permissions.clone(),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            },
        )
        .unwrap();

    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();

    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let mode = AuthorityMode::Quarantined {
        requester_uid: requester.requester_uid.clone(),
    };

    let decision = evaluate_authorization(
        &mode,
        &identities,
        &policies,
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        &permissions,
    );

    assert_eq!(
        decision,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::RequesterQuarantined,
        })
    );
}

#[test]
fn authorization_lockdown_denies_new_temporary_authority_globally() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities.register_service("lockdown-requester").unwrap();

    let permissions = PermissionSet::from_slice(&[Permission::Read]);

    let mut policies = RequesterPolicyRegistry::new();
    policies
        .register(
            &identities,
            RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: permissions.clone(),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            },
        )
        .unwrap();

    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();

    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let decision = evaluate_authorization(
        &AuthorityMode::Lockdown,
        &identities,
        &policies,
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        &permissions,
    );

    assert_eq!(
        decision,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::AuthorityLockdown,
        })
    );
}

#[test]
fn authorization_quarantine_does_not_block_unrelated_requester() {
    let mut identities = RequesterIdentityRegistry::new();
    let quarantined = identities
        .register_service("quarantined-requester")
        .unwrap();
    let allowed = identities.register_service("unrelated-requester").unwrap();

    let permissions = PermissionSet::from_slice(&[Permission::Read]);

    let mut policies = RequesterPolicyRegistry::new();
    policies
        .register(
            &identities,
            RequesterPolicy {
                requester_uid: allowed.requester_uid.clone(),
                permissions: permissions.clone(),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            },
        )
        .unwrap();

    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();

    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let mode = AuthorityMode::Quarantined {
        requester_uid: quarantined.requester_uid.clone(),
    };

    let decision = evaluate_authorization(
        &mode,
        &identities,
        &policies,
        &allowed.requester_uid,
        &allowed.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        &permissions,
    );

    assert_eq!(decision, AuthorizationDecision::Allow);
}

#[test]
fn authorization_denies_requester_instance_mismatch() {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities.register_service("requester-a").unwrap();
    let other = identities.register_service("requester-b").unwrap();

    let permissions = PermissionSet::from_slice(&[Permission::Read]);

    let mut policies = RequesterPolicyRegistry::new();
    policies
        .register(
            &identities,
            RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: permissions.clone(),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            },
        )
        .unwrap();

    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();

    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let decision = evaluate_authorization(
        &AuthorityMode::Normal,
        &identities,
        &policies,
        &requester.requester_uid,
        &other.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        &scope,
        limits,
        &permissions,
    );

    assert_eq!(
        decision,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::RequesterInstanceMismatch,
        })
    );
}

#[test]
fn authorization_execute_permission_cannot_be_classified_low_risk() {
    let permissions = PermissionSet::from_slice(&[Permission::Execute]);

    assert_eq!(
        derive_risk(OperationId::CapabilityShow, &permissions),
        RiskTier::High
    );
}

#[test]
fn capability_manager_does_not_mint_effectful_grant_from_capability_existence_alone() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "filesystem.write",
        "Filesystem Write",
        "Write results to workspace",
        "StorageService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let result = manager.request_capability(
        "AIService",
        "filesystem.write",
        "/research/results",
        &resource_manager,
    );

    assert!(
        result.is_err(),
        "capability existence alone must not mint effectful authority"
    );
    assert_eq!(manager.active_grants_count(), 0);
}

#[test]
fn capability_manager_legacy_path_does_not_mint_execute_authority() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "terminal.execute",
        "Terminal Execute",
        "Run shell command",
        "ToolsService",
        PermissionSet::from_slice(&[Permission::Execute]),
        vec![],
    ));

    let result =
        manager.request_capability("AIService", "terminal.execute", "ls -la", &resource_manager);

    assert!(
        result.is_err(),
        "legacy string requests must not mint execute authority"
    );
    assert_eq!(manager.active_grants_count(), 0);
}

#[test]
fn capability_manager_owns_requester_identity_and_policy_state() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();

    let requester = manager
        .register_service_requester("typed-authority-service")
        .unwrap();

    let result = manager.register_requester_policy(RequesterPolicy {
        requester_uid: requester.requester_uid.clone(),
        permissions: PermissionSet::from_slice(&[Permission::Read]),
        max_risk: RiskTier::Low,
        auto_authorize_low_risk: true,
        can_create_children: false,
        policy_version: 1,
    });

    assert!(result.is_ok());
}

#[test]
fn capability_request_uses_typed_bear_authority_fields() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let requester = manager
        .register_service_requester("typed-request-service")
        .unwrap();

    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();

    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 1,
    };

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "filesystem.read".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: scope.clone(),
        limits,
    };

    assert_eq!(request.requester_uid, requester.requester_uid);
    assert_eq!(request.requester_instance_uid, requester.instance_uid);
    assert_eq!(request.capability_id, "filesystem.read");
    assert_eq!(request.operation_id, OperationId::CapabilityShow);
    assert_eq!(request.resource_scope, scope);
    assert_eq!(request.limits, limits);
}

#[test]
fn typed_capability_request_denies_when_policy_does_not_cover_capability_permissions() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("permission-bound-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Administrative,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "filesystem.write",
        "Filesystem Write",
        "Write results to workspace",
        "StorageService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        capability_id: "filesystem.write".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact(
            "workspace".to_string(),
            "/research/results".to_string(),
        )
        .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let decision = manager
        .request_typed_capability(request, &resource_manager)
        .unwrap();

    assert!(
        matches!(decision, AuthorizationDecision::Deny(_)),
        "requester policy must cover the registered capability permission metadata"
    );
    assert_eq!(manager.active_grants_count(), 0);
}

#[test]
fn typed_capability_request_denies_unknown_capability_with_stable_reason() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("unknown-capability-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: true,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        capability_id: "missing.capability".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let decision = manager
        .request_typed_capability(request, &resource_manager)
        .expect("unknown capability must be an authorization denial, not a runtime error");

    assert_eq!(
        decision,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::UnknownCapability,
        })
    );
    assert_eq!(manager.active_grants_count(), 0);
}

#[test]
fn typed_capability_request_denies_disabled_capability_with_stable_reason() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("disabled-capability-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: true,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    let mut capability = crate::runtime::capability::Capability::new(
        "filesystem.read",
        "Filesystem Read",
        "Read workspace files",
        "StorageService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    );
    capability.disable();
    manager.register_capability(capability);

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        capability_id: "filesystem.read".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact(
            "workspace".to_string(),
            "/research/results".to_string(),
        )
        .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let decision = manager
        .request_typed_capability(request, &resource_manager)
        .expect("disabled capability must be an authorization denial, not a runtime error");

    assert_eq!(
        decision,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::DisabledCapability,
        })
    );
    assert_eq!(manager.active_grants_count(), 0);
}

#[test]
fn effectful_typed_request_creates_exactly_one_pending_approval_without_grant() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("pending-approval-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "workspace.write",
        "Workspace Write",
        "Mutate workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        capability_id: "workspace.write".to_string(),
        operation_id: OperationId::ProjectSet,
        resource_scope: ResourceScope::exact("workspace".to_string(), "project:bear".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let decision = manager
        .request_typed_capability(request, &resource_manager)
        .unwrap();

    assert!(matches!(
        decision,
        AuthorizationDecision::RequiresApproval(_)
    ));
    assert_eq!(manager.pending_approvals_count(), 1);
    assert_eq!(manager.active_grants_count(), 0);
}

#[test]
fn exact_pending_approval_creates_exactly_one_matching_scoped_grant() {
    let clock = Arc::new(FakeClock::new(700, 1_800_000_000));
    let mut manager = crate::runtime::capability_manager::CapabilityManager::with_clock(clock);
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("approved-grant-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "workspace.write",
        "Workspace Write",
        "Mutate workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let scope = ResourceScope::exact("workspace".to_string(), "project:bear".to_string()).unwrap();

    let limits = GrantLimits {
        ttl_seconds: 60,
        max_uses: 3,
    };

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "workspace.write".to_string(),
        operation_id: OperationId::ProjectSet,
        resource_scope: scope.clone(),
        limits,
    };

    let pending = match manager
        .request_typed_capability(request, &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };

    assert_eq!(manager.pending_approvals_count(), 1);
    assert_eq!(manager.active_grants_count(), 0);

    let granted_at = 1_800_000_000;

    let grant = manager
        .approve_pending_capability(&pending, granted_at)
        .expect("exact stored approval should mint one scoped grant");

    assert_eq!(manager.pending_approvals_count(), 0);
    assert_eq!(manager.active_grants_count(), 1);

    assert_eq!(grant.requester_uid, requester.requester_uid);
    assert_eq!(grant.requester_instance_uid, requester.instance_uid);
    assert_eq!(grant.parent_delegation_uid, None);
    assert_eq!(grant.capability_id, "workspace.write");
    assert_eq!(grant.operation_id, OperationId::ProjectSet);
    assert_eq!(grant.resource_scope, scope);
    assert_eq!(grant.policy_version, 1);
    assert_eq!(grant.granted_at, granted_at);
    assert_eq!(grant.expires_at, granted_at + 60);
    assert_eq!(grant.issued_at_monotonic, 700_000_000_000);
    assert_eq!(grant.deadline_monotonic, 760_000_000_000);
    assert_eq!(grant.max_uses, 3);
    assert_eq!(grant.remaining_uses, 3);
    assert!(!grant.revoked);
    assert_eq!(grant.canonical_fingerprint.len(), 64);
}

#[test]
fn consumed_pending_approval_cannot_be_replayed_to_mint_another_grant() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("approval-replay-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "workspace.write",
        "Workspace Write",
        "Mutate workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        capability_id: "workspace.write".to_string(),
        operation_id: OperationId::ProjectSet,
        resource_scope: ResourceScope::exact("workspace".to_string(), "project:bear".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let pending = match manager
        .request_typed_capability(request, &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };

    let first = manager
        .approve_pending_capability(&pending, 1_800_000_000)
        .expect("first approval consumption should succeed");

    let replay = manager.approve_pending_capability(&pending, 1_800_000_001);

    assert!(
        replay.is_err(),
        "consumed approval must never be replayable"
    );
    assert_eq!(manager.pending_approvals_count(), 0);
    assert_eq!(manager.active_grants_count(), 1);

    assert_eq!(first.capability_id, "workspace.write");
}

#[test]
fn identical_effectful_requests_cannot_create_replayable_duplicate_approvals() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("duplicate-approval-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "workspace.write",
        "Workspace Write",
        "Mutate workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        capability_id: "workspace.write".to_string(),
        operation_id: OperationId::ProjectSet,
        resource_scope: ResourceScope::exact("workspace".to_string(), "project:bear".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let first_pending = match manager
        .request_typed_capability(request.clone(), &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected first approval requirement, got {other:?}"),
    };

    let second_pending = match manager
        .request_typed_capability(request, &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected second approval requirement, got {other:?}"),
    };

    assert_eq!(first_pending, second_pending);

    assert_eq!(
        manager.pending_approvals_count(),
        1,
        "identical authority tuples must not create duplicate pending approvals"
    );

    manager
        .approve_pending_capability(&first_pending, 1_800_000_000)
        .expect("the one stored approval should succeed");

    let replay = manager.approve_pending_capability(&second_pending, 1_800_000_001);

    assert!(
        replay.is_err(),
        "an identical request must not leave a second replayable approval behind"
    );
    assert_eq!(manager.pending_approvals_count(), 0);
    assert_eq!(manager.active_grants_count(), 1);
}

#[test]
fn invalid_grant_limits_are_rejected_before_pending_approval_is_stored() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("invalid-limits-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "workspace.write",
        "Workspace Write",
        "Mutate workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        capability_id: "workspace.write".to_string(),
        operation_id: OperationId::ProjectSet,
        resource_scope: ResourceScope::exact("workspace".to_string(), "project:bear".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 0,
            max_uses: 1,
        },
    };

    let result = manager.request_typed_capability(request, &resource_manager);

    assert!(
        result.is_err(),
        "invalid grant limits must fail before authorization or approval storage"
    );
    assert_eq!(
        manager.pending_approvals_count(),
        0,
        "invalid authority requests must never enter the pending approval queue"
    );
    assert_eq!(manager.active_grants_count(), 0);
}

#[test]
fn low_risk_auto_authorization_mints_one_temporary_scoped_grant() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("auto-read-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: true,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "filesystem.read",
        "Filesystem Read",
        "Read bounded workspace data",
        "StorageService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid,
        requester_instance_uid: requester.instance_uid,
        capability_id: "filesystem.read".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact(
            "workspace".to_string(),
            "/research/results".to_string(),
        )
        .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let decision = manager
        .request_typed_capability(request, &resource_manager)
        .unwrap();

    assert_eq!(decision, AuthorizationDecision::Allow);
    assert_eq!(
        manager.pending_approvals_count(),
        0,
        "auto-authorized Low-risk reads must not enter the human approval queue"
    );
    assert_eq!(
        manager.active_grants_count(),
        1,
        "Allow must correspond to one real temporary scoped grant"
    );
}

#[test]
fn pending_approval_cannot_be_rebound_across_requester_hierarchy() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let service = manager
        .register_service_requester("hierarchy-service")
        .unwrap();

    let worker = manager
        .register_worker_requester(&service.requester_uid, "authorized-worker")
        .unwrap();

    let sibling = manager
        .register_worker_requester(&service.requester_uid, "sibling-worker")
        .unwrap();

    let task = manager
        .register_task_requester(&worker.requester_uid, "child-task")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: service.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Execute]),
            max_risk: RiskTier::High,
            auto_authorize_low_risk: false,
            can_create_children: true,
            policy_version: 1,
        })
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: worker.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Execute]),
            max_risk: RiskTier::High,
            auto_authorize_low_risk: false,
            can_create_children: true,
            policy_version: 1,
        })
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: sibling.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Execute]),
            max_risk: RiskTier::High,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: task.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Execute]),
            max_risk: RiskTier::High,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "terminal.execute",
        "Terminal Execute",
        "Execute a bounded terminal operation",
        "ToolsService",
        PermissionSet::from_slice(&[Permission::Execute]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: worker.requester_uid.clone(),
        requester_instance_uid: worker.instance_uid.clone(),
        capability_id: "terminal.execute".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("terminal".to_string(), "command:status".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let pending = match manager
        .request_typed_capability(request, &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };

    for other in [&service, &sibling, &task] {
        let mut rebound = pending.clone();
        rebound.requester_uid = other.requester_uid.clone();
        rebound.requester_instance_uid = other.instance_uid.clone();

        assert!(
            manager
                .approve_pending_capability(&rebound, 1_800_000_000)
                .is_err(),
            "parent, sibling, and child identities must not consume another requester's approval"
        );

        assert_eq!(
            manager.pending_approvals_count(),
            1,
            "failed rebinding must not consume the legitimate pending approval"
        );
        assert_eq!(manager.active_grants_count(), 0);
    }

    let grant = manager
        .approve_pending_capability(&pending, 1_800_000_000)
        .unwrap();

    assert_eq!(grant.requester_uid, worker.requester_uid);
    assert_eq!(grant.requester_instance_uid, worker.instance_uid);
    assert_eq!(grant.parent_delegation_uid, None);
    assert_eq!(manager.pending_approvals_count(), 0);
    assert_eq!(manager.active_grants_count(), 1);
}

#[test]
fn grant_use_success_consumes_exactly_one_and_exhausts_at_zero() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("grant-use-service")
        .unwrap();

    let unrelated = manager
        .register_service_requester("unrelated-grant-use-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Execute]),
            max_risk: RiskTier::High,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "terminal.execute",
        "Terminal Execute",
        "Execute one bounded terminal operation",
        "ToolsService",
        PermissionSet::from_slice(&[Permission::Execute]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "terminal.execute".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("terminal".to_string(), "command:status".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let pending = match manager
        .request_typed_capability(request, &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };

    let grant = manager
        .approve_pending_capability(&pending, 1_800_000_000)
        .unwrap();
    let credential = mint_test_credential(&mut manager, &requester);
    let unrelated_credential = mint_test_credential(&mut manager, &unrelated);

    let wrong_requester = manager.authorize_grant_use(
        &grant.delegation_uid,
        &unrelated_credential,
        &unrelated.requester_uid,
        &unrelated.instance_uid,
        "terminal.execute",
        OperationId::CapabilityShow,
        "terminal",
        "command:status",
        1_800_000_001,
    );

    assert_eq!(
        wrong_requester.unwrap_err().reason,
        AuthorizationDenialReason::GrantRequesterMismatch
    );

    let wrong_instance = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &unrelated.instance_uid,
        "terminal.execute",
        OperationId::CapabilityShow,
        "terminal",
        "command:status",
        1_800_000_001,
    );

    assert_eq!(
        wrong_instance.unwrap_err().reason,
        AuthorizationDenialReason::CryptographicVerificationFailed
    );

    let first = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &requester.instance_uid,
        "terminal.execute",
        OperationId::CapabilityShow,
        "terminal",
        "command:status",
        1_800_000_001,
    );

    assert!(
        first.is_ok(),
        "the first exact matching use must be authorized"
    );

    let second = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &requester.instance_uid,
        "terminal.execute",
        OperationId::CapabilityShow,
        "terminal",
        "command:status",
        1_800_000_002,
    );

    assert!(
        second.is_err(),
        "a max_uses=1 grant must be exhausted after exactly one successful use"
    );

    manager.revoke_grant(grant.delegation_uid.as_str()).unwrap();

    assert_eq!(manager.active_grants_count(), 0);

    let after_revocation = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &requester.instance_uid,
        "terminal.execute",
        OperationId::CapabilityShow,
        "terminal",
        "command:status",
        1_800_000_003,
    );

    assert_eq!(
        after_revocation.unwrap_err().reason,
        AuthorizationDenialReason::GrantRevoked
    );
}

#[test]
fn grant_use_exact_tuple_failures_consume_zero_authority() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("exact-use-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Execute]),
            max_risk: RiskTier::High,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "terminal.execute",
        "Terminal Execute",
        "Execute a bounded operation",
        "ToolsService",
        PermissionSet::from_slice(&[Permission::Execute]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "terminal.execute".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("terminal".to_string(), "command:status".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 2,
        },
    };

    let pending = match manager
        .request_typed_capability(request, &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };

    let grant = manager
        .approve_pending_capability(&pending, 1_800_000_000)
        .unwrap();
    let credential = mint_test_credential(&mut manager, &requester);

    let wrong_capability = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &requester.instance_uid,
        "other.capability",
        OperationId::CapabilityShow,
        "terminal",
        "command:status",
        1_800_000_001,
    );
    assert_eq!(
        wrong_capability.unwrap_err().reason,
        AuthorizationDenialReason::GrantCapabilityMismatch
    );

    let wrong_operation = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &requester.instance_uid,
        "terminal.execute",
        OperationId::ProjectSet,
        "terminal",
        "command:status",
        1_800_000_001,
    );
    assert_eq!(
        wrong_operation.unwrap_err().reason,
        AuthorizationDenialReason::GrantOperationMismatch
    );

    let wrong_scope = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &requester.instance_uid,
        "terminal.execute",
        OperationId::CapabilityShow,
        "terminal",
        "command:other",
        1_800_000_001,
    );
    assert_eq!(
        wrong_scope.unwrap_err().reason,
        AuthorizationDenialReason::GrantOutOfScope
    );

    let first_valid = manager
        .authorize_grant_use(
            &grant.delegation_uid,
            &credential,
            &requester.requester_uid,
            &requester.instance_uid,
            "terminal.execute",
            OperationId::CapabilityShow,
            "terminal",
            "command:status",
            1_800_000_001,
        )
        .unwrap();
    assert_eq!(first_valid.remaining_uses, 1);

    let second_valid = manager
        .authorize_grant_use(
            &grant.delegation_uid,
            &credential,
            &requester.requester_uid,
            &requester.instance_uid,
            "terminal.execute",
            OperationId::CapabilityShow,
            "terminal",
            "command:status",
            1_800_000_002,
        )
        .unwrap();
    assert_eq!(second_valid.remaining_uses, 0);
}

#[test]
fn grant_use_expired_or_disabled_is_denied_without_consuming_authority() {
    let clock = Arc::new(FakeClock::new(900, 1_800_000_000));
    let mut manager =
        crate::runtime::capability_manager::CapabilityManager::with_clock(clock.clone());
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("expiry-disabled-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "filesystem.read",
        "Filesystem Read",
        "Read bounded workspace data",
        "StorageService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "filesystem.read".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact(
            "workspace".to_string(),
            "/research/results".to_string(),
        )
        .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 10,
            max_uses: 1,
        },
    };

    let pending = match manager
        .request_typed_capability(request, &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };

    let grant = manager
        .approve_pending_capability(&pending, 1_800_000_000)
        .unwrap();
    let credential = mint_test_credential(&mut manager, &requester);

    let mut disabled_capability = crate::runtime::capability::Capability::new(
        "filesystem.read",
        "Filesystem Read",
        "Read bounded workspace data",
        "StorageService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    );
    disabled_capability.disable();
    manager.register_capability(disabled_capability);

    let disabled = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        "workspace",
        "/research/results",
        1_800_000_001,
    );

    assert_eq!(
        disabled.unwrap_err().reason,
        AuthorizationDenialReason::DisabledCapability
    );

    manager.register_capability(crate::runtime::capability::Capability::new(
        "filesystem.read",
        "Filesystem Read",
        "Read bounded workspace data",
        "StorageService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    ));

    let valid = manager
        .authorize_grant_use(
            &grant.delegation_uid,
            &credential,
            &requester.requester_uid,
            &requester.instance_uid,
            "filesystem.read",
            OperationId::CapabilityShow,
            "workspace",
            "/research/results",
            1_800_000_001,
        )
        .unwrap();

    assert_eq!(
        valid.remaining_uses, 0,
        "disabled denial must consume zero uses"
    );

    clock.advance_monotonic_only(10);
    let expired = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &requester.requester_uid,
        &requester.instance_uid,
        "filesystem.read",
        OperationId::CapabilityShow,
        "workspace",
        "/research/results",
        0,
    );
    assert_eq!(
        expired.unwrap_err().reason,
        AuthorizationDenialReason::GrantExpired
    );
}

#[test]
fn quarantine_revokes_target_grants_and_blocks_only_target_issuance() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let target = manager
        .register_service_requester("quarantine-target")
        .unwrap();
    let unrelated = manager
        .register_service_requester("quarantine-unrelated")
        .unwrap();

    for requester in [&target, &unrelated] {
        manager
            .register_requester_policy(RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: PermissionSet::from_slice(&[Permission::Read]),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            })
            .unwrap();
    }

    manager.register_capability(crate::runtime::capability::Capability::new(
        "filesystem.read",
        "Filesystem Read",
        "Read bounded workspace data",
        "StorageService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    ));

    let make_request = |requester: &crate::runtime::requester_identity::RequesterIdentity| {
        crate::runtime::capability_manager::CapabilityRequest {
            requester_uid: requester.requester_uid.clone(),
            requester_instance_uid: requester.instance_uid.clone(),
            capability_id: "filesystem.read".to_string(),
            operation_id: OperationId::CapabilityShow,
            resource_scope: ResourceScope::exact(
                "workspace".to_string(),
                "/research/results".to_string(),
            )
            .unwrap(),
            limits: GrantLimits {
                ttl_seconds: 60,
                max_uses: 1,
            },
        }
    };

    assert_eq!(
        manager
            .request_typed_capability(make_request(&target), &resource_manager)
            .unwrap(),
        AuthorizationDecision::Allow
    );
    assert_eq!(
        manager
            .request_typed_capability(make_request(&unrelated), &resource_manager)
            .unwrap(),
        AuthorizationDecision::Allow
    );
    assert_eq!(manager.active_grants_count(), 2);

    manager.quarantine_requester(&target.requester_uid);

    assert!(!manager.has_active_grant(target.requester_uid.as_str(), "filesystem.read"));
    assert!(manager.has_active_grant(unrelated.requester_uid.as_str(), "filesystem.read"));
    assert_eq!(manager.active_grants_count(), 1);

    let target_after_quarantine = manager
        .request_typed_capability(make_request(&target), &resource_manager)
        .unwrap();

    assert_eq!(
        target_after_quarantine,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::RequesterQuarantined,
        })
    );
    assert_eq!(manager.active_grants_count(), 1);

    let unrelated_after_quarantine = manager
        .request_typed_capability(make_request(&unrelated), &resource_manager)
        .unwrap();

    assert_eq!(unrelated_after_quarantine, AuthorizationDecision::Allow);
    assert_eq!(manager.active_grants_count(), 2);
}

#[test]
fn lockdown_revokes_all_grants_clears_pending_and_blocks_issuance() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let reader = manager
        .register_service_requester("lockdown-reader")
        .unwrap();
    let executor = manager
        .register_service_requester("lockdown-executor")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: reader.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: true,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: executor.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Execute]),
            max_risk: RiskTier::High,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "filesystem.read",
        "Filesystem Read",
        "Read bounded workspace data",
        "StorageService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    ));

    manager.register_capability(crate::runtime::capability::Capability::new(
        "terminal.execute",
        "Terminal Execute",
        "Execute a bounded terminal operation",
        "ToolsService",
        PermissionSet::from_slice(&[Permission::Execute]),
        vec![],
    ));

    let read_request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: reader.requester_uid.clone(),
        requester_instance_uid: reader.instance_uid.clone(),
        capability_id: "filesystem.read".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact(
            "workspace".to_string(),
            "/research/results".to_string(),
        )
        .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    assert_eq!(
        manager
            .request_typed_capability(read_request, &resource_manager)
            .unwrap(),
        AuthorizationDecision::Allow
    );

    let execute_request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: executor.requester_uid.clone(),
        requester_instance_uid: executor.instance_uid.clone(),
        capability_id: "terminal.execute".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("terminal".to_string(), "command:status".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let pending_before_lockdown = match manager
        .request_typed_capability(execute_request.clone(), &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };

    assert_eq!(manager.active_grants_count(), 1);
    assert_eq!(manager.pending_approvals_count(), 1);

    manager.enter_lockdown();
    manager.enter_lockdown();

    assert_eq!(manager.active_grants_count(), 0);
    assert_eq!(manager.pending_approvals_count(), 0);

    assert!(
        manager
            .approve_pending_capability(&pending_before_lockdown, 1_800_000_000)
            .is_err(),
        "an approval created before lockdown must not be replayable afterward"
    );

    let denied = manager
        .request_typed_capability(execute_request, &resource_manager)
        .unwrap();

    assert_eq!(
        denied,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::AuthorityLockdown,
        })
    );

    assert_eq!(manager.active_grants_count(), 0);
    assert_eq!(manager.pending_approvals_count(), 0);
}

#[test]
fn lockdown_blocks_worker_and_task_creation() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();

    let service = manager
        .register_service_requester("lockdown-parent-service")
        .unwrap();

    manager.enter_lockdown();

    let worker = manager.register_worker_requester(&service.requester_uid, "blocked-worker");

    assert!(
        worker.is_err(),
        "lockdown must block creation of new worker identities"
    );

    let task = manager.register_task_requester(&service.requester_uid, "blocked-task");

    assert!(
        task.is_err(),
        "lockdown must block creation of new task identities"
    );
}

#[test]
fn quarantine_invalidates_preexisting_pending_approval() {
    let mut manager = crate::runtime::capability_manager::CapabilityManager::new();
    let resource_manager = crate::runtime::resource_manager::ResourceManager::new();

    let requester = manager
        .register_service_requester("quarantine-pending-service")
        .unwrap();

    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Execute]),
            max_risk: RiskTier::High,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(crate::runtime::capability::Capability::new(
        "terminal.execute",
        "Terminal Execute",
        "Execute a bounded terminal operation",
        "ToolsService",
        PermissionSet::from_slice(&[Permission::Execute]),
        vec![],
    ));

    let request = crate::runtime::capability_manager::CapabilityRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        capability_id: "terminal.execute".to_string(),
        operation_id: OperationId::CapabilityShow,
        resource_scope: ResourceScope::exact("terminal".to_string(), "command:status".to_string())
            .unwrap(),
        limits: GrantLimits {
            ttl_seconds: 60,
            max_uses: 1,
        },
    };

    let pending = match manager
        .request_typed_capability(request, &resource_manager)
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval requirement, got {other:?}"),
    };

    assert_eq!(manager.pending_approvals_count(), 1);

    manager.quarantine_requester(&requester.requester_uid);

    assert_eq!(manager.pending_approvals_count(), 0);

    assert!(
        manager
            .approve_pending_capability(&pending, 1_800_000_000)
            .is_err(),
        "pre-quarantine approval objects must not mint authority after quarantine"
    );

    assert_eq!(manager.active_grants_count(), 0);
}

#[test]
fn policy_update_invalidates_affected_grants_and_pending_approvals_for_descendants() {
    let mut manager = CapabilityManager::new();
    let resource_manager = ResourceManager::new();

    let service = manager.register_service_requester("ServiceA").unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: service.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read, Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: true,
            can_create_children: true,
            policy_version: 1,
        })
        .unwrap();

    let worker = manager
        .register_worker_requester(&service.requester_uid, "WorkerA")
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: worker.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read, Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: true,
            can_create_children: true,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(Capability::new(
        "fs.read",
        "FS Read",
        "Read filesystem",
        "FSService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    ));

    manager.register_capability(Capability::new(
        "fs.write",
        "FS Write",
        "Write filesystem",
        "FSService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    // Worker gets an active grant for fs.read
    let read_decision = manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: worker.requester_uid.clone(),
                requester_instance_uid: worker.instance_uid.clone(),
                capability_id: "fs.read".to_string(),
                operation_id: OperationId::CapabilityShow,
                resource_scope: ResourceScope::exact("fs".to_string(), "file.txt".to_string())
                    .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 5,
                },
            },
            &resource_manager,
        )
        .unwrap();
    assert_eq!(read_decision, AuthorizationDecision::Allow);
    assert_eq!(manager.active_grants_count(), 1);

    // Worker requests fs.write which requires approval (Elevated risk)
    let write_decision = manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: worker.requester_uid.clone(),
                requester_instance_uid: worker.instance_uid.clone(),
                capability_id: "fs.write".to_string(),
                operation_id: OperationId::ProjectSet,
                resource_scope: ResourceScope::exact("fs".to_string(), "file.txt".to_string())
                    .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &resource_manager,
        )
        .unwrap();
    assert!(matches!(
        write_decision,
        AuthorizationDecision::RequiresApproval(_)
    ));
    assert_eq!(manager.pending_approvals_count(), 1);

    // Now update parent Service policy to version 2 with reduced permissions (Read only)
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: service.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: true,
            can_create_children: true,
            policy_version: 2,
        })
        .unwrap();

    // Invalidation of active grants and pending approvals must cascade to descendants
    assert_eq!(manager.active_grants_count(), 0);
    assert_eq!(manager.pending_approvals_count(), 0);

    let child_after_parent_narrowing = manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: worker.requester_uid,
                requester_instance_uid: worker.instance_uid,
                capability_id: "fs.write".to_string(),
                operation_id: OperationId::ProjectSet,
                resource_scope: ResourceScope::exact("fs".to_string(), "file.txt".to_string())
                    .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &resource_manager,
        )
        .unwrap();
    assert_eq!(
        child_after_parent_narrowing,
        AuthorizationDecision::Deny(AuthorizationDenial {
            reason: AuthorizationDenialReason::MissingPolicy,
        }),
        "a narrowed parent must fail closed until descendants receive revalidated policies"
    );
}

#[test]
fn policy_removal_revokes_affected_authority_but_preserves_unrelated_requesters() {
    let mut manager = CapabilityManager::new();
    let resource_manager = ResourceManager::new();
    let target = manager
        .register_service_requester("removed-policy")
        .unwrap();
    let unrelated = manager
        .register_service_requester("unrelated-policy")
        .unwrap();

    for requester in [&target, &unrelated] {
        manager
            .register_requester_policy(RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: PermissionSet::from_slice(&[Permission::Read]),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            })
            .unwrap();
    }
    manager.register_capability(Capability::new(
        "fs.read",
        "FS Read",
        "Read filesystem",
        "FSService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    ));

    let mut grants = Vec::new();
    for requester in [&target, &unrelated] {
        let decision = manager
            .request_typed_capability(
                CapabilityRequest {
                    requester_uid: requester.requester_uid.clone(),
                    requester_instance_uid: requester.instance_uid.clone(),
                    capability_id: "fs.read".to_string(),
                    operation_id: OperationId::CapabilityShow,
                    resource_scope: ResourceScope::exact(
                        "fs".to_string(),
                        format!("{}.txt", requester.display_name),
                    )
                    .unwrap(),
                    limits: GrantLimits {
                        ttl_seconds: 60,
                        max_uses: 1,
                    },
                },
                &resource_manager,
            )
            .unwrap();
        assert_eq!(decision, AuthorizationDecision::Allow);
    }
    grants.extend(manager.active_delegations_for_diagnostics());
    assert_eq!(grants.len(), 2);
    let target_credential = mint_test_credential(&mut manager, &target);
    let unrelated_credential = mint_test_credential(&mut manager, &unrelated);

    assert!(manager.remove_requester_policy(&target.requester_uid));
    assert_eq!(manager.active_grants_count(), 1);

    let target_grant = grants
        .iter()
        .find(|grant| grant.requester_uid == target.requester_uid)
        .unwrap();
    assert_eq!(
        manager
            .authorize_grant_use(
                &target_grant.delegation_uid,
                &target_credential,
                &target.requester_uid,
                &target.instance_uid,
                "fs.read",
                OperationId::CapabilityShow,
                "fs",
                "removed-policy.txt",
                0,
            )
            .unwrap_err()
            .reason,
        AuthorizationDenialReason::GrantRevoked
    );

    let unrelated_grant = grants
        .iter()
        .find(|grant| grant.requester_uid == unrelated.requester_uid)
        .unwrap();
    assert!(
        manager
            .authorize_grant_use(
                &unrelated_grant.delegation_uid,
                &unrelated_credential,
                &unrelated.requester_uid,
                &unrelated.instance_uid,
                "fs.read",
                OperationId::CapabilityShow,
                "fs",
                "unrelated-policy.txt",
                0,
            )
            .is_ok()
    );
}

#[test]
fn grant_use_revalidates_current_policy_and_reports_explicit_denial() {
    let mut manager = CapabilityManager::new();
    let resource_manager = ResourceManager::new();

    let service = manager.register_service_requester("ServiceB").unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: service.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: false,
            can_create_children: true,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(Capability::new(
        "fs.read",
        "FS Read",
        "Read filesystem",
        "FSService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    ));

    let decision = manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: service.requester_uid.clone(),
                requester_instance_uid: service.instance_uid.clone(),
                capability_id: "fs.read".to_string(),
                operation_id: OperationId::CapabilityShow,
                resource_scope: ResourceScope::exact("fs".to_string(), "data.txt".to_string())
                    .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 5,
                },
            },
            &resource_manager,
        )
        .unwrap();
    let pending = match decision {
        AuthorizationDecision::RequiresApproval(p) => p,
        other => panic!("expected RequiresApproval, got {other:?}"),
    };

    let grant = manager.approve_pending_capability(&pending, 100).unwrap();
    let credential = mint_test_credential(&mut manager, &service);
    assert_eq!(manager.active_grants_count(), 1);

    // Initial use is authorized
    let auth = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &service.requester_uid,
        &service.instance_uid,
        "fs.read",
        OperationId::CapabilityShow,
        "fs",
        "data.txt",
        100,
    );
    assert!(auth.is_ok());

    // Invalidate via policy update to version 2
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: service.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: false,
            can_create_children: true,
            policy_version: 2,
        })
        .unwrap();

    // Active grants for this requester are now invalidated
    assert_eq!(manager.active_grants_count(), 0);

    let denial = manager.authorize_grant_use(
        &grant.delegation_uid,
        &credential,
        &service.requester_uid,
        &service.instance_uid,
        "fs.read",
        OperationId::CapabilityShow,
        "fs",
        "data.txt",
        101,
    );
    assert_eq!(
        denial.unwrap_err().reason,
        AuthorizationDenialReason::GrantRevoked
    );
}

struct ManagedWorkerAuthorityFixture {
    manager: CapabilityManager,
    worker: RequesterIdentity,
    grant: crate::runtime::capability_manager::CapabilityGrant,
    credential: crate::runtime::identity_attestation_broker::SignedSessionCredential,
    binding: ProcessBinding,
}

fn managed_worker_authority_fixture(label: &str) -> ManagedWorkerAuthorityFixture {
    let mut manager = CapabilityManager::new();
    let resources = ResourceManager::new();

    let service = manager
        .register_service_requester(&format!("{label}-service"))
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: service.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: true,
            policy_version: 1,
        })
        .unwrap();

    let worker = manager
        .register_worker_requester(&service.requester_uid, &format!("{label}-worker"))
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: worker.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();

    manager.register_capability(
        Capability::new(
            "managed.workspace.write",
            "Managed Workspace Write",
            "Mutate managed worker workspace",
            "WorkspaceService",
            PermissionSet::from_slice(&[Permission::Write]),
            vec![],
        )
        .with_allowed_operations(&[OperationId::ProjectSet]),
    );

    let pending = match manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: worker.requester_uid.clone(),
                requester_instance_uid: worker.instance_uid.clone(),
                capability_id: "managed.workspace.write".to_string(),
                operation_id: OperationId::ProjectSet,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:managed".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 300,
                    max_uses: 4,
                },
            },
            &resources,
        )
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected managed worker approval, got {other:?}"),
    };

    let grant = manager.approve_pending_capability(&pending, 0).unwrap();
    let credential = mint_test_credential(&mut manager, &worker);
    let mut binding = ProcessBinding::new(
        ProcessBindingUid::new(format!("{label}-binding")).unwrap(),
        CapsuleUid::new(format!("{label}-capsule")).unwrap(),
        worker.requester_uid.clone(),
        worker.instance_uid.clone(),
        format!("{label}-runtime"),
        1000,
        format!("/user.slice/bear-worker-{label}-capsule.service"),
    )
    .unwrap();
    let communication_plan = WorkerCommunicationPlan::strict_for_capsule(&binding.capsule_uid);
    binding
        .bind_communication_plan(
            &communication_plan,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();

    ManagedWorkerAuthorityFixture {
        manager,
        worker,
        grant,
        credential,
        binding,
    }
}

fn managed_worker_evidence(
    fixture: &ManagedWorkerAuthorityFixture,
    capsule_uid: CapsuleUid,
    runtime_epoch_uid: &str,
    peer_uid: u32,
    cgroup: String,
    alive: bool,
    pidfd_pid: u32,
) -> KernelPeerEvidence {
    KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        capsule_uid,
        fixture.worker.requester_uid.clone(),
        fixture.worker.instance_uid.clone(),
        runtime_epoch_uid.to_string(),
        4242,
        peer_uid,
        peer_uid,
        cgroup,
        alive,
        pidfd_pid,
    )
}

fn managed_result_edge() -> CommunicationEdgeRequirement {
    CommunicationEdgeRequirement::new(
        CommunicationEndpointClass::UntrustedCapsuleTree,
        CommunicationEndpointClass::BearRuntime,
        CommunicationEdgeKind::ResultProposal,
    )
}

fn authorize_managed_fixture(
    fixture: &mut ManagedWorkerAuthorityFixture,
    evidence: &KernelPeerEvidence,
) -> Result<crate::runtime::capability_manager::AuthorizedGrantUse, AuthorizationDenial> {
    fixture
        .manager
        .authorize_managed_worker_grant_use_with_effect(
            &fixture.grant.delegation_uid,
            &fixture.credential,
            &fixture.worker.requester_uid,
            &fixture.worker.instance_uid,
            &fixture.grant.capability_id,
            fixture.grant.operation_id,
            "workspace",
            "project:managed",
            &[],
            &fixture.binding,
            evidence,
            &LinuxProcessEvidenceVerifier,
            &managed_result_edge(),
            0,
        )
}

#[test]
fn managed_worker_authority_valid_crypto_binding_and_policy_consumes_exactly_one_use() {
    let mut fixture = managed_worker_authority_fixture("managed-valid");
    let evidence = managed_worker_evidence(
        &fixture,
        fixture.binding.capsule_uid.clone(),
        fixture.binding.runtime_epoch_uid(),
        1000,
        fixture.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    let before = fixture.grant.remaining_uses;

    let authorized = authorize_managed_fixture(&mut fixture, &evidence).unwrap();

    assert_eq!(authorized.remaining_uses, before - 1);
    assert_eq!(
        fixture.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before - 1
    );
}

#[test]
fn managed_worker_authority_helper_in_same_cgroup_cannot_invent_missing_edge() {
    let mut fixture = managed_worker_authority_fixture("managed-helper-edge");
    let before = fixture.grant.remaining_uses;
    let descendant = managed_worker_evidence(
        &fixture,
        fixture.binding.capsule_uid.clone(),
        fixture.binding.runtime_epoch_uid(),
        1000,
        format!("{}/helper", fixture.binding.expected_control_group()),
        true,
        4242,
    );
    let undeclared = CommunicationEdgeRequirement::new(
        CommunicationEndpointClass::UntrustedCapsuleTree,
        CommunicationEndpointClass::BearRuntime,
        CommunicationEdgeKind::ProvenanceHostSide,
    );

    let denial = fixture
        .manager
        .authorize_managed_worker_grant_use_with_effect(
            &fixture.grant.delegation_uid,
            &fixture.credential,
            &fixture.worker.requester_uid,
            &fixture.worker.instance_uid,
            &fixture.grant.capability_id,
            fixture.grant.operation_id,
            "workspace",
            "project:managed",
            &[],
            &fixture.binding,
            &descendant,
            &LinuxProcessEvidenceVerifier,
            &undeclared,
            0,
        )
        .unwrap_err();

    assert_eq!(
        denial.reason,
        AuthorizationDenialReason::CommunicationEdgeDenied
    );
    assert_eq!(
        fixture.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );
}

#[test]
fn managed_worker_authority_valid_credential_outside_declared_edge_consumes_zero_uses() {
    let mut fixture = managed_worker_authority_fixture("managed-outside-edge");
    let before = fixture.grant.remaining_uses;
    let evidence = managed_worker_evidence(
        &fixture,
        fixture.binding.capsule_uid.clone(),
        fixture.binding.runtime_epoch_uid(),
        1000,
        fixture.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    let direct_statememory = CommunicationEdgeRequirement::new(
        CommunicationEndpointClass::UntrustedCapsuleTree,
        CommunicationEndpointClass::HostStateMemory,
        CommunicationEdgeKind::ResultProposal,
    );

    let denial = fixture
        .manager
        .authorize_managed_worker_grant_use_with_effect(
            &fixture.grant.delegation_uid,
            &fixture.credential,
            &fixture.worker.requester_uid,
            &fixture.worker.instance_uid,
            &fixture.grant.capability_id,
            fixture.grant.operation_id,
            "workspace",
            "project:managed",
            &[],
            &fixture.binding,
            &evidence,
            &LinuxProcessEvidenceVerifier,
            &direct_statememory,
            0,
        )
        .unwrap_err();

    assert_eq!(
        denial.reason,
        AuthorizationDenialReason::CommunicationEdgeDenied
    );
    assert_eq!(
        fixture.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );
}

#[test]
fn managed_worker_authority_rejects_unbound_or_stale_communication_session_without_consuming_use() {
    let mut fixture = managed_worker_authority_fixture("managed-stale-edge");
    let before = fixture.grant.remaining_uses;
    let evidence = managed_worker_evidence(
        &fixture,
        fixture.binding.capsule_uid.clone(),
        fixture.binding.runtime_epoch_uid(),
        1000,
        fixture.binding.expected_control_group().to_string(),
        true,
        4242,
    );

    let stale_binding = ProcessBinding::new(
        fixture.binding.binding_uid.clone(),
        fixture.binding.capsule_uid.clone(),
        fixture.worker.requester_uid.clone(),
        fixture.worker.instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        1000,
        fixture.binding.expected_control_group().to_string(),
    )
    .unwrap();

    let denial = fixture
        .manager
        .authorize_managed_worker_grant_use_with_effect(
            &fixture.grant.delegation_uid,
            &fixture.credential,
            &fixture.worker.requester_uid,
            &fixture.worker.instance_uid,
            &fixture.grant.capability_id,
            fixture.grant.operation_id,
            "workspace",
            "project:managed",
            &[],
            &stale_binding,
            &evidence,
            &LinuxProcessEvidenceVerifier,
            &managed_result_edge(),
            0,
        )
        .unwrap_err();

    assert_eq!(
        denial.reason,
        AuthorizationDenialReason::CommunicationBindingFailed
    );
    assert_eq!(
        fixture.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );
}

#[test]
fn managed_worker_authority_rejects_outside_or_second_capsule_without_consuming_use() {
    let mut fixture = managed_worker_authority_fixture("managed-capsule");
    let before = fixture.grant.remaining_uses;

    let outside = managed_worker_evidence(
        &fixture,
        fixture.binding.capsule_uid.clone(),
        fixture.binding.runtime_epoch_uid(),
        1000,
        "/user.slice/outside.service".to_string(),
        true,
        4242,
    );
    assert_eq!(
        authorize_managed_fixture(&mut fixture, &outside)
            .unwrap_err()
            .reason,
        AuthorizationDenialReason::ProcessBindingFailed
    );
    assert_eq!(
        fixture.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );

    let second_capsule = managed_worker_evidence(
        &fixture,
        CapsuleUid::new("second-capsule").unwrap(),
        fixture.binding.runtime_epoch_uid(),
        1000,
        fixture.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    assert_eq!(
        authorize_managed_fixture(&mut fixture, &second_capsule)
            .unwrap_err()
            .reason,
        AuthorizationDenialReason::ProcessBindingFailed
    );
    assert_eq!(
        fixture.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );
}

#[test]
fn managed_worker_authority_rejects_stale_dead_reused_uid_and_cgroup_evidence_without_consumption()
{
    let mut fixture = managed_worker_authority_fixture("managed-transform");
    let before = fixture.grant.remaining_uses;

    let cases = [
        managed_worker_evidence(
            &fixture,
            fixture.binding.capsule_uid.clone(),
            "prior-runtime",
            1000,
            fixture.binding.expected_control_group().to_string(),
            true,
            4242,
        ),
        managed_worker_evidence(
            &fixture,
            fixture.binding.capsule_uid.clone(),
            fixture.binding.runtime_epoch_uid(),
            1000,
            fixture.binding.expected_control_group().to_string(),
            false,
            4242,
        ),
        managed_worker_evidence(
            &fixture,
            fixture.binding.capsule_uid.clone(),
            fixture.binding.runtime_epoch_uid(),
            1000,
            fixture.binding.expected_control_group().to_string(),
            true,
            9001,
        ),
        managed_worker_evidence(
            &fixture,
            fixture.binding.capsule_uid.clone(),
            fixture.binding.runtime_epoch_uid(),
            2000,
            fixture.binding.expected_control_group().to_string(),
            true,
            4242,
        ),
        managed_worker_evidence(
            &fixture,
            fixture.binding.capsule_uid.clone(),
            fixture.binding.runtime_epoch_uid(),
            1000,
            "/user.slice/wrong-cgroup.service".to_string(),
            true,
            4242,
        ),
    ];

    for evidence in &cases {
        assert_eq!(
            authorize_managed_fixture(&mut fixture, evidence)
                .unwrap_err()
                .reason,
            AuthorizationDenialReason::ProcessBindingFailed
        );
        assert_eq!(
            fixture.manager.active_delegations_for_diagnostics()[0].remaining_uses,
            before
        );
    }
}

#[test]
fn managed_worker_authority_requires_binding_identity_to_match_requester_instance() {
    let mut fixture = managed_worker_authority_fixture("managed-identity");
    let before = fixture.grant.remaining_uses;
    let evidence = managed_worker_evidence(
        &fixture,
        fixture.binding.capsule_uid.clone(),
        fixture.binding.runtime_epoch_uid(),
        1000,
        fixture.binding.expected_control_group().to_string(),
        true,
        4242,
    );

    let mut identities = RequesterIdentityRegistry::new();
    let service = identities.register_service("other-service").unwrap();
    let other = identities
        .register_worker(&service.requester_uid, "other-worker")
        .unwrap();
    let wrong_binding = ProcessBinding::new(
        ProcessBindingUid::new("other-binding").unwrap(),
        fixture.binding.capsule_uid.clone(),
        other.requester_uid,
        other.instance_uid,
        fixture.binding.runtime_epoch_uid().to_string(),
        1000,
        fixture.binding.expected_control_group().to_string(),
    )
    .unwrap();

    let denial = fixture
        .manager
        .authorize_managed_worker_grant_use_with_effect(
            &fixture.grant.delegation_uid,
            &fixture.credential,
            &fixture.worker.requester_uid,
            &fixture.worker.instance_uid,
            &fixture.grant.capability_id,
            fixture.grant.operation_id,
            "workspace",
            "project:managed",
            &[],
            &wrong_binding,
            &evidence,
            &LinuxProcessEvidenceVerifier,
            &managed_result_edge(),
            0,
        )
        .unwrap_err();

    assert_eq!(
        denial.reason,
        AuthorizationDenialReason::ProcessBindingFailed
    );
    assert_eq!(
        fixture.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );
}

#[test]
fn managed_worker_authority_crypto_verification_precedes_process_binding() {
    let mut fixture = managed_worker_authority_fixture("managed-order");
    let before = fixture.grant.remaining_uses;
    let forged = fixture.credential.with_one_signature_bit_flipped_for_test();
    let bad_evidence = managed_worker_evidence(
        &fixture,
        CapsuleUid::new("wrong-capsule").unwrap(),
        "wrong-runtime",
        2000,
        "/wrong-cgroup".to_string(),
        false,
        9999,
    );

    let denial = fixture
        .manager
        .authorize_managed_worker_grant_use_with_effect(
            &fixture.grant.delegation_uid,
            &forged,
            &fixture.worker.requester_uid,
            &fixture.worker.instance_uid,
            &fixture.grant.capability_id,
            fixture.grant.operation_id,
            "workspace",
            "project:managed",
            &[],
            &fixture.binding,
            &bad_evidence,
            &LinuxProcessEvidenceVerifier,
            &managed_result_edge(),
            0,
        )
        .unwrap_err();

    assert_eq!(
        denial.reason,
        AuthorizationDenialReason::CryptographicVerificationFailed
    );
    assert_eq!(
        fixture.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before
    );
}

#[test]
fn managed_worker_authority_quarantine_lockdown_and_policy_reduction_override_valid_binding() {
    let mut quarantined = managed_worker_authority_fixture("managed-quarantine");
    let quarantine_evidence = managed_worker_evidence(
        &quarantined,
        quarantined.binding.capsule_uid.clone(),
        quarantined.binding.runtime_epoch_uid(),
        1000,
        quarantined.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    let before_quarantine = quarantined.grant.remaining_uses;
    quarantined
        .manager
        .quarantine_requester(&quarantined.worker.requester_uid);
    assert!(authorize_managed_fixture(&mut quarantined, &quarantine_evidence).is_err());
    assert_eq!(
        quarantined.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before_quarantine
    );

    let mut lockdown = managed_worker_authority_fixture("managed-lockdown");
    let lockdown_evidence = managed_worker_evidence(
        &lockdown,
        lockdown.binding.capsule_uid.clone(),
        lockdown.binding.runtime_epoch_uid(),
        1000,
        lockdown.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    let before_lockdown = lockdown.grant.remaining_uses;
    lockdown.manager.enter_lockdown();
    assert!(authorize_managed_fixture(&mut lockdown, &lockdown_evidence).is_err());
    assert_eq!(
        lockdown.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before_lockdown
    );

    let mut reduced = managed_worker_authority_fixture("managed-policy");
    let reduced_evidence = managed_worker_evidence(
        &reduced,
        reduced.binding.capsule_uid.clone(),
        reduced.binding.runtime_epoch_uid(),
        1000,
        reduced.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    let before_reduction = reduced.grant.remaining_uses;
    reduced
        .manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: reduced.worker.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 2,
        })
        .unwrap();
    assert!(authorize_managed_fixture(&mut reduced, &reduced_evidence).is_err());
    assert_eq!(
        reduced.manager.active_delegations_for_diagnostics()[0].remaining_uses,
        before_reduction
    );
}

#[test]
fn managed_worker_authority_unmanaged_compatibility_path_remains_process_binding_free() {
    let mut manager = CapabilityManager::new();
    let resources = ResourceManager::new();
    let requester = manager
        .register_service_requester("unmanaged-compatibility")
        .unwrap();
    manager
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    manager.register_capability(
        Capability::new(
            "unmanaged.workspace.write",
            "Unmanaged Workspace Write",
            "Compatibility authority path",
            "WorkspaceService",
            PermissionSet::from_slice(&[Permission::Write]),
            vec![],
        )
        .with_allowed_operations(&[OperationId::ProjectSet]),
    );
    let pending = match manager
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: requester.requester_uid.clone(),
                requester_instance_uid: requester.instance_uid.clone(),
                capability_id: "unmanaged.workspace.write".to_string(),
                operation_id: OperationId::ProjectSet,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:compat".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &resources,
        )
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval, got {other:?}"),
    };
    let grant = manager.approve_pending_capability(&pending, 0).unwrap();
    let credential = mint_test_credential(&mut manager, &requester);

    assert!(
        manager
            .authorize_grant_use_with_effect(
                &grant.delegation_uid,
                &credential,
                &requester.requester_uid,
                &requester.instance_uid,
                &grant.capability_id,
                grant.operation_id,
                "workspace",
                "project:compat",
                &[],
                0,
            )
            .is_ok()
    );
}
