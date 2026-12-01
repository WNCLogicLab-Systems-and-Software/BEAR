use std::fs;
use std::sync::Arc;

use super::clock::FakeClock;
use super::crypto_identity::{
    BrokerEpochUid, CryptoIdentityError, KeyId, PublicVerificationKey, SignatureBytes,
    SigningAlgorithm, TrustDomainId, crypto_identity_reason_code,
};
use super::file_signing_key_provider::FileSigningKeyProvider;
use super::grant_scope::{CanonicalGrantPayload, EffectBinding, ResourceScope};
use super::identity_attestation_broker::IdentityAttestationBroker;
use super::operation_registry::OperationId;
use super::requester_identity::RequesterIdentityRegistry;
use super::signing_key_provider::{InMemorySigningKeyProvider, SigningKeyProvider};

#[test]
fn crypto_identity_rejects_malformed_signature_and_public_key_lengths() {
    assert_eq!(
        SignatureBytes::from_untrusted(vec![0; 63]).unwrap_err(),
        CryptoIdentityError::MalformedSignature
    );
    assert_eq!(
        PublicVerificationKey::from_untrusted(vec![0; 31]).unwrap_err(),
        CryptoIdentityError::MalformedPublicKey
    );
}

#[test]
fn crypto_identity_reason_codes_are_stable_and_secret_free() {
    assert_eq!(
        crypto_identity_reason_code(CryptoIdentityError::RevokedKey),
        "revoked_key"
    );
    assert_eq!(
        crypto_identity_reason_code(CryptoIdentityError::BrokerEpochMismatch),
        "broker_epoch_mismatch"
    );
}

#[test]
fn signing_provider_signs_and_strictly_verifies_without_exposing_secret_material() {
    let provider = InMemorySigningKeyProvider::generate().unwrap();
    let message = b"BEAR-provider-test";
    let proof = provider.sign(message).unwrap();
    assert_eq!(proof.algorithm, SigningAlgorithm::Ed25519);
    provider
        .verify(&proof.key_id, message, &proof.signature)
        .unwrap();
    assert_eq!(
        format!("{provider:?}"),
        "InMemorySigningKeyProvider([REDACTED])"
    );
}

#[test]
fn signing_provider_rejects_forgery_mutation_unknown_and_revoked_keys() {
    let mut provider = InMemorySigningKeyProvider::generate().unwrap();
    let proof = provider.sign(b"message-a").unwrap();
    assert_eq!(
        provider
            .verify(&proof.key_id, b"message-b", &proof.signature)
            .unwrap_err(),
        CryptoIdentityError::SignatureInvalid
    );
    assert_eq!(
        provider
            .verify(
                &KeyId::new("bear-key-unknown").unwrap(),
                b"message-a",
                &proof.signature,
            )
            .unwrap_err(),
        CryptoIdentityError::UnknownKeyId
    );
    provider.rotate().unwrap();
    provider.revoke(&proof.key_id).unwrap();
    assert_eq!(
        provider
            .verify(&proof.key_id, b"message-a", &proof.signature)
            .unwrap_err(),
        CryptoIdentityError::RevokedKey
    );
}

#[test]
fn broker_credential_is_exact_to_requester_instance_session_epoch_and_ttl() {
    let clock = Arc::new(FakeClock::new(10_000, 1_800_000_000));
    let provider = InMemorySigningKeyProvider::generate().unwrap();
    let mut broker = IdentityAttestationBroker::new(Box::new(provider), clock.clone()).unwrap();
    let mut identities = RequesterIdentityRegistry::new();
    let identity = identities.register_service("credential-test").unwrap();
    let session = broker
        .establish_requester_session(&identity.requester_uid, &identity.instance_uid, 60)
        .unwrap();

    broker
        .verify_requester_credential(
            &identity.requester_uid,
            &identity.instance_uid,
            &session.session_binding_uid,
            &session.credential,
        )
        .unwrap();
    clock.advance_monotonic_only(60);
    assert_eq!(
        broker
            .verify_requester_credential(
                &identity.requester_uid,
                &identity.instance_uid,
                &session.session_binding_uid,
                &session.credential,
            )
            .unwrap_err(),
        CryptoIdentityError::CredentialExpired
    );
}

#[test]
fn broker_restart_rejects_pre_restart_credential_even_with_same_trust_root() {
    let path = std::env::temp_dir().join(format!(
        "workbenchos-broker-restart-{}.trust",
        std::process::id()
    ));
    let _ = fs::remove_file(&path);
    let first_provider = FileSigningKeyProvider::bootstrap(path.clone()).unwrap();
    let clock = Arc::new(FakeClock::new(20_000, 1_800_000_000));
    let mut first =
        IdentityAttestationBroker::new(Box::new(first_provider), clock.clone()).unwrap();
    let mut identities = RequesterIdentityRegistry::new();
    let identity = identities.register_service("restart-test").unwrap();
    let session = first
        .establish_requester_session(&identity.requester_uid, &identity.instance_uid, 60)
        .unwrap();

    let second_provider = FileSigningKeyProvider::load(path.clone()).unwrap();
    let second = IdentityAttestationBroker::new(Box::new(second_provider), clock).unwrap();
    assert_eq!(
        second
            .verify_requester_credential(
                &identity.requester_uid,
                &identity.instance_uid,
                &session.session_binding_uid,
                &session.credential,
            )
            .unwrap_err(),
        CryptoIdentityError::BrokerEpochMismatch
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn broker_credential_rejects_wrong_identity_session_forgery_revocation_and_bad_ttl() {
    let clock = Arc::new(FakeClock::new(30_000, 1_800_000_000));
    let provider = InMemorySigningKeyProvider::generate().unwrap();
    let mut broker = IdentityAttestationBroker::new(Box::new(provider), clock).unwrap();
    let mut identities = RequesterIdentityRegistry::new();
    let identity = identities.register_service("credential-owner").unwrap();
    let other = identities.register_service("credential-other").unwrap();
    assert_eq!(
        broker
            .establish_requester_session(&identity.requester_uid, &identity.instance_uid, 0)
            .unwrap_err(),
        CryptoIdentityError::InvalidCredentialTtl
    );
    assert_eq!(
        broker
            .establish_requester_session(&identity.requester_uid, &identity.instance_uid, 301)
            .unwrap_err(),
        CryptoIdentityError::InvalidCredentialTtl
    );

    let session = broker
        .establish_requester_session(&identity.requester_uid, &identity.instance_uid, 300)
        .unwrap();
    assert_eq!(
        broker
            .verify_requester_credential(
                &other.requester_uid,
                &identity.instance_uid,
                &session.session_binding_uid,
                &session.credential,
            )
            .unwrap_err(),
        CryptoIdentityError::CredentialRequesterMismatch
    );
    assert_eq!(
        broker
            .verify_requester_credential(
                &identity.requester_uid,
                &other.instance_uid,
                &session.session_binding_uid,
                &session.credential,
            )
            .unwrap_err(),
        CryptoIdentityError::CredentialInstanceMismatch
    );
    let other_session = broker
        .establish_requester_session(&identity.requester_uid, &identity.instance_uid, 60)
        .unwrap();
    assert_eq!(
        broker
            .verify_requester_credential(
                &identity.requester_uid,
                &identity.instance_uid,
                &other_session.session_binding_uid,
                &session.credential,
            )
            .unwrap_err(),
        CryptoIdentityError::SessionBindingMismatch
    );
    let forged = session.credential.with_one_signature_bit_flipped_for_test();
    assert_eq!(
        broker
            .verify_requester_credential(
                &identity.requester_uid,
                &identity.instance_uid,
                &session.session_binding_uid,
                &forged,
            )
            .unwrap_err(),
        CryptoIdentityError::SignatureInvalid
    );

    broker.revoke_credential(other_session.credential.credential_uid());
    assert_eq!(
        broker
            .verify_requester_credential(
                &identity.requester_uid,
                &identity.instance_uid,
                &other_session.session_binding_uid,
                &other_session.credential,
            )
            .unwrap_err(),
        CryptoIdentityError::CredentialRevoked
    );

    let old_key = session.credential.key_id().clone();
    broker.rotate_signing_key().unwrap();
    broker
        .verify_requester_credential(
            &identity.requester_uid,
            &identity.instance_uid,
            &session.session_binding_uid,
            &session.credential,
        )
        .unwrap();
    broker.revoke_signing_key(&old_key).unwrap();
    assert_eq!(
        broker
            .verify_requester_credential(
                &identity.requester_uid,
                &identity.instance_uid,
                &session.session_binding_uid,
                &session.credential,
            )
            .unwrap_err(),
        CryptoIdentityError::RevokedKey
    );
}

fn canonical_test_delegation() -> (CanonicalGrantPayload, EffectBinding) {
    let mut identities = RequesterIdentityRegistry::new();
    let requester = identities
        .register_service("signed-delegation-test")
        .unwrap();
    let scope = ResourceScope::exact("rack".to_string(), "rack:10".to_string()).unwrap();
    let effect = EffectBinding::new(OperationId::CapabilityShow, scope.clone(), &[]);
    (
        CanonicalGrantPayload {
            delegation_uid: "delegation-signed-1".to_string(),
            authority_uid: "authority-signed-1".to_string(),
            requester_uid: requester.requester_uid,
            requester_instance_uid: requester.instance_uid,
            parent_delegation_uid: None,
            capability_id: "capability.read".to_string(),
            operation_id: OperationId::CapabilityShow,
            resource_scope: scope,
            policy_version: 7,
            granted_at: 1_800_000_000,
            expires_at: 1_800_000_060,
            issued_at_monotonic: 500_000_000_000,
            deadline_monotonic: 560_000_000_000,
            max_uses: 3,
        },
        effect,
    )
}

#[test]
fn signed_delegation_recomputes_fingerprint_and_rejects_authority_mutation() {
    let clock = Arc::new(FakeClock::new(40_000, 1_800_000_000));
    let provider = InMemorySigningKeyProvider::generate().unwrap();
    let broker = IdentityAttestationBroker::new(Box::new(provider), clock).unwrap();
    let (payload, effect) = canonical_test_delegation();
    let fingerprint = payload.fingerprint_with_effect(&effect);
    let proof = broker
        .sign_delegation(&payload, &effect, &fingerprint)
        .unwrap();
    broker
        .verify_delegation(&payload, &effect, &fingerprint, &proof)
        .unwrap();

    let (alternate, _) = canonical_test_delegation();
    let mut mutations = Vec::new();
    let mut changed = payload.clone();
    changed.requester_uid = alternate.requester_uid;
    mutations.push(("requester", changed));
    let mut changed = payload.clone();
    changed.requester_instance_uid = alternate.requester_instance_uid;
    mutations.push(("instance", changed));
    let mut changed = payload.clone();
    changed.delegation_uid.push_str("-changed");
    mutations.push(("delegation", changed));
    let mut changed = payload.clone();
    changed.authority_uid.push_str("-changed");
    mutations.push(("authority", changed));
    let mut changed = payload.clone();
    changed.parent_delegation_uid = Some("parent-changed".to_string());
    mutations.push(("parent", changed));
    let mut changed = payload.clone();
    changed.capability_id.push_str(".changed");
    mutations.push(("capability", changed));
    let mut changed = payload.clone();
    changed.operation_id = OperationId::ProjectSet;
    mutations.push(("operation", changed));
    let mut changed = payload.clone();
    changed.resource_scope =
        ResourceScope::exact("rack".to_string(), "rack:11".to_string()).unwrap();
    mutations.push(("scope", changed));
    let mut changed = payload.clone();
    changed.policy_version += 1;
    mutations.push(("policy", changed));
    let mut changed = payload.clone();
    changed.granted_at += 1;
    mutations.push(("granted-at", changed));
    let mut changed = payload.clone();
    changed.expires_at += 1;
    mutations.push(("expires-at", changed));
    let mut changed = payload.clone();
    changed.issued_at_monotonic += 1;
    mutations.push(("issued-monotonic", changed));
    let mut changed = payload.clone();
    changed.deadline_monotonic += 1;
    mutations.push(("deadline", changed));
    let mut changed = payload.clone();
    changed.max_uses += 1;
    mutations.push(("uses", changed));
    for (name, changed) in mutations {
        let changed_fingerprint = changed.fingerprint_with_effect(&effect);
        assert_eq!(
            broker
                .verify_delegation(&changed, &effect, &changed_fingerprint, &proof)
                .unwrap_err(),
            CryptoIdentityError::SignatureInvalid,
            "mutation {name} retained a valid signature"
        );
    }

    let changed_effect = EffectBinding::new(
        OperationId::CapabilityShow,
        payload.resource_scope.clone(),
        &[("mode", b"changed")],
    );
    assert_eq!(
        broker
            .verify_delegation(
                &payload,
                &changed_effect,
                &payload.fingerprint_with_effect(&changed_effect),
                &proof,
            )
            .unwrap_err(),
        CryptoIdentityError::SignatureInvalid
    );

    let mut forged = proof.clone();
    let mut signature = *forged.signature.as_bytes();
    signature[0] ^= 1;
    forged.signature = SignatureBytes::from_array(signature);
    assert_eq!(
        broker
            .verify_delegation(&payload, &effect, &fingerprint, &forged)
            .unwrap_err(),
        CryptoIdentityError::SignatureInvalid
    );

    let mut wrong_trust = proof.clone();
    wrong_trust.trust_domain_id = TrustDomainId::new("bear-trust-wrong").unwrap();
    assert_eq!(
        broker
            .verify_delegation(&payload, &effect, &fingerprint, &wrong_trust)
            .unwrap_err(),
        CryptoIdentityError::WrongTrustDomain
    );
    let mut wrong_epoch = proof.clone();
    wrong_epoch.broker_epoch_uid = BrokerEpochUid::new("bear-epoch-wrong").unwrap();
    assert_eq!(
        broker
            .verify_delegation(&payload, &effect, &fingerprint, &wrong_epoch)
            .unwrap_err(),
        CryptoIdentityError::BrokerEpochMismatch
    );
    let mut unknown_key = proof.clone();
    unknown_key.key_id = KeyId::new("bear-key-unknown").unwrap();
    assert_eq!(
        broker
            .verify_delegation(&payload, &effect, &fingerprint, &unknown_key)
            .unwrap_err(),
        CryptoIdentityError::UnknownKeyId
    );
}

#[test]
fn signed_delegation_rejects_stored_fingerprint_not_matching_canonical_material() {
    let clock = Arc::new(FakeClock::new(50_000, 1_800_000_000));
    let provider = InMemorySigningKeyProvider::generate().unwrap();
    let broker = IdentityAttestationBroker::new(Box::new(provider), clock).unwrap();
    let (payload, effect) = canonical_test_delegation();
    let fingerprint = payload.fingerprint_with_effect(&effect);
    let proof = broker
        .sign_delegation(&payload, &effect, &fingerprint)
        .unwrap();
    assert_eq!(
        broker
            .verify_delegation(&payload, &effect, &"0".repeat(64), &proof)
            .unwrap_err(),
        CryptoIdentityError::CanonicalFingerprintMismatch
    );
    assert_eq!(
        broker
            .sign_delegation(&payload, &effect, &"f".repeat(64))
            .unwrap_err(),
        CryptoIdentityError::CanonicalFingerprintMismatch
    );
}
