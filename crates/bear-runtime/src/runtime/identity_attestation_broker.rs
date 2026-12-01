use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::runtime::clock::Clock;
use crate::runtime::crypto_identity::{
    BrokerEpochUid, CredentialUid, CryptoIdentityError, KeyId, SessionBindingUid, SignatureBytes,
    SigningAlgorithm, TrustDomainId,
};
use crate::runtime::grant_scope::{CanonicalGrantPayload, EffectBinding};
use crate::runtime::requester_identity::{RequesterInstanceUid, RequesterUid};
use crate::runtime::signing_key_provider::{KeyRotation, SigningKeyProvider};

const CREDENTIAL_DOMAIN: &[u8] = b"BEAR-REQUESTER-CREDENTIAL-V1";
const CREDENTIAL_SCHEMA: u16 = 1;
const MAX_CREDENTIAL_TTL_SECONDS: u32 = 300;
const DELEGATION_DOMAIN: &[u8] = b"BEAR-SIGNED-DELEGATION-V1";
const DELEGATION_SCHEMA: u16 = 1;

#[derive(Clone)]
pub struct SignedSessionCredential {
    pub(crate) schema: u16,
    pub(crate) algorithm: SigningAlgorithm,
    pub(crate) trust_domain_id: TrustDomainId,
    pub(crate) key_id: KeyId,
    pub(crate) broker_epoch_uid: BrokerEpochUid,
    pub(crate) credential_uid: CredentialUid,
    pub(crate) requester_uid: RequesterUid,
    pub(crate) requester_instance_uid: RequesterInstanceUid,
    pub(crate) session_binding_uid: SessionBindingUid,
    pub(crate) issued_monotonic_nanos: u64,
    pub(crate) deadline_monotonic_nanos: u64,
    pub(crate) issued_wall_time_secs: u64,
    pub(crate) expires_wall_time_secs: u64,
    pub(crate) signature: SignatureBytes,
}

impl SignedSessionCredential {
    pub fn credential_uid(&self) -> &CredentialUid {
        &self.credential_uid
    }

    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    pub(crate) fn requester_uid(&self) -> &RequesterUid {
        &self.requester_uid
    }

    #[cfg(test)]
    pub(crate) fn with_one_signature_bit_flipped_for_test(&self) -> Self {
        let mut changed = self.clone();
        let mut bytes = *changed.signature.as_bytes();
        bytes[0] ^= 1;
        changed.signature = SignatureBytes::from_array(bytes);
        changed
    }
}

pub struct TrustedRequesterSession {
    pub session_binding_uid: SessionBindingUid,
    pub credential: SignedSessionCredential,
}

impl fmt::Debug for TrustedRequesterSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustedRequesterSession")
            .field("session_binding_uid", &self.session_binding_uid)
            .field("credential", &"[SIGNED CREDENTIAL]")
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialVerification {
    pub credential_uid: CredentialUid,
    pub key_id: KeyId,
    pub broker_epoch_uid: BrokerEpochUid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedDelegationProof {
    pub schema: u16,
    pub algorithm: SigningAlgorithm,
    pub trust_domain_id: TrustDomainId,
    pub key_id: KeyId,
    pub broker_epoch_uid: BrokerEpochUid,
    pub signature: SignatureBytes,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DelegationVerification {
    pub key_id: KeyId,
    pub broker_epoch_uid: BrokerEpochUid,
}

pub struct IdentityAttestationBroker {
    provider: Box<dyn SigningKeyProvider>,
    clock: Arc<dyn Clock>,
    broker_epoch_uid: BrokerEpochUid,
    revoked_credentials: HashSet<CredentialUid>,
    revoked_sessions: HashSet<SessionBindingUid>,
}

impl IdentityAttestationBroker {
    pub fn new(
        provider: Box<dyn SigningKeyProvider>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoIdentityError> {
        Ok(Self {
            provider,
            clock,
            broker_epoch_uid: BrokerEpochUid::new(random_identifier("bear-epoch")?)?,
            revoked_credentials: HashSet::new(),
            revoked_sessions: HashSet::new(),
        })
    }

    pub fn establish_requester_session(
        &mut self,
        requester_uid: &RequesterUid,
        requester_instance_uid: &RequesterInstanceUid,
        ttl_seconds: u32,
    ) -> Result<TrustedRequesterSession, CryptoIdentityError> {
        if ttl_seconds == 0 || ttl_seconds > MAX_CREDENTIAL_TTL_SECONDS {
            return Err(CryptoIdentityError::InvalidCredentialTtl);
        }
        let trust = self.provider.public_verification_metadata();
        let key_id = trust
            .current_key_id()
            .cloned()
            .ok_or(CryptoIdentityError::TrustRootUnavailable)?;
        let issued_monotonic_nanos = self.clock.monotonic_nanos();
        let deadline_monotonic_nanos = issued_monotonic_nanos
            .checked_add(u64::from(ttl_seconds).saturating_mul(1_000_000_000))
            .ok_or(CryptoIdentityError::InvalidCredentialTtl)?;
        let issued_wall_time_secs = self.clock.wall_time_secs();
        let credential_uid = CredentialUid::new(random_identifier("bear-credential")?)?;
        let session_binding_uid = SessionBindingUid::new(random_identifier("bear-session")?)?;
        let mut credential = SignedSessionCredential {
            schema: CREDENTIAL_SCHEMA,
            algorithm: SigningAlgorithm::Ed25519,
            trust_domain_id: trust.trust_domain_id,
            key_id,
            broker_epoch_uid: self.broker_epoch_uid.clone(),
            credential_uid,
            requester_uid: requester_uid.clone(),
            requester_instance_uid: requester_instance_uid.clone(),
            session_binding_uid: session_binding_uid.clone(),
            issued_monotonic_nanos,
            deadline_monotonic_nanos,
            issued_wall_time_secs,
            expires_wall_time_secs: issued_wall_time_secs.saturating_add(u64::from(ttl_seconds)),
            signature: SignatureBytes::from_array([0; 64]),
        };
        let canonical = credential_canonical_bytes(&credential)?;
        let signed = self.provider.sign(&canonical)?;
        if signed.algorithm != credential.algorithm || signed.key_id != credential.key_id {
            return Err(CryptoIdentityError::ProviderFailure);
        }
        credential.signature = signed.signature;
        Ok(TrustedRequesterSession {
            session_binding_uid,
            credential,
        })
    }

    pub fn verify_requester_credential(
        &self,
        expected_requester_uid: &RequesterUid,
        expected_instance_uid: &RequesterInstanceUid,
        expected_session_binding: &SessionBindingUid,
        credential: &SignedSessionCredential,
    ) -> Result<CredentialVerification, CryptoIdentityError> {
        if credential.schema != CREDENTIAL_SCHEMA {
            return Err(CryptoIdentityError::UnsupportedSchema);
        }
        if credential.algorithm != SigningAlgorithm::Ed25519 {
            return Err(CryptoIdentityError::UnsupportedAlgorithm);
        }
        let trust = self.provider.public_verification_metadata();
        if credential.trust_domain_id != trust.trust_domain_id {
            return Err(CryptoIdentityError::WrongTrustDomain);
        }
        if credential.broker_epoch_uid != self.broker_epoch_uid {
            return Err(CryptoIdentityError::BrokerEpochMismatch);
        }
        let canonical = credential_canonical_bytes(credential)?;
        self.provider
            .verify(&credential.key_id, &canonical, &credential.signature)?;
        if &credential.requester_uid != expected_requester_uid {
            return Err(CryptoIdentityError::CredentialRequesterMismatch);
        }
        if &credential.requester_instance_uid != expected_instance_uid {
            return Err(CryptoIdentityError::CredentialInstanceMismatch);
        }
        if &credential.session_binding_uid != expected_session_binding {
            return Err(CryptoIdentityError::SessionBindingMismatch);
        }
        if self.clock.monotonic_nanos() >= credential.deadline_monotonic_nanos {
            return Err(CryptoIdentityError::CredentialExpired);
        }
        if self
            .revoked_credentials
            .contains(&credential.credential_uid)
            || self
                .revoked_sessions
                .contains(&credential.session_binding_uid)
        {
            return Err(CryptoIdentityError::CredentialRevoked);
        }
        Ok(CredentialVerification {
            credential_uid: credential.credential_uid.clone(),
            key_id: credential.key_id.clone(),
            broker_epoch_uid: credential.broker_epoch_uid.clone(),
        })
    }

    pub fn revoke_credential(&mut self, credential_uid: &CredentialUid) -> bool {
        self.revoked_credentials.insert(credential_uid.clone())
    }

    pub fn revoke_session(&mut self, session_binding_uid: &SessionBindingUid) {
        self.revoked_sessions.insert(session_binding_uid.clone());
    }

    pub fn rotate_signing_key(&mut self) -> Result<KeyRotation, CryptoIdentityError> {
        self.provider.rotate()
    }

    pub fn revoke_signing_key(&mut self, key_id: &KeyId) -> Result<(), CryptoIdentityError> {
        self.provider.revoke(key_id)
    }

    pub fn broker_epoch_uid(&self) -> &BrokerEpochUid {
        &self.broker_epoch_uid
    }

    pub fn public_trust_bundle(&self) -> crate::runtime::crypto_identity::PublicTrustBundle {
        self.provider.public_verification_metadata()
    }

    pub fn sign_delegation(
        &self,
        payload: &CanonicalGrantPayload,
        effect: &EffectBinding,
        canonical_fingerprint: &str,
    ) -> Result<SignedDelegationProof, CryptoIdentityError> {
        if payload.fingerprint_with_effect(effect) != canonical_fingerprint {
            return Err(CryptoIdentityError::CanonicalFingerprintMismatch);
        }
        let trust = self.provider.public_verification_metadata();
        let key_id = trust
            .current_key_id()
            .cloned()
            .ok_or(CryptoIdentityError::TrustRootUnavailable)?;
        let mut proof = SignedDelegationProof {
            schema: DELEGATION_SCHEMA,
            algorithm: SigningAlgorithm::Ed25519,
            trust_domain_id: trust.trust_domain_id,
            key_id,
            broker_epoch_uid: self.broker_epoch_uid.clone(),
            signature: SignatureBytes::from_array([0; 64]),
        };
        let canonical = delegation_canonical_bytes(&proof, payload, effect)?;
        let signed = self.provider.sign(&canonical)?;
        if signed.algorithm != proof.algorithm || signed.key_id != proof.key_id {
            return Err(CryptoIdentityError::ProviderFailure);
        }
        proof.signature = signed.signature;
        Ok(proof)
    }

    pub fn verify_delegation(
        &self,
        payload: &CanonicalGrantPayload,
        effect: &EffectBinding,
        canonical_fingerprint: &str,
        proof: &SignedDelegationProof,
    ) -> Result<DelegationVerification, CryptoIdentityError> {
        if payload.fingerprint_with_effect(effect) != canonical_fingerprint {
            return Err(CryptoIdentityError::CanonicalFingerprintMismatch);
        }
        if proof.schema != DELEGATION_SCHEMA {
            return Err(CryptoIdentityError::UnsupportedSchema);
        }
        if proof.algorithm != SigningAlgorithm::Ed25519 {
            return Err(CryptoIdentityError::UnsupportedAlgorithm);
        }
        let trust = self.provider.public_verification_metadata();
        if proof.trust_domain_id != trust.trust_domain_id {
            return Err(CryptoIdentityError::WrongTrustDomain);
        }
        if proof.broker_epoch_uid != self.broker_epoch_uid {
            return Err(CryptoIdentityError::BrokerEpochMismatch);
        }
        let canonical = delegation_canonical_bytes(proof, payload, effect)?;
        self.provider
            .verify(&proof.key_id, &canonical, &proof.signature)?;
        Ok(DelegationVerification {
            key_id: proof.key_id.clone(),
            broker_epoch_uid: proof.broker_epoch_uid.clone(),
        })
    }
}

fn credential_canonical_bytes(
    credential: &SignedSessionCredential,
) -> Result<Vec<u8>, CryptoIdentityError> {
    let mut bytes = Vec::with_capacity(512);
    push_bytes(&mut bytes, CREDENTIAL_DOMAIN)?;
    bytes.extend_from_slice(&credential.schema.to_be_bytes());
    bytes.push(match credential.algorithm {
        SigningAlgorithm::Ed25519 => 1,
    });
    push_bytes(&mut bytes, credential.trust_domain_id.as_str().as_bytes())?;
    push_bytes(&mut bytes, credential.key_id.as_str().as_bytes())?;
    push_bytes(&mut bytes, credential.broker_epoch_uid.as_str().as_bytes())?;
    push_bytes(&mut bytes, credential.credential_uid.as_str().as_bytes())?;
    push_bytes(&mut bytes, credential.requester_uid.as_str().as_bytes())?;
    push_bytes(
        &mut bytes,
        credential.requester_instance_uid.as_str().as_bytes(),
    )?;
    push_bytes(
        &mut bytes,
        credential.session_binding_uid.as_str().as_bytes(),
    )?;
    bytes.extend_from_slice(&credential.issued_monotonic_nanos.to_be_bytes());
    bytes.extend_from_slice(&credential.deadline_monotonic_nanos.to_be_bytes());
    bytes.extend_from_slice(&credential.issued_wall_time_secs.to_be_bytes());
    bytes.extend_from_slice(&credential.expires_wall_time_secs.to_be_bytes());
    Ok(bytes)
}

fn push_bytes(output: &mut Vec<u8>, value: &[u8]) -> Result<(), CryptoIdentityError> {
    let length: u32 = value
        .len()
        .try_into()
        .map_err(|_| CryptoIdentityError::ProviderFailure)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

fn delegation_canonical_bytes(
    proof: &SignedDelegationProof,
    payload: &CanonicalGrantPayload,
    effect: &EffectBinding,
) -> Result<Vec<u8>, CryptoIdentityError> {
    let grant_bytes = payload.canonical_bytes();
    let effect_bytes = effect.canonical_bytes();
    let mut bytes = Vec::with_capacity(512 + grant_bytes.len() + effect_bytes.len());
    push_bytes(&mut bytes, DELEGATION_DOMAIN)?;
    bytes.extend_from_slice(&proof.schema.to_be_bytes());
    bytes.push(match proof.algorithm {
        SigningAlgorithm::Ed25519 => 1,
    });
    push_bytes(&mut bytes, proof.trust_domain_id.as_str().as_bytes())?;
    push_bytes(&mut bytes, proof.key_id.as_str().as_bytes())?;
    push_bytes(&mut bytes, proof.broker_epoch_uid.as_str().as_bytes())?;
    push_bytes(&mut bytes, &grant_bytes)?;
    push_bytes(&mut bytes, &effect_bytes)?;
    Ok(bytes)
}

fn random_identifier(prefix: &str) -> Result<String, CryptoIdentityError> {
    let mut random = Zeroizing::new([0_u8; 16]);
    getrandom::fill(random.as_mut()).map_err(|_| CryptoIdentityError::ProviderFailure)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(prefix.len() + 1 + random.len() * 2);
    output.push_str(prefix);
    output.push('-');
    for byte in random.iter() {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(output)
}
