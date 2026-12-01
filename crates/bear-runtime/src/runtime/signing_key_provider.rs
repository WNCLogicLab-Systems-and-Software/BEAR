use std::collections::HashMap;
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::runtime::crypto_identity::{
    CryptoIdentityError, KeyId, PublicTrustBundle, PublicVerificationKey,
    PublicVerificationKeyMetadata, SignatureBytes, SigningAlgorithm, TrustDomainId,
    VerificationKeyState,
};

const KEY_ID_DOMAIN: &[u8] = b"BEAR-ED25519-KEY-ID-V1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderSignature {
    pub algorithm: SigningAlgorithm,
    pub key_id: KeyId,
    pub signature: SignatureBytes,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyRotation {
    pub previous_key_id: KeyId,
    pub current_key_id: KeyId,
}

pub trait SigningKeyProvider: Send + Sync {
    fn sign(&self, canonical_bytes: &[u8]) -> Result<ProviderSignature, CryptoIdentityError>;

    fn verify(
        &self,
        key_id: &KeyId,
        canonical_bytes: &[u8],
        signature: &SignatureBytes,
    ) -> Result<(), CryptoIdentityError>;

    fn public_verification_metadata(&self) -> PublicTrustBundle;

    fn rotate(&mut self) -> Result<KeyRotation, CryptoIdentityError>;

    fn revoke(&mut self, key_id: &KeyId) -> Result<(), CryptoIdentityError>;
}

pub struct InMemorySigningKeyProvider {
    trust_domain_id: TrustDomainId,
    current_key_id: KeyId,
    current_signing_key: SigningKey,
    keys: HashMap<KeyId, PublicVerificationKeyMetadata>,
}

impl fmt::Debug for InMemorySigningKeyProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("InMemorySigningKeyProvider([REDACTED])")
    }
}

impl InMemorySigningKeyProvider {
    pub fn generate() -> Result<Self, CryptoIdentityError> {
        let signing_key = generate_signing_key()?;
        let trust_domain_id = TrustDomainId::new(format!(
            "bear-trust-{}",
            random_hex(16).map_err(|_| CryptoIdentityError::ProviderFailure)?
        ))?;
        let metadata = metadata_for_key(&signing_key, VerificationKeyState::CurrentSigning)?;
        let current_key_id = metadata.key_id.clone();
        let mut keys = HashMap::new();
        keys.insert(current_key_id.clone(), metadata);
        Ok(Self {
            trust_domain_id,
            current_key_id,
            current_signing_key: signing_key,
            keys,
        })
    }
}

impl SigningKeyProvider for InMemorySigningKeyProvider {
    fn sign(&self, canonical_bytes: &[u8]) -> Result<ProviderSignature, CryptoIdentityError> {
        let metadata = self
            .keys
            .get(&self.current_key_id)
            .ok_or(CryptoIdentityError::TrustRootUnavailable)?;
        if metadata.state != VerificationKeyState::CurrentSigning {
            return Err(CryptoIdentityError::TrustRootUnavailable);
        }
        let signature: Signature = self.current_signing_key.sign(canonical_bytes);
        Ok(ProviderSignature {
            algorithm: SigningAlgorithm::Ed25519,
            key_id: self.current_key_id.clone(),
            signature: SignatureBytes::from_array(signature.to_bytes()),
        })
    }

    fn verify(
        &self,
        key_id: &KeyId,
        canonical_bytes: &[u8],
        signature: &SignatureBytes,
    ) -> Result<(), CryptoIdentityError> {
        let metadata = self
            .keys
            .get(key_id)
            .ok_or(CryptoIdentityError::UnknownKeyId)?;
        if metadata.state == VerificationKeyState::Revoked {
            return Err(CryptoIdentityError::RevokedKey);
        }
        let verifying_key = VerifyingKey::from_bytes(metadata.public_key.as_bytes())
            .map_err(|_| CryptoIdentityError::MalformedPublicKey)?;
        let signature = Signature::from_bytes(signature.as_bytes());
        verifying_key
            .verify_strict(canonical_bytes, &signature)
            .map_err(|_| CryptoIdentityError::SignatureInvalid)
    }

    fn public_verification_metadata(&self) -> PublicTrustBundle {
        let mut keys = self.keys.values().cloned().collect::<Vec<_>>();
        keys.sort_by(|left, right| left.key_id.cmp(&right.key_id));
        PublicTrustBundle {
            trust_domain_id: self.trust_domain_id.clone(),
            keys,
        }
    }

    fn rotate(&mut self) -> Result<KeyRotation, CryptoIdentityError> {
        let signing_key = generate_signing_key()?;
        let metadata = metadata_for_key(&signing_key, VerificationKeyState::CurrentSigning)?;
        let previous_key_id = self.current_key_id.clone();
        if let Some(previous) = self.keys.get_mut(&previous_key_id) {
            if previous.state != VerificationKeyState::Revoked {
                previous.state = VerificationKeyState::TrustedVerification;
            }
        }
        self.current_key_id = metadata.key_id.clone();
        self.current_signing_key = signing_key;
        self.keys.insert(metadata.key_id.clone(), metadata);
        Ok(KeyRotation {
            previous_key_id,
            current_key_id: self.current_key_id.clone(),
        })
    }

    fn revoke(&mut self, key_id: &KeyId) -> Result<(), CryptoIdentityError> {
        if key_id == &self.current_key_id {
            return Err(CryptoIdentityError::ProviderFailure);
        }
        let metadata = self
            .keys
            .get_mut(key_id)
            .ok_or(CryptoIdentityError::UnknownKeyId)?;
        metadata.state = VerificationKeyState::Revoked;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct UnavailableSigningKeyProvider;

impl SigningKeyProvider for UnavailableSigningKeyProvider {
    fn sign(&self, _canonical_bytes: &[u8]) -> Result<ProviderSignature, CryptoIdentityError> {
        Err(CryptoIdentityError::TrustRootUnavailable)
    }

    fn verify(
        &self,
        _key_id: &KeyId,
        _canonical_bytes: &[u8],
        _signature: &SignatureBytes,
    ) -> Result<(), CryptoIdentityError> {
        Err(CryptoIdentityError::TrustRootUnavailable)
    }

    fn public_verification_metadata(&self) -> PublicTrustBundle {
        PublicTrustBundle {
            trust_domain_id: TrustDomainId::new("bear-trust-unavailable")
                .expect("static unavailable trust domain is valid"),
            keys: Vec::new(),
        }
    }

    fn rotate(&mut self) -> Result<KeyRotation, CryptoIdentityError> {
        Err(CryptoIdentityError::TrustRootUnavailable)
    }

    fn revoke(&mut self, _key_id: &KeyId) -> Result<(), CryptoIdentityError> {
        Err(CryptoIdentityError::TrustRootUnavailable)
    }
}

pub(crate) fn derive_key_id(public_key: &[u8; 32]) -> Result<KeyId, CryptoIdentityError> {
    let mut hasher = Sha256::new();
    hasher.update(KEY_ID_DOMAIN);
    hasher.update(public_key);
    KeyId::new(format!("bear-key-{}", hex_lower(&hasher.finalize())))
}

fn metadata_for_key(
    signing_key: &SigningKey,
    state: VerificationKeyState,
) -> Result<PublicVerificationKeyMetadata, CryptoIdentityError> {
    let public_key = signing_key.verifying_key().to_bytes();
    Ok(PublicVerificationKeyMetadata {
        key_id: derive_key_id(&public_key)?,
        algorithm: SigningAlgorithm::Ed25519,
        public_key: PublicVerificationKey::from_array(public_key),
        state,
    })
}

fn generate_signing_key() -> Result<SigningKey, CryptoIdentityError> {
    let mut seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| CryptoIdentityError::ProviderFailure)?;
    Ok(SigningKey::from_bytes(&seed))
}

fn random_hex(bytes: usize) -> Result<String, getrandom::Error> {
    let mut random = Zeroizing::new(vec![0_u8; bytes]);
    getrandom::fill(random.as_mut_slice())?;
    Ok(hex_lower(&random))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
