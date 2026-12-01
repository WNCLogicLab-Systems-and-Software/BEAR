use std::fmt;

const MAX_PUBLIC_IDENTIFIER_BYTES: usize = 128;

macro_rules! public_identifier {
    ($name:ident) => {
        #[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(String);

        impl $name {
            pub(crate) fn new(value: impl Into<String>) -> Result<Self, CryptoIdentityError> {
                let value = value.into();
                validate_public_identifier(&value)?;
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

public_identifier!(TrustDomainId);
public_identifier!(KeyId);
public_identifier!(BrokerEpochUid);
public_identifier!(SessionBindingUid);
public_identifier!(CredentialUid);

fn validate_public_identifier(value: &str) -> Result<(), CryptoIdentityError> {
    if value.is_empty()
        || value.len() > MAX_PUBLIC_IDENTIFIER_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(CryptoIdentityError::InvalidIdentifier);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningAlgorithm {
    Ed25519,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationKeyState {
    CurrentSigning,
    TrustedVerification,
    Revoked,
}

#[derive(Clone, Eq, PartialEq)]
pub struct SignatureBytes([u8; 64]);

impl SignatureBytes {
    pub fn from_untrusted(bytes: Vec<u8>) -> Result<Self, CryptoIdentityError> {
        let bytes: [u8; 64] = bytes
            .try_into()
            .map_err(|_| CryptoIdentityError::MalformedSignature)?;
        Ok(Self(bytes))
    }

    pub(crate) fn from_array(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SignatureBytes([PUBLIC SIGNATURE])")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct PublicVerificationKey([u8; 32]);

impl PublicVerificationKey {
    pub fn from_untrusted(bytes: Vec<u8>) -> Result<Self, CryptoIdentityError> {
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| CryptoIdentityError::MalformedPublicKey)?;
        Ok(Self(bytes))
    }

    pub(crate) fn from_array(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for PublicVerificationKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublicVerificationKey([PUBLIC KEY])")
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicVerificationKeyMetadata {
    pub key_id: KeyId,
    pub algorithm: SigningAlgorithm,
    pub public_key: PublicVerificationKey,
    pub state: VerificationKeyState,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicTrustBundle {
    pub trust_domain_id: TrustDomainId,
    pub keys: Vec<PublicVerificationKeyMetadata>,
}

impl PublicTrustBundle {
    pub fn current_key_id(&self) -> Option<&KeyId> {
        self.keys
            .iter()
            .find(|key| key.state == VerificationKeyState::CurrentSigning)
            .map(|key| &key.key_id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoIdentityError {
    InvalidIdentifier,
    InvalidCredentialTtl,
    TrustRootUnavailable,
    TrustRootMissing,
    TrustRootCorrupt,
    UnsupportedSchema,
    UnsupportedAlgorithm,
    UnknownKeyId,
    RevokedKey,
    MalformedPublicKey,
    MalformedSignature,
    SignatureInvalid,
    WrongTrustDomain,
    BrokerEpochMismatch,
    CredentialExpired,
    CredentialRevoked,
    CredentialRequesterMismatch,
    CredentialInstanceMismatch,
    SessionBindingMismatch,
    CanonicalFingerprintMismatch,
    DelegationPayloadMismatch,
    ProviderFailure,
}

pub const fn crypto_identity_reason_code(error: CryptoIdentityError) -> &'static str {
    match error {
        CryptoIdentityError::InvalidIdentifier => "invalid_identifier",
        CryptoIdentityError::InvalidCredentialTtl => "invalid_credential_ttl",
        CryptoIdentityError::TrustRootUnavailable => "trust_root_unavailable",
        CryptoIdentityError::TrustRootMissing => "trust_root_missing",
        CryptoIdentityError::TrustRootCorrupt => "trust_root_corrupt",
        CryptoIdentityError::UnsupportedSchema => "unsupported_schema",
        CryptoIdentityError::UnsupportedAlgorithm => "unsupported_algorithm",
        CryptoIdentityError::UnknownKeyId => "unknown_key_id",
        CryptoIdentityError::RevokedKey => "revoked_key",
        CryptoIdentityError::MalformedPublicKey => "malformed_public_key",
        CryptoIdentityError::MalformedSignature => "malformed_signature",
        CryptoIdentityError::SignatureInvalid => "signature_invalid",
        CryptoIdentityError::WrongTrustDomain => "wrong_trust_domain",
        CryptoIdentityError::BrokerEpochMismatch => "broker_epoch_mismatch",
        CryptoIdentityError::CredentialExpired => "credential_expired",
        CryptoIdentityError::CredentialRevoked => "credential_revoked",
        CryptoIdentityError::CredentialRequesterMismatch => "credential_requester_mismatch",
        CryptoIdentityError::CredentialInstanceMismatch => "credential_instance_mismatch",
        CryptoIdentityError::SessionBindingMismatch => "session_binding_mismatch",
        CryptoIdentityError::CanonicalFingerprintMismatch => "canonical_fingerprint_mismatch",
        CryptoIdentityError::DelegationPayloadMismatch => "delegation_payload_mismatch",
        CryptoIdentityError::ProviderFailure => "provider_failure",
    }
}
