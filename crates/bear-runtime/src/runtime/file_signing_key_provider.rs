use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::runtime::crypto_identity::{
    CryptoIdentityError, KeyId, PublicTrustBundle, PublicVerificationKey,
    PublicVerificationKeyMetadata, SignatureBytes, SigningAlgorithm, TrustDomainId,
    VerificationKeyState,
};
use crate::runtime::signing_key_provider::{
    KeyRotation, ProviderSignature, SigningKeyProvider, derive_key_id,
};

const TRUST_ROOT_MAGIC: &[u8; 16] = b"BEAR-TRUST-ROOT!";
const TRUST_ROOT_SCHEMA: u16 = 1;
const MAX_TRUST_ROOT_BYTES: usize = 65_536;
const MAX_KEYS: usize = 256;

pub struct FileSigningKeyProvider {
    path: PathBuf,
    trust_domain_id: TrustDomainId,
    current_key_id: KeyId,
    current_signing_key: SigningKey,
    keys: HashMap<KeyId, PublicVerificationKeyMetadata>,
}

impl fmt::Debug for FileSigningKeyProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FileSigningKeyProvider([REDACTED])")
    }
}

impl FileSigningKeyProvider {
    pub fn bootstrap(path: PathBuf) -> Result<Self, CryptoIdentityError> {
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(CryptoIdentityError::ProviderFailure),
            Ok(_) => return Err(CryptoIdentityError::TrustRootCorrupt),
        }

        let signing_key = generate_signing_key()?;
        let trust_domain_id = TrustDomainId::new(format!(
            "bear-trust-{}",
            random_hex(16).map_err(|_| CryptoIdentityError::ProviderFailure)?
        ))?;
        let metadata = metadata_for_key(&signing_key, VerificationKeyState::CurrentSigning)?;
        let current_key_id = metadata.key_id.clone();
        let mut keys = HashMap::new();
        keys.insert(current_key_id.clone(), metadata);

        let provider = Self {
            path,
            trust_domain_id,
            current_key_id,
            current_signing_key: signing_key,
            keys,
        };
        let bytes = encode_record(
            &provider.trust_domain_id,
            &provider.current_signing_key,
            &provider.current_key_id,
            &provider.keys,
        )?;
        write_atomic(&provider.path, &bytes, false)?;
        Ok(provider)
    }

    pub fn load(path: PathBuf) -> Result<Self, CryptoIdentityError> {
        let bytes = read_record(&path)?;
        decode_record(path, &bytes)
    }

    fn persist_candidate(
        &self,
        signing_key: &SigningKey,
        current_key_id: &KeyId,
        keys: &HashMap<KeyId, PublicVerificationKeyMetadata>,
    ) -> Result<(), CryptoIdentityError> {
        let bytes = encode_record(&self.trust_domain_id, signing_key, current_key_id, keys)?;
        write_atomic(&self.path, &bytes, true)
    }
}

impl SigningKeyProvider for FileSigningKeyProvider {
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
        let mut candidate_keys = self.keys.clone();
        if let Some(previous) = candidate_keys.get_mut(&previous_key_id) {
            if previous.state != VerificationKeyState::Revoked {
                previous.state = VerificationKeyState::TrustedVerification;
            }
        }
        candidate_keys.insert(metadata.key_id.clone(), metadata.clone());
        self.persist_candidate(&signing_key, &metadata.key_id, &candidate_keys)?;

        self.current_signing_key = signing_key;
        self.current_key_id = metadata.key_id;
        self.keys = candidate_keys;
        Ok(KeyRotation {
            previous_key_id,
            current_key_id: self.current_key_id.clone(),
        })
    }

    fn revoke(&mut self, key_id: &KeyId) -> Result<(), CryptoIdentityError> {
        if key_id == &self.current_key_id {
            return Err(CryptoIdentityError::ProviderFailure);
        }
        let mut candidate_keys = self.keys.clone();
        let metadata = candidate_keys
            .get_mut(key_id)
            .ok_or(CryptoIdentityError::UnknownKeyId)?;
        metadata.state = VerificationKeyState::Revoked;
        self.persist_candidate(
            &self.current_signing_key,
            &self.current_key_id,
            &candidate_keys,
        )?;
        self.keys = candidate_keys;
        Ok(())
    }
}

fn generate_signing_key() -> Result<SigningKey, CryptoIdentityError> {
    let mut seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| CryptoIdentityError::ProviderFailure)?;
    Ok(SigningKey::from_bytes(&seed))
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

fn encode_record(
    trust_domain_id: &TrustDomainId,
    signing_key: &SigningKey,
    current_key_id: &KeyId,
    keys: &HashMap<KeyId, PublicVerificationKeyMetadata>,
) -> Result<Zeroizing<Vec<u8>>, CryptoIdentityError> {
    if keys.is_empty() || keys.len() > MAX_KEYS {
        return Err(CryptoIdentityError::TrustRootCorrupt);
    }
    let mut output = Zeroizing::new(Vec::with_capacity(256 + keys.len() * 192));
    output.extend_from_slice(TRUST_ROOT_MAGIC);
    output.extend_from_slice(&TRUST_ROOT_SCHEMA.to_be_bytes());
    push_string(&mut output, trust_domain_id.as_str())?;
    push_string(&mut output, current_key_id.as_str())?;
    output.extend_from_slice(&signing_key.to_bytes());

    let mut ordered = keys.values().collect::<Vec<_>>();
    ordered.sort_by(|left, right| left.key_id.cmp(&right.key_id));
    output.extend_from_slice(&(ordered.len() as u16).to_be_bytes());
    for metadata in ordered {
        push_string(&mut output, metadata.key_id.as_str())?;
        output.push(match metadata.algorithm {
            SigningAlgorithm::Ed25519 => 1,
        });
        output.push(match metadata.state {
            VerificationKeyState::CurrentSigning => 1,
            VerificationKeyState::TrustedVerification => 2,
            VerificationKeyState::Revoked => 3,
        });
        output.extend_from_slice(metadata.public_key.as_bytes());
    }
    if output.len() > MAX_TRUST_ROOT_BYTES {
        return Err(CryptoIdentityError::TrustRootCorrupt);
    }
    Ok(output)
}

fn decode_record(
    path: PathBuf,
    bytes: &[u8],
) -> Result<FileSigningKeyProvider, CryptoIdentityError> {
    let mut cursor = RecordCursor::new(bytes);
    if cursor.take(TRUST_ROOT_MAGIC.len())? != TRUST_ROOT_MAGIC {
        return Err(CryptoIdentityError::TrustRootCorrupt);
    }
    if cursor.read_u16()? != TRUST_ROOT_SCHEMA {
        return Err(CryptoIdentityError::TrustRootCorrupt);
    }
    let trust_domain_id = TrustDomainId::new(cursor.read_string()?)
        .map_err(|_| CryptoIdentityError::TrustRootCorrupt)?;
    let current_key_id =
        KeyId::new(cursor.read_string()?).map_err(|_| CryptoIdentityError::TrustRootCorrupt)?;
    let mut seed = Zeroizing::new([0_u8; 32]);
    seed.copy_from_slice(cursor.take(32)?);
    let signing_key = SigningKey::from_bytes(&seed);
    let count = usize::from(cursor.read_u16()?);
    if count == 0 || count > MAX_KEYS {
        return Err(CryptoIdentityError::TrustRootCorrupt);
    }
    let mut keys = HashMap::new();
    let mut current_count = 0_usize;
    for _ in 0..count {
        let key_id =
            KeyId::new(cursor.read_string()?).map_err(|_| CryptoIdentityError::TrustRootCorrupt)?;
        if cursor.read_u8()? != 1 {
            return Err(CryptoIdentityError::TrustRootCorrupt);
        }
        let state = match cursor.read_u8()? {
            1 => {
                current_count += 1;
                VerificationKeyState::CurrentSigning
            }
            2 => VerificationKeyState::TrustedVerification,
            3 => VerificationKeyState::Revoked,
            _ => return Err(CryptoIdentityError::TrustRootCorrupt),
        };
        let public_bytes: [u8; 32] = cursor
            .take(32)?
            .try_into()
            .map_err(|_| CryptoIdentityError::TrustRootCorrupt)?;
        VerifyingKey::from_bytes(&public_bytes)
            .map_err(|_| CryptoIdentityError::TrustRootCorrupt)?;
        if derive_key_id(&public_bytes).map_err(|_| CryptoIdentityError::TrustRootCorrupt)?
            != key_id
        {
            return Err(CryptoIdentityError::TrustRootCorrupt);
        }
        let metadata = PublicVerificationKeyMetadata {
            key_id: key_id.clone(),
            algorithm: SigningAlgorithm::Ed25519,
            public_key: PublicVerificationKey::from_array(public_bytes),
            state,
        };
        if keys.insert(key_id, metadata).is_some() {
            return Err(CryptoIdentityError::TrustRootCorrupt);
        }
    }
    if !cursor.is_finished() || current_count != 1 {
        return Err(CryptoIdentityError::TrustRootCorrupt);
    }
    let current_metadata = keys
        .get(&current_key_id)
        .ok_or(CryptoIdentityError::TrustRootCorrupt)?;
    if current_metadata.state != VerificationKeyState::CurrentSigning
        || signing_key.verifying_key().to_bytes() != *current_metadata.public_key.as_bytes()
    {
        return Err(CryptoIdentityError::TrustRootCorrupt);
    }
    Ok(FileSigningKeyProvider {
        path,
        trust_domain_id,
        current_key_id,
        current_signing_key: signing_key,
        keys,
    })
}

fn push_string(output: &mut Vec<u8>, value: &str) -> Result<(), CryptoIdentityError> {
    let length: u16 = value
        .len()
        .try_into()
        .map_err(|_| CryptoIdentityError::TrustRootCorrupt)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

struct RecordCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> RecordCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], CryptoIdentityError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(CryptoIdentityError::TrustRootCorrupt)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(CryptoIdentityError::TrustRootCorrupt)?;
        self.position = end;
        Ok(value)
    }

    fn read_u8(&mut self) -> Result<u8, CryptoIdentityError> {
        Ok(self.take(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, CryptoIdentityError> {
        let bytes: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| CryptoIdentityError::TrustRootCorrupt)?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn read_string(&mut self) -> Result<String, CryptoIdentityError> {
        let length = usize::from(self.read_u16()?);
        let bytes = self.take(length)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| CryptoIdentityError::TrustRootCorrupt)
    }

    fn is_finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}

fn read_record(path: &Path) -> Result<Zeroizing<Vec<u8>>, CryptoIdentityError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(CryptoIdentityError::TrustRootMissing);
        }
        Err(_) => return Err(CryptoIdentityError::TrustRootCorrupt),
    };
    let metadata = file
        .metadata()
        .map_err(|_| CryptoIdentityError::TrustRootCorrupt)?;
    if !metadata.is_file() || metadata.len() > MAX_TRUST_ROOT_BYTES as u64 {
        return Err(CryptoIdentityError::TrustRootCorrupt);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        // SAFETY: geteuid takes no arguments and has no memory preconditions.
        if metadata.permissions().mode() & 0o777 != 0o600
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(CryptoIdentityError::TrustRootCorrupt);
        }
    }

    let mut bytes = Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
    file.take((MAX_TRUST_ROOT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| CryptoIdentityError::TrustRootCorrupt)?;
    if bytes.len() > MAX_TRUST_ROOT_BYTES {
        return Err(CryptoIdentityError::TrustRootCorrupt);
    }
    Ok(bytes)
}

fn write_atomic(path: &Path, bytes: &[u8], replace: bool) -> Result<(), CryptoIdentityError> {
    let parent = path.parent().ok_or(CryptoIdentityError::ProviderFailure)?;
    fs::create_dir_all(parent).map_err(|_| CryptoIdentityError::ProviderFailure)?;
    let nonce = random_hex(8).map_err(|_| CryptoIdentityError::ProviderFailure)?;
    let temporary = parent.join(format!(".bear-trust-{}-{nonce}.tmp", std::process::id()));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(&temporary)
        .map_err(|_| CryptoIdentityError::ProviderFailure)?;
    let result = (|| {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| CryptoIdentityError::ProviderFailure)?;
        file.write_all(bytes)
            .map_err(|_| CryptoIdentityError::ProviderFailure)?;
        file.sync_all()
            .map_err(|_| CryptoIdentityError::ProviderFailure)?;
        drop(file);
        if replace {
            fs::rename(&temporary, path).map_err(|_| CryptoIdentityError::ProviderFailure)?;
        } else {
            // Bootstrap must never replace a trust root published by another caller.
            fs::hard_link(&temporary, path).map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    CryptoIdentityError::TrustRootCorrupt
                } else {
                    CryptoIdentityError::ProviderFailure
                }
            })?;
            fs::remove_file(&temporary).map_err(|_| CryptoIdentityError::ProviderFailure)?;
        }
        let directory = File::open(parent).map_err(|_| CryptoIdentityError::ProviderFailure)?;
        directory
            .sync_all()
            .map_err(|_| CryptoIdentityError::ProviderFailure)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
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
