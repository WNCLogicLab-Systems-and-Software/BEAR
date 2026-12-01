use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, symlink};

use super::crypto_identity::CryptoIdentityError;
use super::file_signing_key_provider::FileSigningKeyProvider;
use super::signing_key_provider::SigningKeyProvider;

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

fn temporary_trust_root_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "workbenchos-phase24b-{label}-{}-{}.trust",
        std::process::id(),
        NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
    ))
}

#[test]
fn trust_root_bootstrap_load_and_rotation_preserve_required_verification_state() {
    let path = temporary_trust_root_path("round-trip");
    let mut first = FileSigningKeyProvider::bootstrap(path.clone()).unwrap();
    let old = first.sign(b"old").unwrap();
    let rotation = first.rotate().unwrap();
    assert_eq!(rotation.previous_key_id, old.key_id);

    let reloaded = FileSigningKeyProvider::load(path.clone()).unwrap();
    reloaded
        .verify(&old.key_id, b"old", &old.signature)
        .unwrap();
    assert_eq!(
        reloaded.public_verification_metadata().current_key_id(),
        Some(&rotation.current_key_id)
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn trust_root_missing_corrupt_oversized_and_trailing_data_fail_closed() {
    let missing = temporary_trust_root_path("missing");
    assert_eq!(
        FileSigningKeyProvider::load(missing).unwrap_err(),
        CryptoIdentityError::TrustRootMissing
    );

    for (label, bytes) in [
        ("corrupt", vec![0x7f; 19]),
        ("oversized", vec![0_u8; 65_537]),
    ] {
        let path = temporary_trust_root_path(label);
        fs::write(&path, bytes).unwrap();
        assert_eq!(
            FileSigningKeyProvider::load(path.clone()).unwrap_err(),
            CryptoIdentityError::TrustRootCorrupt
        );
        fs::remove_file(path).unwrap();
    }

    let trailing = temporary_trust_root_path("trailing");
    FileSigningKeyProvider::bootstrap(trailing.clone()).unwrap();
    let mut bytes = fs::read(&trailing).unwrap();
    bytes.push(0xff);
    fs::write(&trailing, bytes).unwrap();
    assert_eq!(
        FileSigningKeyProvider::load(trailing.clone()).unwrap_err(),
        CryptoIdentityError::TrustRootCorrupt
    );
    fs::remove_file(trailing).unwrap();
}

#[cfg(unix)]
#[test]
fn trust_root_is_owner_only_and_rejects_symlinks() {
    let path = temporary_trust_root_path("mode");
    FileSigningKeyProvider::bootstrap(path.clone()).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);

    let link = temporary_trust_root_path("symlink");
    symlink(&path, &link).unwrap();
    assert_eq!(
        FileSigningKeyProvider::load(link.clone()).unwrap_err(),
        CryptoIdentityError::TrustRootCorrupt
    );
    fs::remove_file(link).unwrap();
    fs::remove_file(path).unwrap();
}

#[test]
fn trust_root_revocation_survives_reload() {
    let path = temporary_trust_root_path("revocation");
    let mut provider = FileSigningKeyProvider::bootstrap(path.clone()).unwrap();
    let old = provider.sign(b"revoked-message").unwrap();
    provider.rotate().unwrap();
    provider.revoke(&old.key_id).unwrap();

    let reloaded = FileSigningKeyProvider::load(path.clone()).unwrap();
    assert_eq!(
        reloaded
            .verify(&old.key_id, b"revoked-message", &old.signature)
            .unwrap_err(),
        CryptoIdentityError::RevokedKey
    );
    fs::remove_file(path).unwrap();
}

#[derive(Debug)]
struct EncodedKeyOffsets {
    id: std::ops::Range<usize>,
    state: usize,
    public_key: std::ops::Range<usize>,
}

fn encoded_key_offsets(bytes: &[u8]) -> Vec<EncodedKeyOffsets> {
    fn take_u16(bytes: &[u8], cursor: &mut usize) -> usize {
        let value = u16::from_be_bytes(bytes[*cursor..*cursor + 2].try_into().unwrap());
        *cursor += 2;
        usize::from(value)
    }

    let mut cursor = 18;
    let trust_domain_len = take_u16(bytes, &mut cursor);
    cursor += trust_domain_len;
    let current_id_len = take_u16(bytes, &mut cursor);
    cursor += current_id_len + 32;
    let count = take_u16(bytes, &mut cursor);
    let mut offsets = Vec::with_capacity(count);
    for _ in 0..count {
        let id_len = take_u16(bytes, &mut cursor);
        let id = cursor..cursor + id_len;
        cursor += id_len;
        cursor += 1;
        let state = cursor;
        cursor += 1;
        let public_key = cursor..cursor + 32;
        cursor += 32;
        offsets.push(EncodedKeyOffsets {
            id,
            state,
            public_key,
        });
    }
    offsets
}

#[test]
fn trust_root_rejects_malformed_duplicate_and_multiple_current_keys() {
    for mutation in ["malformed-public", "duplicate", "multiple-current"] {
        let path = temporary_trust_root_path(mutation);
        let mut provider = FileSigningKeyProvider::bootstrap(path.clone()).unwrap();
        provider.rotate().unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let offsets = encoded_key_offsets(&bytes);
        assert_eq!(offsets.len(), 2);
        match mutation {
            "malformed-public" => bytes[offsets[0].public_key.clone()].fill(0xff),
            "duplicate" => {
                let first_id = bytes[offsets[0].id.clone()].to_vec();
                bytes[offsets[1].id.clone()].copy_from_slice(&first_id);
            }
            "multiple-current" => {
                bytes[offsets[0].state] = 1;
                bytes[offsets[1].state] = 1;
            }
            _ => unreachable!(),
        }
        fs::write(&path, bytes).unwrap();
        assert_eq!(
            FileSigningKeyProvider::load(path.clone()).unwrap_err(),
            CryptoIdentityError::TrustRootCorrupt,
            "mutation {mutation} was accepted"
        );
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn rotation_persistence_failure_leaves_previous_in_memory_key_usable() {
    let path = temporary_trust_root_path("rotation-transaction");
    let mut provider = FileSigningKeyProvider::bootstrap(path.clone()).unwrap();
    let before = provider.sign(b"before-failed-rotation").unwrap();

    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert_eq!(
        provider.rotate().unwrap_err(),
        CryptoIdentityError::ProviderFailure
    );

    let after = provider.sign(b"after-failed-rotation").unwrap();
    assert_eq!(after.key_id, before.key_id);
    provider
        .verify(&after.key_id, b"after-failed-rotation", &after.signature)
        .unwrap();
    fs::remove_dir(path).unwrap();
}

#[test]
fn concurrent_bootstrap_never_replaces_the_winning_trust_root() {
    let path = temporary_trust_root_path("bootstrap-race");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let path = path.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                FileSigningKeyProvider::bootstrap(path)
                    .map(|provider| provider.public_verification_metadata())
            })
        })
        .collect();
    let mut winners = Vec::new();
    for thread in threads {
        match thread.join().unwrap() {
            Ok(metadata) => winners.push(metadata),
            Err(error) => assert_eq!(error, CryptoIdentityError::TrustRootCorrupt),
        }
    }
    assert_eq!(winners.len(), 1);
    let reloaded = FileSigningKeyProvider::load(path.clone()).unwrap();
    let loaded = reloaded.public_verification_metadata();
    assert_eq!(loaded.trust_domain_id, winners[0].trust_domain_id);
    assert_eq!(loaded.current_key_id(), winners[0].current_key_id());
    fs::remove_file(path).unwrap();
}

#[cfg(unix)]
#[test]
fn trust_root_rejects_directory_without_reading_it() {
    let path = temporary_trust_root_path("directory");
    fs::create_dir(&path).unwrap();
    assert_eq!(
        FileSigningKeyProvider::load(path.clone()).unwrap_err(),
        CryptoIdentityError::TrustRootCorrupt
    );
    fs::remove_dir(path).unwrap();
}
