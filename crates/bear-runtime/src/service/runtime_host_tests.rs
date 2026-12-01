use std::fs;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ai::provider::MockAIProvider;
use crate::runtime::database::{FileStateStorage, StateStorage};
use crate::runtime::health::HealthStatus;
use crate::runtime::state::{RecoveryMode, RuntimeState};
use crate::runtime::{LifecycleState, StateMemoryPaths};
use crate::service::runtime_host::{RuntimeHost, RuntimeHostConfig};

#[test]
fn isolated_test_host_uses_one_runtime_and_bounded_configured_paths() {
    let root = unique_root("runtime-host");
    let state_root = root.join("state");
    let statememory_paths = StateMemoryPaths::from_roots(
        root.join("statememory-state"),
        root.join("statememory-runtime"),
    );

    let host = RuntimeHost::new_for_test(
        RuntimeHostConfig {
            state_root: state_root.clone(),
            statememory_paths: statememory_paths.clone(),
        },
        Arc::new(MockAIProvider::new("surface reply")),
    )
    .expect("test host constructs");

    assert!(state_root.is_dir());
    assert!(statememory_paths.snapshot.parent().unwrap().is_dir());
    assert!(statememory_paths.live_socket.parent().unwrap().is_dir());

    let runtime_address = host.runtime() as *const _;
    assert_eq!(runtime_address, host.runtime() as *const _);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn corrupt_state_blocks_host_start_and_preserves_evidence() {
    let root = unique_root("corrupt-runtime-state");
    let state_root = root.join("state");
    let mut host = RuntimeHost::new_for_test(
        RuntimeHostConfig {
            state_root: state_root.clone(),
            statememory_paths: StateMemoryPaths::from_roots(
                root.join("statememory-state"),
                root.join("statememory-runtime"),
            ),
        },
        Arc::new(MockAIProvider::new("surface reply")),
    )
    .unwrap();
    let path = state_root.join("runtime_state.json");
    let corrupt = b"{broken";
    fs::write(&path, corrupt).unwrap();

    assert!(host.start().is_err());
    assert_eq!(host.runtime().lifecycle_state(), LifecycleState::Failed);
    assert_eq!(host.runtime().system_status(), HealthStatus::Failed);
    assert!(!host.runtime().state_manager().is_initialized());
    assert_eq!(host.runtime().capability_manager().registry().len(), 0);
    host.stop();
    assert_eq!(fs::read(&path).unwrap().as_slice(), corrupt);
    assert!(host.start().is_err());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn repeated_crashes_block_normal_host_start_without_resetting_history() {
    let root = unique_root("safe-mode-runtime-state");
    let state_root = root.join("state");
    let mut host = RuntimeHost::new_for_test(
        RuntimeHostConfig {
            state_root: state_root.clone(),
            statememory_paths: StateMemoryPaths::from_roots(
                root.join("statememory-state"),
                root.join("statememory-runtime"),
            ),
        },
        Arc::new(MockAIProvider::new("surface reply")),
    )
    .unwrap();
    let storage = FileStateStorage::new(&state_root);
    let state = RuntimeState {
        clean_shutdown: false,
        consecutive_crashes: 2,
        ..RuntimeState::default()
    };
    storage.save_state(&state).unwrap();

    assert!(host.start().is_err());
    assert_eq!(host.runtime().lifecycle_state(), LifecycleState::Failed);
    assert_eq!(host.runtime().capability_manager().registry().len(), 0);
    assert_eq!(
        host.runtime().state_manager().recovery_mode(),
        RecoveryMode::SafeMode
    );
    host.stop();
    let persisted = storage.load_state().unwrap().unwrap();
    assert_eq!(persisted.consecutive_crashes, 3);
    assert!(!persisted.clean_shutdown);
    assert_eq!(persisted.recovery_mode, RecoveryMode::SafeMode);
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn competing_host_cannot_touch_active_owner_state() {
    let root = unique_root("competing-runtime-state");
    let state_root = root.join("state");
    let mut host = RuntimeHost::new_for_test(
        RuntimeHostConfig {
            state_root: state_root.clone(),
            statememory_paths: StateMemoryPaths::from_roots(
                root.join("statememory-state"),
                root.join("statememory-runtime"),
            ),
        },
        Arc::new(MockAIProvider::new("surface reply")),
    )
    .unwrap();
    let mut owner = FileStateStorage::new(&state_root);
    owner.acquire_runtime_ownership().unwrap();
    owner.save_state(&RuntimeState::default()).unwrap();
    let path = state_root.join("runtime_state.json");
    let before = fs::read(&path).unwrap();

    assert!(host.start().is_err());
    assert_eq!(host.runtime().lifecycle_state(), LifecycleState::Failed);
    assert!(!host.runtime().state_manager().is_initialized());
    assert_eq!(host.runtime().capability_manager().registry().len(), 0);
    host.stop();
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(!state_root.join("configuration.json").exists());
    assert!(host.start().is_err());

    drop(host);
    drop(owner);
    let mut successor = FileStateStorage::new(&state_root);
    successor.acquire_runtime_ownership().unwrap();
    drop(successor);
    let _ = fs::remove_dir_all(root);
}

#[cfg(target_os = "linux")]
#[test]
fn production_constructor_and_bootstrap_share_exclusive_ownership() {
    use crate::runtime::RuntimeManager;
    use crate::runtime::crypto_identity::CryptoIdentityError;

    let root = unique_root("authority-ownership");
    let (runtime, owned_root) = RuntimeManager::try_new_owned(&root).unwrap();
    assert!(owned_root.starts_with("/proc/self/fd"));
    assert!(RuntimeManager::try_new_owned(&root).is_err());
    assert_eq!(
        RuntimeManager::bootstrap_trust_root(&root),
        Err(CryptoIdentityError::ProviderFailure)
    );
    assert!(!root.join("bear-trust-root.bin").exists());

    drop(runtime);
    RuntimeManager::bootstrap_trust_root(&root).unwrap();
    let before = fs::read(root.join("bear-trust-root.bin")).unwrap();
    let (runtime, owned_root) = RuntimeManager::try_new_owned(&root).unwrap();
    assert_eq!(
        fs::read(owned_root.join("bear-trust-root.bin")).unwrap(),
        before
    );
    assert_eq!(
        RuntimeManager::bootstrap_trust_root(&root),
        Err(CryptoIdentityError::ProviderFailure)
    );
    assert_eq!(fs::read(root.join("bear-trust-root.bin")).unwrap(), before);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn test_runtime_host_new_for_test_uses_isolated_backend_without_systemd_interaction() {
    let root = unique_root("isolated-host-test");
    let state_root = root.join("state");
    let statememory_paths = StateMemoryPaths::from_roots(
        root.join("statememory-state"),
        root.join("statememory-runtime"),
    );

    let mut host = RuntimeHost::new_for_test(
        RuntimeHostConfig {
            state_root: state_root.clone(),
            statememory_paths,
        },
        Arc::new(MockAIProvider::new("surface reply")),
    )
    .expect("test host constructs");

    assert!(
        host.runtime().capsule_manager().is_isolated_test(),
        "RuntimeHost::new_for_test must use IsolatedTestCapsuleUnitBackend"
    );

    host.start().expect("test host starts cleanly");
    assert!(
        host.runtime().capsule_manager().is_reconciled(),
        "capsule manager must be marked reconciled without querying user systemd"
    );

    host.stop();
    let _ = fs::remove_dir_all(root);
}

fn unique_root(label: &str) -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "workbenchos-{label}-{}-{nonce}",
        std::process::id()
    ))
}
