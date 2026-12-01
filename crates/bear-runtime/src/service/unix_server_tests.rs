use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::unix_server::{
    SocketCleanupOutcome, SurfaceSocketError, bind_surface_listener,
    bind_surface_listener_with_ownership, effective_uid, peer_credentials, peer_uid,
    pin_peer_identity, surface_socket_path_from_env, verify_peer_uid, verify_same_uid,
};

static NEXT_TEST_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

#[test]
fn rejects_missing_xdg_runtime_dir() {
    let error = surface_socket_path_from_env(&HashMap::new()).unwrap_err();

    assert!(matches!(error, SurfaceSocketError::MissingRuntimeDirectory));
}

#[test]
fn resolves_standalone_bear_socket_by_default_and_honors_explicit_legacy_dir() {
    let root = test_directory("path");
    let mut env = HashMap::new();
    env.insert("XDG_RUNTIME_DIR".to_string(), root.display().to_string());

    let default_path = surface_socket_path_from_env(&env).unwrap();
    assert_eq!(default_path, root.join("bear").join("bear.sock"));

    env.insert("WORKBENCH_SOCKET_DIR".to_string(), "bjarki".to_string());
    let legacy_path = surface_socket_path_from_env(&env).unwrap();
    assert_eq!(legacy_path, root.join("bjarki").join("bear.sock"));
    cleanup(&root);
}

#[test]
fn bind_creates_private_parent_directory() {
    let root = test_directory("parent-mode");
    let socket_path = root.join("bear").join("bear.sock");

    let listener = bind_surface_listener(&socket_path).unwrap();

    let mode = fs::metadata(socket_path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    drop(listener);
    cleanup(&root);
}

#[test]
fn bind_creates_private_socket_node() {
    let root = test_directory("socket-mode");
    let socket_path = root.join("bear").join("bear.sock");

    let listener = bind_surface_listener(&socket_path).unwrap();

    let metadata = fs::symlink_metadata(&socket_path).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    drop(listener);
    cleanup(&root);
}

#[test]
fn regular_file_at_socket_path_is_never_removed() {
    let root = test_directory("regular-file");
    let socket_path = root.join("bear").join("bear.sock");
    fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    fs::File::create(&socket_path)
        .unwrap()
        .write_all(b"must remain")
        .unwrap();

    let error = bind_surface_listener(&socket_path).unwrap_err();

    assert!(matches!(
        error,
        SurfaceSocketError::ExistingPathNotSocket(_)
    ));
    assert_eq!(fs::read(&socket_path).unwrap(), b"must remain");
    cleanup(&root);
}

#[test]
fn symlink_at_socket_path_is_never_removed() {
    let root = test_directory("symlink");
    let socket_path = root.join("bear").join("bear.sock");
    let sentinel = root.join("sentinel");
    fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    fs::write(&sentinel, b"must remain").unwrap();
    std::os::unix::fs::symlink(&sentinel, &socket_path).unwrap();

    let error = bind_surface_listener(&socket_path).unwrap_err();

    assert!(matches!(
        error,
        SurfaceSocketError::ExistingPathNotSocket(_)
    ));
    assert!(
        fs::symlink_metadata(&socket_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"must remain");
    cleanup(&root);
}

#[test]
fn live_listener_is_reported_as_already_running() {
    let root = test_directory("already-running");
    let socket_path = root.join("bear").join("bear.sock");
    let listener = bind_surface_listener(&socket_path).unwrap();

    let error = bind_surface_listener(&socket_path).unwrap_err();

    assert!(matches!(error, SurfaceSocketError::AlreadyRunning));
    drop(listener);
    cleanup(&root);
}

#[test]
fn stale_socket_requires_manual_cleanup_without_unlinking_the_node() {
    let root = test_directory("stale");
    let socket_path = root.join("bear").join("bear.sock");
    fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    let stale_listener = UnixListener::bind(&socket_path).unwrap();
    drop(stale_listener);

    let error = bind_surface_listener(&socket_path).unwrap_err();

    assert!(matches!(
        error,
        SurfaceSocketError::StaleSocketRequiresManualCleanup(_)
    ));
    assert!(
        fs::symlink_metadata(&socket_path)
            .unwrap()
            .file_type()
            .is_socket()
    );
    cleanup(&root);
}

#[test]
fn stale_socket_refusal_preserves_a_late_symlink_replacement() {
    let root = test_directory("stale-replacement");
    let socket_path = root.join("bear").join("bear.sock");
    let sentinel = root.join("sentinel");
    fs::create_dir_all(socket_path.parent().unwrap()).unwrap();
    fs::write(&sentinel, b"must remain").unwrap();
    let stale_listener = UnixListener::bind(&socket_path).unwrap();
    drop(stale_listener);
    fs::remove_file(&socket_path).unwrap();
    std::os::unix::fs::symlink(&sentinel, &socket_path).unwrap();

    let error = bind_surface_listener(&socket_path).unwrap_err();

    assert!(matches!(
        error,
        SurfaceSocketError::ExistingPathNotSocket(_)
    ));
    assert!(
        fs::symlink_metadata(&socket_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"must remain");
    cleanup(&root);
}

#[test]
fn accepts_a_peer_with_the_current_effective_uid() {
    let root = test_directory("peer-uid");
    let socket_path = root.join("peer.sock");
    fs::create_dir_all(&root).unwrap();
    let listener = UnixListener::bind(&socket_path).unwrap();
    let client = UnixStream::connect(&socket_path).unwrap();
    let (server, _) = listener.accept().unwrap();

    assert_eq!(peer_uid(&server).unwrap(), effective_uid());
    verify_same_uid(&server).unwrap();
    drop(client);
    drop(listener);
    cleanup(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn captures_peer_pid_and_pins_process_identity_before_policy_checks() {
    let root = test_directory("peer-pidfd");
    let socket_path = root.join("peer.sock");
    fs::create_dir_all(&root).unwrap();
    let listener = UnixListener::bind(&socket_path).unwrap();
    let client = UnixStream::connect(&socket_path).unwrap();
    let (server, _) = listener.accept().unwrap();

    let credentials = peer_credentials(&server).unwrap();
    assert_eq!(credentials.uid(), effective_uid());
    assert_eq!(credentials.pid(), std::process::id());

    let pinned = pin_peer_identity(credentials).unwrap();
    assert_eq!(pinned.pid(), std::process::id());
    assert_eq!(pinned.uid(), effective_uid());
    assert!(pinned.executable().is_absolute());
    assert!(!pinned.cgroup().is_empty());

    drop(client);
    drop(listener);
    cleanup(&root);
}

#[test]
fn rejects_a_peer_uid_that_does_not_match_expected_uid() {
    let root = test_directory("peer-mismatch");
    let socket_path = root.join("peer.sock");
    fs::create_dir_all(&root).unwrap();
    let listener = UnixListener::bind(&socket_path).unwrap();
    let client = UnixStream::connect(&socket_path).unwrap();
    let (server, _) = listener.accept().unwrap();
    let peer = peer_uid(&server).unwrap();

    let error = verify_peer_uid(peer, peer.wrapping_add(1)).unwrap_err();

    assert!(matches!(error, SurfaceSocketError::PeerUidMismatch { .. }));
    drop(client);
    drop(listener);
    cleanup(&root);
}

#[test]
fn owned_direct_socket_cleanup_removes_exact_bound_socket() {
    let root = test_directory("owned-cleanup");
    let socket_path = root.join("bear").join("bear.sock");
    let (listener, owned) = bind_surface_listener_with_ownership(&socket_path).unwrap();
    assert_eq!(owned.path(), socket_path.as_path());
    drop(listener);

    let outcome = owned.cleanup();
    assert_eq!(outcome, SocketCleanupOutcome::Removed);
    assert!(fs::symlink_metadata(&socket_path).is_err());
    cleanup(&root);
}

#[test]
fn owned_direct_socket_cleanup_skips_replacement_regular_file() {
    let root = test_directory("owned-replace-file");
    let socket_path = root.join("bear").join("bear.sock");
    let (listener, owned) = bind_surface_listener_with_ownership(&socket_path).unwrap();
    drop(listener);
    fs::remove_file(&socket_path).unwrap();
    fs::write(&socket_path, b"do not delete").unwrap();

    let outcome = owned.cleanup();
    assert_eq!(outcome, SocketCleanupOutcome::SkippedNonSocket);
    assert_eq!(fs::read(&socket_path).unwrap(), b"do not delete");
    cleanup(&root);
}

#[test]
fn owned_direct_socket_cleanup_skips_replacement_symlink() {
    let root = test_directory("owned-replace-sym");
    let socket_path = root.join("bear").join("bear.sock");
    let sentinel = root.join("sentinel");
    let (listener, owned) = bind_surface_listener_with_ownership(&socket_path).unwrap();
    fs::write(&sentinel, b"do not delete").unwrap();
    drop(listener);
    fs::remove_file(&socket_path).unwrap();
    std::os::unix::fs::symlink(&sentinel, &socket_path).unwrap();

    let outcome = owned.cleanup();
    assert_eq!(outcome, SocketCleanupOutcome::SkippedNonSocket);
    assert!(
        fs::symlink_metadata(&socket_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"do not delete");
    cleanup(&root);
}

#[test]
fn owned_direct_socket_cleanup_skips_different_inode_socket() {
    let root = test_directory("owned-replace-sock");
    let socket_path = root.join("bear").join("bear.sock");
    let (listener, owned) = bind_surface_listener_with_ownership(&socket_path).unwrap();
    drop(listener);
    fs::remove_file(&socket_path).unwrap();
    let replacement = UnixListener::bind(&socket_path).unwrap();

    let outcome = owned.cleanup();
    assert_eq!(outcome, SocketCleanupOutcome::SkippedIdentityMismatch);
    assert!(
        fs::symlink_metadata(&socket_path)
            .unwrap()
            .file_type()
            .is_socket()
    );
    drop(replacement);
    cleanup(&root);
}

#[test]
fn owned_direct_socket_cleanup_protects_replacement_socket_repeatedly() {
    for _ in 0..200 {
        owned_direct_socket_cleanup_skips_different_inode_socket();
    }
}

// A UnixListener fd refers to sockfs, not the bound filesystem socket node.
// This test observes a retained fd to that node after both close and unlink.
#[cfg(target_os = "linux")]
#[test]
fn owned_direct_socket_retains_unlinked_filesystem_object() {
    let root = test_directory("owned-pin");
    let socket_path = root.join("bear").join("bear.sock");
    let (listener, owned) = bind_surface_listener_with_ownership(&socket_path).unwrap();
    let original = fs::symlink_metadata(&socket_path).unwrap();
    drop(listener);
    fs::remove_file(&socket_path).unwrap();

    let pinned = fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .find_map(|entry| {
            let metadata = fs::metadata(entry.path()).ok()?;
            (metadata.dev() == original.dev() && metadata.ino() == original.ino()).then(|| {
                (
                    entry.file_name().to_string_lossy().parse::<i32>().unwrap(),
                    metadata,
                )
            })
        });
    assert!(
        pinned.is_some(),
        "original filesystem socket object must remain descriptor-pinned after close and unlink"
    );
    let (fd, metadata) = pinned.unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.nlink(), 0);
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert_ne!(flags & libc::O_PATH, 0);
    assert_ne!(flags & libc::O_NOFOLLOW, 0);
    assert_ne!(
        unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );

    let replacement = UnixListener::bind(&socket_path).unwrap();
    let new_metadata = fs::symlink_metadata(&socket_path).unwrap();
    assert_ne!(
        (new_metadata.dev(), new_metadata.ino()),
        (original.dev(), original.ino())
    );
    assert_eq!(
        owned.cleanup(),
        SocketCleanupOutcome::SkippedIdentityMismatch
    );
    assert!(
        fs::symlink_metadata(&socket_path)
            .unwrap()
            .file_type()
            .is_socket()
    );
    drop(replacement);
    cleanup(&root);
}

#[test]
fn owned_direct_socket_cleanup_reports_absent_path() {
    let root = test_directory("owned-absent");
    let socket_path = root.join("bear").join("bear.sock");
    let (listener, owned) = bind_surface_listener_with_ownership(&socket_path).unwrap();
    drop(listener);
    fs::remove_file(&socket_path).unwrap();
    assert_eq!(owned.cleanup(), SocketCleanupOutcome::AlreadyAbsent);
    cleanup(&root);
}

#[test]
fn owned_direct_socket_cleanup_uses_original_parent_after_path_replacement() {
    let root = test_directory("owned-parent-replace");
    let parent = root.join("bear");
    let socket_path = parent.join("bear.sock");
    let moved_parent = root.join("moved");
    let (listener, owned) = bind_surface_listener_with_ownership(&socket_path).unwrap();
    drop(listener);
    fs::rename(&parent, &moved_parent).unwrap();
    fs::create_dir(&parent).unwrap();
    let replacement = UnixListener::bind(&socket_path).unwrap();
    assert_eq!(owned.cleanup(), SocketCleanupOutcome::Removed);
    assert!(!moved_parent.join("bear.sock").exists());
    assert!(
        fs::symlink_metadata(&socket_path)
            .unwrap()
            .file_type()
            .is_socket()
    );
    drop(replacement);
    cleanup(&root);
}

fn test_directory(name: &str) -> PathBuf {
    let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "bjarki-surface-unix-server-{name}-{}-{nanos}-{sequence}",
        std::process::id()
    ))
}

fn cleanup(path: &Path) {
    if path.exists() {
        fs::remove_dir_all(path).unwrap();
    }
}
