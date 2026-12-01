use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::raw::c_int;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::systemd_activation::{ListenerOwnership, acquire_surface_listener_with_ownership};

const HELPER_ENV: &str = "BJARKI_SYSTEMD_ACTIVATION_HELPER";
const HELPER_SET_PID_ENV: &str = "BJARKI_SYSTEMD_ACTIVATION_SET_CHILD_PID";

static NEXT_TEST_DIRECTORY: AtomicUsize = AtomicUsize::new(0);

#[test]
fn absence_of_activation_metadata_uses_direct_manual_fallback() {
    let root = test_directory("direct-fallback");
    let mut env = HashMap::new();
    env.insert("XDG_RUNTIME_DIR".to_string(), root.display().to_string());

    let acquired =
        acquire_surface_listener_with_ownership(&env).expect("direct fallback binds absent path");

    assert!(root.join("bear").join("bear.sock").exists());
    assert!(matches!(acquired.ownership, ListenerOwnership::Direct(_)));
    drop(acquired);
    cleanup(&root);
}

#[test]
fn valid_activation_accepts_canonical_unix_listener() {
    let root = test_directory("valid");
    let listener = canonical_listener(&root);

    let output = run_helper(&root, &listener, HelperMetadata::Valid);

    assert_success(output);
    cleanup(&root);
}

#[test]
fn canonical_unix_listener_is_accepted() {
    let root = test_directory("canonical");
    let listener = canonical_listener(&root);

    let output = run_helper(&root, &listener, HelperMetadata::Valid);

    assert_success(output);
    cleanup(&root);
}

#[test]
fn wrong_listen_pid_is_rejected() {
    let root = test_directory("wrong-pid");
    let listener = canonical_listener(&root);

    let output = run_helper(
        &root,
        &listener,
        HelperMetadata::Explicit {
            listen_pid: "1",
            listen_fds: "1",
        },
    );

    assert_failure_contains(output, "ActivationPidMismatch");
    cleanup(&root);
}

#[test]
fn malformed_listen_pid_is_rejected() {
    let root = test_directory("bad-pid");
    let listener = canonical_listener(&root);

    let output = run_helper(
        &root,
        &listener,
        HelperMetadata::Explicit {
            listen_pid: "not-a-pid",
            listen_fds: "1",
        },
    );

    assert_failure_contains(output, "ActivationInvalidPid");
    cleanup(&root);
}

#[test]
fn zero_listen_fds_is_rejected_when_activation_metadata_exists() {
    let root = test_directory("zero-fds");
    let listener = canonical_listener(&root);

    let output = run_helper(&root, &listener, HelperMetadata::ChildPidWithFds("0"));

    assert_failure_contains(output, "ActivationInvalidFdCount");
    cleanup(&root);
}

#[test]
fn multiple_listen_fds_are_rejected() {
    let root = test_directory("multi-fds");
    let listener = canonical_listener(&root);

    let output = run_helper(&root, &listener, HelperMetadata::ChildPidWithFds("2"));

    assert_failure_contains(output, "ActivationInvalidFdCount");
    cleanup(&root);
}

#[test]
fn malformed_listen_fds_is_rejected() {
    let root = test_directory("bad-fds");
    let listener = canonical_listener(&root);

    let output = run_helper(&root, &listener, HelperMetadata::ChildPidWithFds("many"));

    assert_failure_contains(output, "ActivationInvalidFds");
    cleanup(&root);
}

#[test]
fn non_unix_fd_is_rejected() {
    let root = test_directory("regular-fd");
    fs::create_dir_all(&root).unwrap();
    let file = fs::File::create(root.join("not-a-socket")).unwrap();

    let output = run_helper(&root, &file, HelperMetadata::ChildPidWithFds("1"));

    assert_failure_contains(output, "ActivationInvalidDescriptor");
    cleanup(&root);
}

#[test]
fn pipe_fd_is_rejected() {
    let root = test_directory("pipe");
    fs::create_dir_all(&root).unwrap();
    let mut pipe_fds = [-1; 2];
    unsafe {
        assert_eq!(pipe(pipe_fds.as_mut_ptr()), 0);
    }
    let read_end = unsafe { fs::File::from_raw_fd(pipe_fds[0]) };
    let write_end = unsafe { fs::File::from_raw_fd(pipe_fds[1]) };

    let output = run_helper(&root, &read_end, HelperMetadata::ChildPidWithFds("1"));

    assert_failure_contains(output, "ActivationInvalidDescriptor");
    drop(write_end);
    cleanup(&root);
}

#[test]
fn tcp_listener_fd_is_rejected() {
    let root = test_directory("tcp");
    fs::create_dir_all(&root).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();

    let output = run_helper(&root, &listener, HelperMetadata::ChildPidWithFds("1"));

    assert_failure_contains(output, "ActivationInvalidDescriptor");
    cleanup(&root);
}

#[test]
fn wrong_unix_socket_path_is_rejected() {
    let root = test_directory("wrong-path");
    fs::create_dir_all(&root).unwrap();
    let wrong_listener = UnixListener::bind(root.join("wrong.sock")).unwrap();

    let output = run_helper(&root, &wrong_listener, HelperMetadata::ChildPidWithFds("1"));

    assert_failure_contains(output, "ActivationSocketPathMismatch");
    cleanup(&root);
}

#[test]
fn invalid_activation_does_not_unlink_or_rebind_canonical_socket_path() {
    let root = test_directory("no-unlink");
    let canonical = root.join("bear").join("bear.sock");
    let listener = canonical_listener(&root);

    let output = run_helper(
        &root,
        &listener,
        HelperMetadata::Explicit {
            listen_pid: "not-a-pid",
            listen_fds: "1",
        },
    );

    assert_failure_contains(output, "ActivationInvalidPid");
    assert!(
        fs::symlink_metadata(&canonical)
            .unwrap()
            .file_type()
            .is_socket()
    );
    let client = UnixStream::connect(&canonical).expect("original listener still owns socket");
    drop(client);
    drop(listener);
    cleanup(&root);
}

#[test]
fn valid_activation_retains_systemd_socket_ownership_without_unlinking() {
    let root = test_directory("systemd-ownership");
    let canonical = root.join("bear").join("bear.sock");
    let listener = canonical_listener(&root);

    let output = run_helper(&root, &listener, HelperMetadata::Valid);

    assert_success(output.clone());
    assert!(output.contains("ownership=systemd"));
    assert!(
        fs::symlink_metadata(&canonical)
            .unwrap()
            .file_type()
            .is_socket(),
        "systemd-activated socket must remain owned by systemd after BEAR drops listener"
    );
    drop(listener);
    cleanup(&root);
}

#[test]
fn activation_subprocess_helper() {
    if std::env::var_os(HELPER_ENV).is_none() {
        return;
    }

    let mut env = std::env::vars().collect::<HashMap<_, _>>();
    if std::env::var_os(HELPER_SET_PID_ENV).is_some() {
        env.insert("LISTEN_PID".to_string(), std::process::id().to_string());
    }
    match acquire_surface_listener_with_ownership(&env) {
        Ok(acquired) => {
            assert!(std::env::var_os("LISTEN_PID").is_none());
            assert!(std::env::var_os("LISTEN_FDS").is_none());
            assert!(matches!(
                acquired.ownership,
                ListenerOwnership::SystemdActivated
            ));
            let fd_flags = unsafe { fcntl(acquired.listener.as_raw_fd(), F_GETFD, 0) };
            assert_ne!(fd_flags & FD_CLOEXEC, 0);
            drop(acquired);
            println!("ok ownership=systemd");
        }
        Err(error) => {
            eprintln!("{error:?}");
            std::process::exit(42);
        }
    }
}

enum HelperMetadata<'a> {
    Valid,
    ChildPidWithFds(&'a str),
    Explicit {
        listen_pid: &'a str,
        listen_fds: &'a str,
    },
}

fn canonical_listener(root: &Path) -> UnixListener {
    let socket = root.join("bear").join("bear.sock");
    fs::create_dir_all(socket.parent().unwrap()).unwrap();
    UnixListener::bind(socket).unwrap()
}

fn run_helper<Fd: AsRawFd>(root: &Path, fd: &Fd, metadata: HelperMetadata<'_>) -> String {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .arg("--exact")
        .arg("service::systemd_activation_tests::activation_subprocess_helper")
        .arg("--nocapture")
        .env(HELPER_ENV, "1")
        .env("XDG_RUNTIME_DIR", root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    match metadata {
        HelperMetadata::Valid => {
            command.env("LISTEN_FDS", "1").env(HELPER_SET_PID_ENV, "1");
        }
        HelperMetadata::ChildPidWithFds(listen_fds) => {
            command
                .env("LISTEN_FDS", listen_fds)
                .env(HELPER_SET_PID_ENV, "1");
        }
        HelperMetadata::Explicit {
            listen_pid,
            listen_fds,
        } => {
            command
                .env("LISTEN_PID", listen_pid)
                .env("LISTEN_FDS", listen_fds);
        }
    }

    let raw_fd = fd.as_raw_fd();
    unsafe {
        command.pre_exec(move || {
            if dup2(raw_fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if fcntl(3, F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = command.spawn().expect("helper process starts");
    let output = child.wait_with_output().expect("helper output");
    let mut combined = String::new();
    combined.push_str(&String::from_utf8_lossy(&output.stdout));
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    combined
}

fn assert_success(output: String) {
    assert!(
        output.contains("ok"),
        "expected activation helper success, got:\n{output}"
    );
}

fn assert_failure_contains(output: String, expected: &str) {
    assert!(
        output.contains(expected),
        "expected activation helper failure containing {expected}, got:\n{output}"
    );
}

fn test_directory(name: &str) -> PathBuf {
    let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "bjarki-systemd-activation-{name}-{}-{nanos}-{sequence}",
        std::process::id()
    ))
}

fn cleanup(path: &Path) {
    if path.exists() {
        fs::remove_dir_all(path).unwrap();
    }
}

unsafe extern "C" {
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn fcntl(fd: c_int, command: c_int, flags: c_int) -> c_int;
    fn pipe(fds: *mut c_int) -> c_int;
}

const F_SETFD: c_int = 2;
const F_GETFD: c_int = 1;
const FD_CLOEXEC: c_int = 1;
