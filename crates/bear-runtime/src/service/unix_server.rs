use std::collections::HashMap;
use std::ffi::{CString, c_void};
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::raw::c_int;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

const SURFACE_DIRECTORY: &str = "bear";
const SURFACE_SOCKET: &str = "bear.sock";
const PRIVATE_DIRECTORY_MODE: u32 = 0o700;
const PRIVATE_SOCKET_MODE: u32 = 0o600;
const MAX_PEER_CGROUP_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketCleanupOutcome {
    Removed,
    AlreadyAbsent,
    SkippedNonSocket,
    SkippedIdentityMismatch,
    ExternalOwner,
    Failed(io::ErrorKind),
}

impl SocketCleanupOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Removed => "removed",
            Self::AlreadyAbsent => "already_absent",
            Self::SkippedNonSocket => "skipped_non_socket",
            Self::SkippedIdentityMismatch => "skipped_identity_mismatch",
            Self::ExternalOwner => "external_owner",
            Self::Failed(_) => "failed",
        }
    }
}

#[derive(Debug)]
pub struct OwnedDirectSocket {
    #[cfg(unix)]
    parent_dir_fd: OwnedFd,
    // Pins the filesystem node, independently of the listener (which uses sockfs).
    #[cfg(unix)]
    _socket_object_fd: OwnedFd,
    file_name: CString,
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl OwnedDirectSocket {
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(unix)]
    pub fn cleanup(self) -> SocketCleanupOutcome {
        // Both OwnedFds stay alive through unlinkat and every early return.
        // The object pin prevents inode reuse, but fstatat/unlinkat are not atomic:
        // the parent and its namespace must be trusted against concurrent mutation.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe {
            libc::fstatat(
                self.parent_dir_fd.as_raw_fd(),
                self.file_name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc != 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENOENT) => SocketCleanupOutcome::AlreadyAbsent,
                _ => SocketCleanupOutcome::Failed(err.kind()),
            };
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return SocketCleanupOutcome::SkippedNonSocket;
        }
        if (st.st_dev as u64) != self.dev || (st.st_ino as u64) != self.ino {
            return SocketCleanupOutcome::SkippedIdentityMismatch;
        }
        let unlink_rc =
            unsafe { libc::unlinkat(self.parent_dir_fd.as_raw_fd(), self.file_name.as_ptr(), 0) };
        if unlink_rc != 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENOENT) => SocketCleanupOutcome::AlreadyAbsent,
                _ => SocketCleanupOutcome::Failed(err.kind()),
            };
        }
        SocketCleanupOutcome::Removed
    }

    #[cfg(not(unix))]
    pub fn cleanup(self) -> SocketCleanupOutcome {
        SocketCleanupOutcome::ExternalOwner
    }
}

#[derive(Debug)]
pub enum SurfaceSocketError {
    MissingRuntimeDirectory,
    InvalidSocketPath,
    ExistingParentNotDirectory(PathBuf),
    ExistingPathNotSocket(PathBuf),
    AlreadyRunning,
    StaleSocketRequiresManualCleanup(PathBuf),
    InsecurePermissions {
        path: PathBuf,
        expected: u32,
        actual: u32,
    },
    PeerUidMismatch {
        peer_uid: u32,
        expected_uid: u32,
    },
    InvalidPeerPid,
    PeerIdentityUnavailable,
    PeerCgroupTooLarge,
    PidfdUnavailable(io::Error),
    ActivationInvalidPid,
    ActivationPidMismatch {
        listen_pid: u32,
        process_pid: u32,
    },
    ActivationInvalidFds,
    ActivationInvalidFdCount {
        listen_fds: usize,
    },
    ActivationInvalidDescriptor,
    ActivationUnnamedSocket,
    ActivationSocketPathMismatch {
        actual: PathBuf,
        expected: PathBuf,
    },
    ConflictingConfiguration(String),
    UnsupportedPlatform,
    Io(io::Error),
}

impl std::fmt::Display for SurfaceSocketError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingRuntimeDirectory => formatter.write_str("XDG_RUNTIME_DIR is required"),
            Self::InvalidSocketPath => formatter.write_str("surface socket path has no parent"),
            Self::ExistingParentNotDirectory(path) => {
                write!(
                    formatter,
                    "surface socket parent is not a directory: {}",
                    path.display()
                )
            }
            Self::ExistingPathNotSocket(path) => {
                write!(
                    formatter,
                    "surface socket path is not a Unix socket: {}",
                    path.display()
                )
            }
            Self::AlreadyRunning => formatter.write_str("BEAR Surface is already running"),
            Self::StaleSocketRequiresManualCleanup(path) => write!(
                formatter,
                "stale BEAR Surface socket requires manual cleanup: {}",
                path.display()
            ),
            Self::InsecurePermissions {
                path,
                expected,
                actual,
            } => write!(
                formatter,
                "unexpected permissions for {}: expected {expected:o}, got {actual:o}",
                path.display()
            ),
            Self::PeerUidMismatch {
                peer_uid,
                expected_uid,
            } => write!(
                formatter,
                "BEAR Surface peer UID {peer_uid} did not match effective UID {expected_uid}"
            ),
            Self::InvalidPeerPid => formatter.write_str("BEAR peer PID was invalid"),
            Self::PeerIdentityUnavailable => {
                formatter.write_str("BEAR peer process identity could not be established")
            }
            Self::PeerCgroupTooLarge => {
                formatter.write_str("BEAR peer cgroup evidence exceeded the bounded limit")
            }
            Self::PidfdUnavailable(error) => {
                write!(
                    formatter,
                    "BEAR peer pidfd could not be established: {error}"
                )
            }
            Self::ActivationInvalidPid => {
                formatter.write_str("invalid systemd LISTEN_PID for BEAR Surface")
            }
            Self::ActivationPidMismatch {
                listen_pid,
                process_pid,
            } => write!(
                formatter,
                "systemd LISTEN_PID {listen_pid} did not match process PID {process_pid}"
            ),
            Self::ActivationInvalidFds => {
                formatter.write_str("invalid systemd LISTEN_FDS for BEAR Surface")
            }
            Self::ActivationInvalidFdCount { listen_fds } => write!(
                formatter,
                "systemd LISTEN_FDS must be exactly 1 for BEAR Surface, got {listen_fds}"
            ),
            Self::ActivationInvalidDescriptor => {
                formatter.write_str("systemd activation descriptor is not the expected listener")
            }
            Self::ActivationUnnamedSocket => {
                formatter.write_str("systemd activation descriptor is not a pathname Unix socket")
            }
            Self::ActivationSocketPathMismatch { actual, expected } => write!(
                formatter,
                "systemd activation socket path {} did not match expected {}",
                actual.display(),
                expected.display()
            ),
            Self::ConflictingConfiguration(details) => {
                write!(formatter, "configuration conflict: {details}")
            }
            Self::UnsupportedPlatform => {
                formatter.write_str("BEAR Surface peer verification is implemented for Linux only")
            }
            Self::Io(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for SurfaceSocketError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PidfdUnavailable(error) | Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for SurfaceSocketError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerCredentials {
    pid: u32,
    uid: u32,
    gid: u32,
}

impl PeerCredentials {
    pub(crate) const fn pid(self) -> u32 {
        self.pid
    }

    pub(crate) const fn uid(self) -> u32 {
        self.uid
    }

    pub(crate) const fn gid(self) -> u32 {
        self.gid
    }
}

#[derive(Debug)]
pub(crate) struct PinnedPeerIdentity {
    credentials: PeerCredentials,
    executable: PathBuf,
    cgroup: String,
    _pidfd: OwnedFd,
}

impl PinnedPeerIdentity {
    pub(crate) const fn pid(&self) -> u32 {
        self.credentials.pid
    }

    pub(crate) const fn uid(&self) -> u32 {
        self.credentials.uid
    }

    pub(crate) fn executable(&self) -> &Path {
        &self.executable
    }

    pub(crate) fn cgroup(&self) -> &str {
        &self.cgroup
    }
}

pub fn surface_socket_path_from_env(
    env: &HashMap<String, String>,
) -> Result<PathBuf, SurfaceSocketError> {
    let runtime_dir = env
        .get("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .ok_or(SurfaceSocketError::MissingRuntimeDirectory)?;
    let bear_socket = env.get("BEAR_SOCKET_DIR").filter(|v| !v.is_empty());
    let wb_socket = env.get("WORKBENCH_SOCKET_DIR").filter(|v| !v.is_empty());
    let socket_dir = match (bear_socket, wb_socket) {
        (Some(b), Some(w)) => {
            if b != w {
                return Err(SurfaceSocketError::ConflictingConfiguration(format!(
                    "both BEAR_SOCKET_DIR ('{b}') and WORKBENCH_SOCKET_DIR ('{w}') are set with differing paths"
                )));
            }
            b.as_str()
        }
        (Some(b), None) => b.as_str(),
        (None, Some(w)) => w.as_str(),
        (None, None) => SURFACE_DIRECTORY,
    };
    Ok(PathBuf::from(runtime_dir)
        .join(socket_dir)
        .join(SURFACE_SOCKET))
}

pub fn bind_surface_listener(socket_path: &Path) -> Result<UnixListener, SurfaceSocketError> {
    let (listener, _owned) = bind_surface_listener_with_ownership(socket_path)?;
    Ok(listener)
}

pub fn bind_surface_listener_with_ownership(
    socket_path: &Path,
) -> Result<(UnixListener, OwnedDirectSocket), SurfaceSocketError> {
    let parent = socket_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or(SurfaceSocketError::InvalidSocketPath)?;
    let raw_file_name = socket_path
        .file_name()
        .ok_or(SurfaceSocketError::InvalidSocketPath)?;
    let file_name = CString::new(raw_file_name.as_bytes())
        .map_err(|_| SurfaceSocketError::InvalidSocketPath)?;

    fs::create_dir_all(parent)?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.file_type().is_dir() {
        return Err(SurfaceSocketError::ExistingParentNotDirectory(
            parent.to_path_buf(),
        ));
    }
    fs::set_permissions(parent, fs::Permissions::from_mode(PRIVATE_DIRECTORY_MODE))?;
    verify_permissions(parent, PRIVATE_DIRECTORY_MODE)?;

    let c_parent = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| SurfaceSocketError::InvalidSocketPath)?;
    let raw_parent_fd = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_parent_fd < 0 {
        let err = io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) {
            return Err(SurfaceSocketError::ExistingParentNotDirectory(
                parent.to_path_buf(),
            ));
        }
        return Err(err.into());
    }
    let parent_dir_fd = unsafe { OwnedFd::from_raw_fd(raw_parent_fd) };

    match fs::symlink_metadata(socket_path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(SurfaceSocketError::ExistingPathNotSocket(
                    socket_path.to_path_buf(),
                ));
            }
            match UnixStream::connect(socket_path) {
                Ok(_) => return Err(SurfaceSocketError::AlreadyRunning),
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    return Err(SurfaceSocketError::StaleSocketRequiresManualCleanup(
                        socket_path.to_path_buf(),
                    ));
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let listener = UnixListener::bind(socket_path)?;
    // Acquire the bound filesystem node relative to the retained parent. O_PATH
    // keeps an unlinked node alive; the listener fd does not pin that inode.
    // O_NOFOLLOW can open a symlink itself with O_PATH, so fstat must check type.
    // Binding and acquisition require the trusted-directory boundary documented
    // in BEAR_TRUST_BOUNDARY.md; they are not atomic against same-UID writers.
    let raw_socket_fd = unsafe {
        libc::openat(
            parent_dir_fd.as_raw_fd(),
            file_name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_socket_fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let socket_object_fd = unsafe { OwnedFd::from_raw_fd(raw_socket_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(socket_object_fd.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
        return Err(SurfaceSocketError::ExistingPathNotSocket(
            socket_path.to_path_buf(),
        ));
    }

    fs::set_permissions(socket_path, fs::Permissions::from_mode(PRIVATE_SOCKET_MODE))?;
    verify_permissions(socket_path, PRIVATE_SOCKET_MODE)?;

    let owned = OwnedDirectSocket {
        parent_dir_fd,
        _socket_object_fd: socket_object_fd,
        file_name,
        path: socket_path.to_path_buf(),
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    };
    Ok((listener, owned))
}

pub fn verify_same_uid(stream: &UnixStream) -> Result<(), SurfaceSocketError> {
    let credentials = peer_credentials(stream)?;
    verify_peer_uid(credentials.uid, effective_uid())
}

fn verify_permissions(path: &Path, expected: u32) -> Result<(), SurfaceSocketError> {
    let actual = fs::symlink_metadata(path)?.permissions().mode() & 0o777;
    if actual != expected {
        return Err(SurfaceSocketError::InsecurePermissions {
            path: path.to_path_buf(),
            expected,
            actual,
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, SurfaceSocketError> {
    let mut credential = LinuxUCred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = u32::try_from(std::mem::size_of::<LinuxUCred>())
        .map_err(|_| io::Error::other("ucred size overflow"))?;
    let result = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut credential as *mut LinuxUCred).cast::<c_void>(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error().into());
    }
    if length != std::mem::size_of::<LinuxUCred>() as u32 {
        return Err(io::Error::other("unexpected ucred length").into());
    }
    if credential.pid <= 0 {
        return Err(SurfaceSocketError::InvalidPeerPid);
    }
    Ok(PeerCredentials {
        pid: u32::try_from(credential.pid).map_err(|_| SurfaceSocketError::InvalidPeerPid)?,
        uid: credential.uid,
        gid: credential.gid,
    })
}

#[cfg(not(target_os = "linux"))]
pub(super) fn peer_credentials(
    _stream: &UnixStream,
) -> Result<PeerCredentials, SurfaceSocketError> {
    Err(SurfaceSocketError::UnsupportedPlatform)
}

pub(super) fn peer_uid(stream: &UnixStream) -> Result<u32, SurfaceSocketError> {
    Ok(peer_credentials(stream)?.uid)
}

#[cfg(target_os = "linux")]
pub(crate) fn pin_peer_identity(
    credentials: PeerCredentials,
) -> Result<PinnedPeerIdentity, SurfaceSocketError> {
    let raw_fd = unsafe {
        libc::syscall(
            libc::SYS_pidfd_open,
            i32::try_from(credentials.pid).map_err(|_| SurfaceSocketError::InvalidPeerPid)?,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(SurfaceSocketError::PidfdUnavailable(
            io::Error::last_os_error(),
        ));
    }
    let raw_fd =
        c_int::try_from(raw_fd).map_err(|_| SurfaceSocketError::PeerIdentityUnavailable)?;
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let proc_root = PathBuf::from("/proc").join(credentials.pid.to_string());
    let executable = fs::read_link(proc_root.join("exe"))
        .map_err(|_| SurfaceSocketError::PeerIdentityUnavailable)?;

    let cgroup_file = fs::File::open(proc_root.join("cgroup"))
        .map_err(|_| SurfaceSocketError::PeerIdentityUnavailable)?;
    let mut cgroup_reader = cgroup_file.take(MAX_PEER_CGROUP_BYTES + 1);
    let mut cgroup = String::new();
    cgroup_reader
        .read_to_string(&mut cgroup)
        .map_err(|_| SurfaceSocketError::PeerIdentityUnavailable)?;
    if u64::try_from(cgroup.len()).unwrap_or(u64::MAX) > MAX_PEER_CGROUP_BYTES {
        return Err(SurfaceSocketError::PeerCgroupTooLarge);
    }

    Ok(PinnedPeerIdentity {
        credentials,
        executable,
        cgroup,
        _pidfd: pidfd,
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn pin_peer_identity(
    _credentials: PeerCredentials,
) -> Result<PinnedPeerIdentity, SurfaceSocketError> {
    Err(SurfaceSocketError::UnsupportedPlatform)
}

pub(super) fn verify_peer_uid(peer_uid: u32, expected_uid: u32) -> Result<(), SurfaceSocketError> {
    if peer_uid != expected_uid {
        return Err(SurfaceSocketError::PeerUidMismatch {
            peer_uid,
            expected_uid,
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn effective_uid() -> u32 {
    unsafe { geteuid() }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn effective_uid() -> u32 {
    0
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxUCred {
    pid: c_int,
    uid: u32,
    gid: u32,
}

#[cfg(target_os = "linux")]
const SOL_SOCKET: c_int = 1;
#[cfg(target_os = "linux")]
const SO_PEERCRED: c_int = 17;

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn getsockopt(
        socket: c_int,
        level: c_int,
        option_name: c_int,
        option_value: *mut c_void,
        option_length: *mut u32,
    ) -> c_int;
    fn geteuid() -> u32;
}
