use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::ffi::{OsStr, c_void};
#[cfg(target_os = "linux")]
use std::os::fd::{FromRawFd, RawFd};
#[cfg(target_os = "linux")]
use std::os::raw::{c_char, c_int};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

use crate::service::unix_server::{
    OwnedDirectSocket, SurfaceSocketError, bind_surface_listener_with_ownership,
    surface_socket_path_from_env,
};

#[cfg(target_os = "linux")]
const SYSTEMD_FIRST_SOCKET_FD: RawFd = 3;
const LISTEN_PID: &str = "LISTEN_PID";
const LISTEN_FDS: &str = "LISTEN_FDS";

#[derive(Debug)]
pub enum ListenerOwnership {
    Direct(OwnedDirectSocket),
    SystemdActivated,
}

#[derive(Debug)]
pub struct AcquiredSurfaceListener {
    pub listener: UnixListener,
    pub ownership: ListenerOwnership,
}

pub fn acquire_surface_listener(
    env: &HashMap<String, String>,
) -> Result<UnixListener, SurfaceSocketError> {
    acquire_surface_listener_with_ownership(env).map(|acquired| acquired.listener)
}

pub fn acquire_surface_listener_with_ownership(
    env: &HashMap<String, String>,
) -> Result<AcquiredSurfaceListener, SurfaceSocketError> {
    let socket_path = surface_socket_path_from_env(env)?;
    if !has_activation_metadata(env) {
        let (listener, owned) = bind_surface_listener_with_ownership(&socket_path)?;
        return Ok(AcquiredSurfaceListener {
            listener,
            ownership: ListenerOwnership::Direct(owned),
        });
    }

    let listener = acquire_activated_listener(env, &socket_path)?;
    Ok(AcquiredSurfaceListener {
        listener,
        ownership: ListenerOwnership::SystemdActivated,
    })
}

fn has_activation_metadata(env: &HashMap<String, String>) -> bool {
    env.contains_key(LISTEN_PID) || env.contains_key(LISTEN_FDS)
}

#[cfg(target_os = "linux")]
fn acquire_activated_listener(
    env: &HashMap<String, String>,
    socket_path: &Path,
) -> Result<UnixListener, SurfaceSocketError> {
    let listen_pid = parse_listen_pid(env)?;
    let process_pid = std::process::id();
    if listen_pid != process_pid {
        return Err(SurfaceSocketError::ActivationPidMismatch {
            listen_pid,
            process_pid,
        });
    }

    let listen_fds = parse_listen_fds(env)?;
    if listen_fds != 1 {
        return Err(SurfaceSocketError::ActivationInvalidFdCount { listen_fds });
    }

    validate_listener_descriptor(SYSTEMD_FIRST_SOCKET_FD, socket_path)?;
    set_close_on_exec(SYSTEMD_FIRST_SOCKET_FD)?;
    clear_activation_environment();
    // SAFETY: LISTEN_PID/LISTEN_FDS identify this process and exactly one inherited
    // descriptor. The descriptor has been verified as fd 3, a listening AF_UNIX
    // SOCK_STREAM pathname socket bound to the canonical BEAR Surface path, so
    // ownership can be transferred to UnixListener for the server lifetime.
    Ok(unsafe { UnixListener::from_raw_fd(SYSTEMD_FIRST_SOCKET_FD) })
}

#[cfg(not(target_os = "linux"))]
fn acquire_activated_listener(
    _env: &HashMap<String, String>,
    _socket_path: &std::path::Path,
) -> Result<UnixListener, SurfaceSocketError> {
    Err(SurfaceSocketError::UnsupportedPlatform)
}

fn parse_listen_pid(env: &HashMap<String, String>) -> Result<u32, SurfaceSocketError> {
    env.get(LISTEN_PID)
        .ok_or(SurfaceSocketError::ActivationInvalidPid)?
        .parse::<u32>()
        .map_err(|_| SurfaceSocketError::ActivationInvalidPid)
}

fn parse_listen_fds(env: &HashMap<String, String>) -> Result<usize, SurfaceSocketError> {
    env.get(LISTEN_FDS)
        .ok_or(SurfaceSocketError::ActivationInvalidFds)?
        .parse::<usize>()
        .map_err(|_| SurfaceSocketError::ActivationInvalidFds)
}

#[cfg(target_os = "linux")]
fn set_close_on_exec(fd: RawFd) -> Result<(), SurfaceSocketError> {
    let result = unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) };
    if result != 0 {
        return Err(SurfaceSocketError::ActivationInvalidDescriptor);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn clear_activation_environment() {
    // SAFETY: BEAR calls this during single-threaded service startup immediately
    // after adopting the systemd listener, before it spawns child processes.
    unsafe {
        std::env::remove_var(LISTEN_PID);
        std::env::remove_var(LISTEN_FDS);
    }
}

#[cfg(target_os = "linux")]
fn validate_listener_descriptor(fd: RawFd, expected_path: &Path) -> Result<(), SurfaceSocketError> {
    verify_socket_type(fd)?;
    verify_socket_accepting(fd)?;
    let actual_path = unix_socket_path(fd)?;
    if actual_path != expected_path {
        return Err(SurfaceSocketError::ActivationSocketPathMismatch {
            actual: actual_path,
            expected: expected_path.to_path_buf(),
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_socket_type(fd: RawFd) -> Result<(), SurfaceSocketError> {
    let mut socket_type: c_int = 0;
    getsockopt_int(fd, SO_TYPE, &mut socket_type)?;
    if socket_type != SOCK_STREAM {
        return Err(SurfaceSocketError::ActivationInvalidDescriptor);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_socket_accepting(fd: RawFd) -> Result<(), SurfaceSocketError> {
    let mut accepting: c_int = 0;
    getsockopt_int(fd, SO_ACCEPTCONN, &mut accepting)?;
    if accepting == 0 {
        return Err(SurfaceSocketError::ActivationInvalidDescriptor);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn getsockopt_int(
    fd: RawFd,
    option_name: c_int,
    output: &mut c_int,
) -> Result<(), SurfaceSocketError> {
    let mut length = u32::try_from(std::mem::size_of::<c_int>())
        .map_err(|_| SurfaceSocketError::ActivationInvalidDescriptor)?;
    let result = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            option_name,
            (output as *mut c_int).cast::<c_void>(),
            &mut length,
        )
    };
    if result != 0 || length != std::mem::size_of::<c_int>() as u32 {
        return Err(SurfaceSocketError::ActivationInvalidDescriptor);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn unix_socket_path(fd: RawFd) -> Result<PathBuf, SurfaceSocketError> {
    let mut address = LinuxSockAddrUnix {
        sun_family: 0,
        sun_path: [0; UNIX_PATH_BYTES],
    };
    let mut length = u32::try_from(std::mem::size_of::<LinuxSockAddrUnix>())
        .map_err(|_| SurfaceSocketError::ActivationInvalidDescriptor)?;
    let result = unsafe {
        getsockname(
            fd,
            (&mut address as *mut LinuxSockAddrUnix).cast::<c_void>(),
            &mut length,
        )
    };
    if result != 0 || address.sun_family != AF_UNIX {
        return Err(SurfaceSocketError::ActivationInvalidDescriptor);
    }

    let address_base = (&address as *const LinuxSockAddrUnix).cast::<u8>() as usize;
    let path_base = address.sun_path.as_ptr().cast::<u8>() as usize;
    let path_offset = path_base
        .checked_sub(address_base)
        .ok_or(SurfaceSocketError::ActivationInvalidDescriptor)?;
    let total_length =
        usize::try_from(length).map_err(|_| SurfaceSocketError::ActivationInvalidDescriptor)?;
    let path_length = total_length
        .checked_sub(path_offset)
        .ok_or(SurfaceSocketError::ActivationUnnamedSocket)?;
    let raw_path = &address.sun_path[..path_length.min(UNIX_PATH_BYTES)];
    let bytes: Vec<u8> = raw_path.iter().map(|byte| *byte as u8).collect();
    if bytes.is_empty() || bytes[0] == 0 {
        return Err(SurfaceSocketError::ActivationUnnamedSocket);
    }
    let path_bytes = bytes
        .iter()
        .position(|byte| *byte == 0)
        .map(|nul| &bytes[..nul])
        .unwrap_or(bytes.as_slice());
    if path_bytes.is_empty() {
        return Err(SurfaceSocketError::ActivationUnnamedSocket);
    }
    Ok(PathBuf::from(OsStr::from_bytes(path_bytes)))
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxSockAddrUnix {
    sun_family: u16,
    sun_path: [c_char; UNIX_PATH_BYTES],
}

#[cfg(target_os = "linux")]
const UNIX_PATH_BYTES: usize = 108;
#[cfg(target_os = "linux")]
const AF_UNIX: u16 = 1;
#[cfg(target_os = "linux")]
const SOL_SOCKET: c_int = 1;
#[cfg(target_os = "linux")]
const SO_TYPE: c_int = 3;
#[cfg(target_os = "linux")]
const SO_ACCEPTCONN: c_int = 30;
#[cfg(target_os = "linux")]
const SOCK_STREAM: c_int = 1;
#[cfg(target_os = "linux")]
const F_SETFD: c_int = 2;
#[cfg(target_os = "linux")]
const FD_CLOEXEC: c_int = 1;

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn fcntl(fd: c_int, command: c_int, flags: c_int) -> c_int;
    fn getsockopt(
        socket: c_int,
        level: c_int,
        option_name: c_int,
        option_value: *mut c_void,
        option_length: *mut u32,
    ) -> c_int;
    fn getsockname(socket: c_int, address: *mut c_void, address_length: *mut u32) -> c_int;
}
