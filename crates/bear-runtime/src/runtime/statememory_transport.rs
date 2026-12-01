use std::env;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::AsRawFd;
use std::os::raw::c_int;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::error::RuntimeError;
use super::statememory_protocol::{
    MAX_LIVE_EVENT_BYTES, MAX_SNAPSHOT_BYTES, StateMemoryLiveEvent, StateMemorySnapshot,
    parse_live_event, parse_snapshot,
};
use super::statememory_service::StateMemoryRuntimeService;

pub const RECONCILIATION_INTERVAL: Duration = Duration::from_secs(300);
pub const RECONNECT_INITIAL: Duration = Duration::from_millis(250);
pub const RECONNECT_MAX: Duration = Duration::from_secs(5);
const LIVE_READ_TIMEOUT: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMemoryPaths {
    pub snapshot: PathBuf,
    pub live_socket: PathBuf,
    pub provenance_socket: PathBuf,
}

impl StateMemoryPaths {
    pub fn from_roots(state_root: PathBuf, runtime_root: PathBuf) -> Self {
        Self {
            snapshot: state_root.join("export").join("current-v1.json"),
            live_socket: runtime_root.join("live.sock"),
            provenance_socket: runtime_root.join("bear-provenance.sock"),
        }
    }
}

impl Default for StateMemoryPaths {
    fn default() -> Self {
        let state_root = env::var_os("STATEMEMORY_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                home.join(".local")
                    .join("state")
                    .join("logiclab")
                    .join("statememory")
            });
        let runtime_root = env::var_os("STATEMEMORY_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                env::var_os("XDG_RUNTIME_DIR")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", current_euid())))
                    .join("logiclab")
                    .join("statememory")
            });
        Self::from_roots(state_root, runtime_root)
    }
}

impl StateMemoryRuntimeService {
    /// Construct a read-only StateMemory evidence service against explicit local paths.
    ///
    /// Startup probing is deliberately non-fatal: missing or malformed StateMemory
    /// resources degrade only this optional evidence service. A valid snapshot is
    /// retained even when the live socket is currently unavailable.
    pub fn with_paths(paths: StateMemoryPaths) -> Self {
        let mut service = Self::new();
        service.configure_transport_paths(paths.clone());
        let now_unix_seconds = current_unix_seconds();

        match load_snapshot(&paths.snapshot) {
            Ok(snapshot) => {
                service.reconcile_snapshot(snapshot, now_unix_seconds);
                let transport = StateMemoryTransport::new(paths);
                if transport.connect_live().is_err() {
                    service.mark_disconnected(now_unix_seconds);
                }
            }
            Err(error) if is_incompatible(&error) => service.mark_incompatible(),
            Err(_) => service.mark_unavailable(),
        }

        service
    }
}

#[derive(Debug)]
pub enum StateMemoryTransportEvent {
    Snapshot(StateMemorySnapshot),
    Live(StateMemoryLiveEvent),
    Connected,
    Disconnected,
    Unavailable,
    Incompatible,
}

pub struct StateMemoryTransport {
    paths: StateMemoryPaths,
}

impl StateMemoryTransport {
    pub fn new(paths: StateMemoryPaths) -> Self {
        Self { paths }
    }

    pub fn paths(&self) -> &StateMemoryPaths {
        &self.paths
    }

    pub fn connect_live(&self) -> Result<UnixStream, RuntimeError> {
        let stream = UnixStream::connect(&self.paths.live_socket).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!(
                "StateMemory live socket unavailable: {}",
                bounded_io_error(&error)
            ))
        })?;
        verify_same_uid_peer(&stream)?;
        stream
            .set_read_timeout(Some(LIVE_READ_TIMEOUT))
            .map_err(io_error)?;
        Ok(stream)
    }

    pub fn run(
        &self,
        stop_flag: Arc<AtomicBool>,
        event_tx: Sender<StateMemoryTransportEvent>,
    ) -> Result<(), RuntimeError> {
        let mut backoff = RECONNECT_INITIAL;

        while !stop_flag.load(Ordering::Acquire) {
            match self.connect_live() {
                Ok(stream) => {
                    backoff = RECONNECT_INITIAL;
                    if !self.reconcile_before_live(&event_tx)? {
                        interruptible_sleep(&stop_flag, backoff);
                        continue;
                    }
                    if event_tx.send(StateMemoryTransportEvent::Connected).is_err() {
                        return Ok(());
                    }

                    let mut reader = BufReader::new(stream);
                    let mut next_reconciliation = Instant::now() + RECONCILIATION_INTERVAL;
                    loop {
                        if stop_flag.load(Ordering::Acquire) {
                            return Ok(());
                        }
                        if Instant::now() >= next_reconciliation {
                            self.publish_reconciliation(&event_tx);
                            next_reconciliation = Instant::now() + RECONCILIATION_INTERVAL;
                        }

                        match read_bounded_line(&mut reader) {
                            Ok(Some(line)) => match parse_live_event(&line) {
                                Ok(event) => {
                                    if event_tx
                                        .send(StateMemoryTransportEvent::Live(event))
                                        .is_err()
                                    {
                                        return Ok(());
                                    }
                                }
                                Err(_) => {
                                    // Malformed live input is discarded. Snapshot reconciliation
                                    // remains the authoritative repair path.
                                }
                            },
                            Ok(None) => break,
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                ) => {}
                            Err(_) => break,
                        }
                    }
                    if event_tx
                        .send(StateMemoryTransportEvent::Disconnected)
                        .is_err()
                    {
                        return Ok(());
                    }
                }
                Err(_) => {
                    if event_tx
                        .send(StateMemoryTransportEvent::Unavailable)
                        .is_err()
                    {
                        return Ok(());
                    }
                }
            }

            interruptible_sleep(&stop_flag, backoff);
            backoff = (backoff * 2).min(RECONNECT_MAX);
        }
        Ok(())
    }

    fn reconcile_before_live(
        &self,
        event_tx: &Sender<StateMemoryTransportEvent>,
    ) -> Result<bool, RuntimeError> {
        match load_snapshot(&self.paths.snapshot) {
            Ok(snapshot) => {
                if event_tx
                    .send(StateMemoryTransportEvent::Snapshot(snapshot))
                    .is_err()
                {
                    return Ok(false);
                }
                Ok(true)
            }
            Err(error) if is_incompatible(&error) => {
                let _ = event_tx.send(StateMemoryTransportEvent::Incompatible);
                Ok(false)
            }
            Err(_) => {
                let _ = event_tx.send(StateMemoryTransportEvent::Unavailable);
                Ok(false)
            }
        }
    }

    fn publish_reconciliation(&self, event_tx: &Sender<StateMemoryTransportEvent>) {
        match load_snapshot(&self.paths.snapshot) {
            Ok(snapshot) => {
                let _ = event_tx.send(StateMemoryTransportEvent::Snapshot(snapshot));
            }
            Err(error) if is_incompatible(&error) => {
                let _ = event_tx.send(StateMemoryTransportEvent::Incompatible);
            }
            Err(_) => {
                // Keep the last valid evidence. A transient malformed/missing snapshot
                // must not erase an already reconciled view.
            }
        }
    }
}

pub fn load_snapshot(path: &Path) -> Result<StateMemorySnapshot, RuntimeError> {
    let file = File::open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            RuntimeError::ResourceUnavailable("StateMemory snapshot unavailable".to_string())
        } else {
            io_error(error)
        }
    })?;
    let mut payload = Vec::with_capacity(64 * 1024);
    file.take((MAX_SNAPSHOT_BYTES + 1) as u64)
        .read_to_end(&mut payload)
        .map_err(io_error)?;
    if payload.len() > MAX_SNAPSHOT_BYTES {
        return Err(RuntimeError::InvalidConfiguration(
            "statememory_protocol:snapshot_too_large".to_string(),
        ));
    }
    parse_snapshot(&payload)
}

fn read_bounded_line(reader: &mut BufReader<UnixStream>) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::with_capacity(1024);
    let mut limited = (&mut *reader).take((MAX_LIVE_EVENT_BYTES + 2) as u64);
    let count = limited.read_until(b'\n', &mut line)?;
    if count == 0 {
        return Ok(None);
    }
    if line.len() > MAX_LIVE_EVENT_BYTES + 1 || !line.ends_with(b"\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "StateMemory live frame exceeded bound or lacked newline",
        ));
    }
    Ok(Some(line))
}

fn interruptible_sleep(stop_flag: &AtomicBool, duration: Duration) {
    let started = Instant::now();
    while !stop_flag.load(Ordering::Acquire) && started.elapsed() < duration {
        let remaining = duration.saturating_sub(started.elapsed());
        thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn is_incompatible(error: &RuntimeError) -> bool {
    matches!(
        error,
        RuntimeError::InvalidConfiguration(message) if message.contains("incompatible_schema")
    )
}

fn io_error(error: io::Error) -> RuntimeError {
    RuntimeError::IOError(bounded_io_error(&error))
}

fn bounded_io_error(error: &io::Error) -> String {
    let text = error.to_string();
    text.chars().take(256).collect()
}

#[cfg(target_os = "linux")]
fn verify_same_uid_peer(stream: &UnixStream) -> Result<(), RuntimeError> {
    let mut credential = LinuxUCred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = u32::try_from(std::mem::size_of::<LinuxUCred>())
        .map_err(|_| RuntimeError::IOError("ucred size overflow".to_string()))?;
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
        return Err(io_error(io::Error::last_os_error()));
    }
    let expected_uid = current_euid();
    if credential.uid != expected_uid {
        return Err(RuntimeError::PermissionDenied(format!(
            "StateMemory peer UID {} did not match BEAR UID {}",
            credential.uid, expected_uid
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn verify_same_uid_peer(_stream: &UnixStream) -> Result<(), RuntimeError> {
    Err(RuntimeError::ResourceUnavailable(
        "StateMemory peer credential verification is implemented for Linux/Kubuntu v1 only"
            .to_string(),
    ))
}

#[cfg(target_os = "linux")]
fn current_euid() -> u32 {
    unsafe { geteuid() }
}

#[cfg(not(target_os = "linux"))]
fn current_euid() -> u32 {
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
