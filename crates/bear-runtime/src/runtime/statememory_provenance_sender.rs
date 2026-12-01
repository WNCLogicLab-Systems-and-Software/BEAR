use std::ffi::c_void;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::raw::c_int;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::RuntimeError;
use super::statememory_protocol::{
    BearProvenanceAck, BearProvenanceEvent, MAX_ACK_BYTES, MAX_BEAR_PROVENANCE_BYTES,
    parse_bear_ack,
};

#[path = "statememory_provenance_serialization.rs"]
mod serialization;
pub use serialization::serialize_bear_provenance;

pub const PROVENANCE_ACK_TIMEOUT: Duration = Duration::from_secs(2);
pub const PROVENANCE_RECONNECT_INITIAL: Duration = Duration::from_millis(250);
pub const PROVENANCE_RECONNECT_MAX: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct ProvenanceSender {
    socket_path: PathBuf,
    timeout: Duration,
}

impl ProvenanceSender {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            timeout: PROVENANCE_ACK_TIMEOUT,
        }
    }

    pub fn with_timeout(socket_path: PathBuf, timeout: Duration) -> Self {
        Self {
            socket_path,
            timeout,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn send(&self, event: &BearProvenanceEvent) -> Result<BearProvenanceAck, RuntimeError> {
        let serialized = serialize_bear_provenance(event)?;
        self.send_serialized(&event.event_id, &serialized)
    }

    pub fn send_serialized(
        &self,
        event_id: &str,
        serialized: &[u8],
    ) -> Result<BearProvenanceAck, RuntimeError> {
        if event_id.is_empty() {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:empty_event_id".to_string(),
            ));
        }
        if serialized.is_empty() {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:empty_serialized_event".to_string(),
            ));
        }
        if serialized.len() > MAX_BEAR_PROVENANCE_BYTES {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:event_too_large".to_string(),
            ));
        }
        if serialized.contains(&b'\n') {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:invalid_ndjson_frame".to_string(),
            ));
        }

        let mut stream = UnixStream::connect(&self.socket_path).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!(
                "StateMemory provenance socket unavailable: {}",
                bounded_io_error(&error)
            ))
        })?;
        verify_same_uid_peer(&stream)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(io_error)?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(io_error)?;

        stream.write_all(serialized).map_err(io_error)?;
        stream.write_all(b"\n").map_err(io_error)?;
        stream.flush().map_err(io_error)?;

        let mut reader = BufReader::new(stream);
        let line = read_bounded_ack_line(&mut reader)?;
        let ack = parse_bear_ack(&line)?;
        if ack.event_id != event_id {
            return Err(RuntimeError::InvalidConfiguration(
                "statememory_provenance:ack_event_id_mismatch".to_string(),
            ));
        }
        Ok(ack)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenanceBackoff {
    current: Duration,
}

impl Default for ProvenanceBackoff {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvenanceBackoff {
    pub const fn new() -> Self {
        Self {
            current: PROVENANCE_RECONNECT_INITIAL,
        }
    }

    pub const fn current(&self) -> Duration {
        self.current
    }

    pub fn advance(&mut self) {
        self.current = (self.current * 2).min(PROVENANCE_RECONNECT_MAX);
    }

    pub fn reset(&mut self) {
        self.current = PROVENANCE_RECONNECT_INITIAL;
    }
}

fn read_bounded_ack_line(reader: &mut BufReader<UnixStream>) -> Result<Vec<u8>, RuntimeError> {
    let mut line = Vec::with_capacity(256);
    let mut limited = (&mut *reader).take((MAX_ACK_BYTES + 2) as u64);
    let count = limited.read_until(b'\n', &mut line).map_err(io_error)?;
    if count == 0 {
        return Err(RuntimeError::IOError(
            "StateMemory provenance ACK connection closed before ACK".to_string(),
        ));
    }
    if !line.ends_with(b"\n") || line.len() > MAX_ACK_BYTES + 1 {
        return Err(RuntimeError::InvalidConfiguration(
            "statememory_provenance:ack_too_large_or_missing_newline".to_string(),
        ));
    }
    Ok(line)
}

fn io_error(error: io::Error) -> RuntimeError {
    RuntimeError::IOError(bounded_io_error(&error))
}

fn bounded_io_error(error: &io::Error) -> String {
    error.to_string().chars().take(256).collect()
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
