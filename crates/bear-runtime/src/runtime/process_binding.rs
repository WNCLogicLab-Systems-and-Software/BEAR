use crate::runtime::communication::{CommunicationEdgeRequirement, WorkerCommunicationPlan};
use crate::runtime::containment::{CapsuleUid, ContainmentError, ProcessBindingUid};
use crate::runtime::requester_identity::{RequesterInstanceUid, RequesterUid};
use std::fmt;
use std::fs;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

const MAX_RUNTIME_EPOCH_BYTES: usize = 128;
const MAX_CGROUP_PATH_BYTES: usize = 1024;
pub const MAX_PROCESS_BINDING_MESSAGE_BYTES: usize = 4096;

// Linux UAPI constants. SO_PASSPIDFD was added in Linux 6.5 and is not
// currently exported by libc 0.2.189 on all supported libc targets.
#[cfg(target_os = "linux")]
const SO_PASSPIDFD: libc::c_int = 76;
#[cfg(target_os = "linux")]
const SCM_PIDFD: libc::c_int = 0x04;

#[derive(Clone, Eq, PartialEq)]
struct ProcessCommunicationBinding {
    plan: WorkerCommunicationPlan,
    containment_spec_digest: String,
}

#[derive(Clone, Eq, PartialEq)]
pub struct ProcessBinding {
    pub binding_uid: ProcessBindingUid,
    pub capsule_uid: CapsuleUid,
    pub requester_uid: RequesterUid,
    pub requester_instance_uid: RequesterInstanceUid,
    runtime_epoch_uid: String,
    expected_peer_uid: u32,
    expected_control_group: String,
    communication_binding: Option<ProcessCommunicationBinding>,
}

impl fmt::Debug for ProcessBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProcessBinding")
            .field("binding_uid", &self.binding_uid)
            .field("capsule_uid", &self.capsule_uid)
            .field("requester_uid", &self.requester_uid)
            .field("requester_instance_uid", &self.requester_instance_uid)
            .field("runtime_epoch_uid", &self.runtime_epoch_uid)
            .field("expected_peer_uid", &self.expected_peer_uid)
            .field("expected_control_group", &"[KERNEL PATH]")
            .field(
                "communication_binding",
                &self
                    .communication_binding
                    .as_ref()
                    .map(|binding| (&binding.plan.plan_digest, &binding.containment_spec_digest)),
            )
            .finish()
    }
}

impl ProcessBinding {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        binding_uid: ProcessBindingUid,
        capsule_uid: CapsuleUid,
        requester_uid: RequesterUid,
        requester_instance_uid: RequesterInstanceUid,
        runtime_epoch_uid: impl Into<String>,
        expected_peer_uid: u32,
        expected_control_group: impl Into<String>,
    ) -> Result<Self, ContainmentError> {
        let runtime_epoch_uid = runtime_epoch_uid.into();
        validate_runtime_epoch(&runtime_epoch_uid)?;
        let expected_control_group = expected_control_group.into();
        validate_cgroup_path(&expected_control_group)?;

        Ok(Self {
            binding_uid,
            capsule_uid,
            requester_uid,
            requester_instance_uid,
            runtime_epoch_uid,
            expected_peer_uid,
            expected_control_group,
            communication_binding: None,
        })
    }

    pub(crate) fn bind_communication_plan(
        &mut self,
        plan: &WorkerCommunicationPlan,
        containment_spec_digest: &str,
    ) -> Result<(), ContainmentError> {
        plan.validate_strict()
            .map_err(|_| ContainmentError::CommunicationPlanInvalid)?;
        if plan.capsule_uid != self.capsule_uid {
            return Err(ContainmentError::CommunicationBindingMismatch);
        }
        validate_binding_digest(containment_spec_digest)?;

        let next = ProcessCommunicationBinding {
            plan: plan.clone(),
            containment_spec_digest: containment_spec_digest.to_string(),
        };
        match self.communication_binding.as_ref() {
            None => {
                self.communication_binding = Some(next);
                Ok(())
            }
            Some(existing) if existing == &next => Ok(()),
            Some(_) => Err(ContainmentError::CommunicationBindingMismatch),
        }
    }

    pub(crate) fn verify_communication_edge(
        &self,
        requirement: &CommunicationEdgeRequirement,
    ) -> Result<(), ContainmentError> {
        let binding = self
            .communication_binding
            .as_ref()
            .ok_or(ContainmentError::CommunicationBindingMismatch)?;

        binding
            .plan
            .validate_strict()
            .map_err(|_| ContainmentError::CommunicationPlanInvalid)?;
        if binding.plan.capsule_uid != self.capsule_uid {
            return Err(ContainmentError::CommunicationBindingMismatch);
        }
        validate_binding_digest(&binding.containment_spec_digest)?;

        if !binding.plan.allows_requirement(requirement) {
            return Err(ContainmentError::CommunicationEdgeDenied);
        }

        Ok(())
    }

    pub(crate) fn runtime_epoch_uid(&self) -> &str {
        &self.runtime_epoch_uid
    }

    pub(crate) fn expected_control_group(&self) -> &str {
        &self.expected_control_group
    }
}

trait PeerLifetime: Send + Sync {
    fn is_alive(&self) -> Result<bool, ContainmentError>;
    fn kernel_pid(&self) -> Result<u32, ContainmentError>;
}

struct LinuxPidfd {
    fd: OwnedFd,
}

impl fmt::Debug for LinuxPidfd {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LinuxPidfd([KERNEL HANDLE])")
    }
}

impl PeerLifetime for LinuxPidfd {
    fn is_alive(&self) -> Result<bool, ContainmentError> {
        #[cfg(target_os = "linux")]
        {
            let mut descriptor = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: descriptor points to one initialized pollfd value and
            // timeout zero makes this a nonblocking liveness query.
            let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
            if result < 0 {
                return Err(ContainmentError::PidfdUnavailable);
            }
            return Ok(result == 0);
        }

        #[cfg(not(target_os = "linux"))]
        {
            Err(ContainmentError::PidfdUnavailable)
        }
    }

    fn kernel_pid(&self) -> Result<u32, ContainmentError> {
        let path = format!("/proc/self/fdinfo/{}", self.fd.as_raw_fd());
        let contents = fs::read_to_string(path).map_err(|_| ContainmentError::PidfdUnavailable)?;
        let value = contents
            .lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .map(str::trim)
            .ok_or(ContainmentError::PeerEvidenceMalformed)?;
        let pid = value
            .parse::<i64>()
            .map_err(|_| ContainmentError::PeerEvidenceMalformed)?;
        if pid <= 0 {
            return Err(ContainmentError::PidfdDead);
        }
        u32::try_from(pid).map_err(|_| ContainmentError::PeerEvidenceMalformed)
    }
}

pub struct KernelPeerEvidence {
    binding_uid: ProcessBindingUid,
    capsule_uid: CapsuleUid,
    requester_uid: RequesterUid,
    requester_instance_uid: RequesterInstanceUid,
    runtime_epoch_uid: String,
    peer_pid: u32,
    peer_uid: u32,
    peer_gid: u32,
    observed_control_group: String,
    lifetime: Arc<dyn PeerLifetime>,
}

impl fmt::Debug for KernelPeerEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KernelPeerEvidence")
            .field("binding_uid", &self.binding_uid)
            .field("capsule_uid", &self.capsule_uid)
            .field("requester_uid", &self.requester_uid)
            .field("requester_instance_uid", &self.requester_instance_uid)
            .field("runtime_epoch_uid", &self.runtime_epoch_uid)
            .field("peer_pid", &self.peer_pid)
            .field("peer_uid", &self.peer_uid)
            .field("peer_gid", &self.peer_gid)
            .field("observed_control_group", &"[KERNEL PATH]")
            .field("pidfd", &"[KERNEL HANDLE]")
            .finish()
    }
}

pub struct ReceivedPeerMessage {
    pub payload: Vec<u8>,
    pub evidence: KernelPeerEvidence,
}

pub trait ProcessEvidenceVerifier: Send + Sync {
    fn verify_live_peer(
        &self,
        expected: &ProcessBinding,
        evidence: &KernelPeerEvidence,
    ) -> Result<(), ContainmentError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxProcessEvidenceVerifier;

impl ProcessEvidenceVerifier for LinuxProcessEvidenceVerifier {
    fn verify_live_peer(
        &self,
        expected: &ProcessBinding,
        evidence: &KernelPeerEvidence,
    ) -> Result<(), ContainmentError> {
        if evidence.binding_uid != expected.binding_uid {
            return Err(ContainmentError::ProcessBindingMismatch);
        }
        if evidence.capsule_uid != expected.capsule_uid
            || evidence.runtime_epoch_uid != expected.runtime_epoch_uid
        {
            return Err(ContainmentError::StaleCapsule);
        }
        if evidence.requester_uid != expected.requester_uid
            || evidence.requester_instance_uid != expected.requester_instance_uid
        {
            return Err(ContainmentError::ProcessBindingMismatch);
        }
        if evidence.peer_pid == 0 || evidence.observed_control_group.is_empty() {
            return Err(ContainmentError::PeerEvidenceMalformed);
        }
        if evidence.peer_uid != expected.expected_peer_uid {
            return Err(ContainmentError::PeerCredentialMismatch);
        }
        if !cgroup_is_within(
            &evidence.observed_control_group,
            &expected.expected_control_group,
        ) {
            return Err(ContainmentError::CgroupBindingMismatch);
        }

        let pidfd_pid = evidence.lifetime.kernel_pid()?;
        if pidfd_pid != evidence.peer_pid {
            return Err(ContainmentError::ProcessBindingMismatch);
        }
        if !evidence.lifetime.is_alive()? {
            return Err(ContainmentError::PidfdDead);
        }

        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub fn configure_worker_authority_socket(fd: RawFd) -> Result<(), ContainmentError> {
    let enabled: libc::c_int = 1;
    let length = size_of::<libc::c_int>() as libc::socklen_t;

    // SAFETY: fd is borrowed, enabled points to a valid integer for length
    // bytes, and SOL_SOCKET options do not outlive the call.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            (&enabled as *const libc::c_int).cast(),
            length,
        )
    } != 0
    {
        return Err(ContainmentError::PeerEvidenceMalformed);
    }

    // SAFETY: same pointer/length invariant as SO_PASSCRED. A kernel that
    // cannot supply per-message pidfds fails strict process binding closed.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_PASSPIDFD,
            (&enabled as *const libc::c_int).cast(),
            length,
        )
    } != 0
    {
        return Err(ContainmentError::PidfdUnavailable);
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn configure_worker_authority_socket(_fd: RawFd) -> Result<(), ContainmentError> {
    Err(ContainmentError::PidfdUnavailable)
}

#[cfg(target_os = "linux")]
pub fn receive_worker_authority_message(
    fd: RawFd,
    binding: &ProcessBinding,
) -> Result<ReceivedPeerMessage, ContainmentError> {
    configure_worker_authority_socket(fd)?;

    let mut payload = vec![0_u8; MAX_PROCESS_BINDING_MESSAGE_BYTES];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };

    // Allocate ancillary storage with native-word alignment. The buffer has
    // room for exactly one ucred and one pidfd control message.
    let control_bytes = unsafe {
        libc::CMSG_SPACE(size_of::<libc::ucred>() as libc::c_uint)
            + libc::CMSG_SPACE(size_of::<libc::c_int>() as libc::c_uint)
    } as usize;
    let words = control_bytes.div_ceil(size_of::<libc::c_long>());
    let mut control = vec![0 as libc::c_long; words];

    // SAFETY: zeroed msghdr is valid before fields are populated below.
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len() * size_of::<libc::c_long>();

    // SAFETY: message references live payload/control buffers for the entire
    // recvmsg call. MSG_CMSG_CLOEXEC prevents received descriptors leaking
    // across a later exec.
    let received = unsafe { libc::recvmsg(fd, &mut message, libc::MSG_CMSG_CLOEXEC) };
    if received <= 0 {
        return Err(ContainmentError::PeerEvidenceMalformed);
    }
    if message.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
        return Err(ContainmentError::PeerEvidenceMalformed);
    }

    let mut credentials: Option<libc::ucred> = None;
    let mut pidfd: Option<OwnedFd> = None;
    let mut unexpected_rights = false;

    // SAFETY: CMSG helpers walk only the kernel-populated ancillary region in
    // message. Each payload is length-checked before being read.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET {
                if (*header).cmsg_type == libc::SCM_CREDENTIALS {
                    if credentials.is_some()
                        || (*header).cmsg_len
                            < libc::CMSG_LEN(size_of::<libc::ucred>() as libc::c_uint) as usize
                    {
                        return Err(ContainmentError::PeerEvidenceMalformed);
                    }
                    credentials = Some(std::ptr::read_unaligned(
                        libc::CMSG_DATA(header).cast::<libc::ucred>(),
                    ));
                } else if (*header).cmsg_type == SCM_PIDFD {
                    if pidfd.is_some()
                        || (*header).cmsg_len
                            < libc::CMSG_LEN(size_of::<libc::c_int>() as libc::c_uint) as usize
                    {
                        return Err(ContainmentError::PeerEvidenceMalformed);
                    }
                    let raw =
                        std::ptr::read_unaligned(libc::CMSG_DATA(header).cast::<libc::c_int>());
                    if raw < 0 {
                        return Err(ContainmentError::PeerEvidenceMalformed);
                    }
                    pidfd = Some(OwnedFd::from_raw_fd(raw));
                } else if (*header).cmsg_type == libc::SCM_RIGHTS {
                    let header_bytes = libc::CMSG_LEN(0) as usize;
                    if (*header).cmsg_len >= header_bytes {
                        let data_bytes = (*header).cmsg_len - header_bytes;
                        let count = data_bytes / size_of::<libc::c_int>();
                        let data = libc::CMSG_DATA(header).cast::<libc::c_int>();
                        for index in 0..count {
                            let raw = std::ptr::read_unaligned(data.add(index));
                            if raw >= 0 {
                                drop(OwnedFd::from_raw_fd(raw));
                            }
                        }
                    }
                    unexpected_rights = true;
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }

    if unexpected_rights {
        return Err(ContainmentError::PeerEvidenceMalformed);
    }

    let credentials = credentials.ok_or(ContainmentError::PeerEvidenceMalformed)?;
    if credentials.pid <= 0 {
        return Err(ContainmentError::PeerEvidenceMalformed);
    }
    let peer_pid =
        u32::try_from(credentials.pid).map_err(|_| ContainmentError::PeerEvidenceMalformed)?;
    let pidfd = pidfd.ok_or(ContainmentError::PidfdUnavailable)?;
    let observed_control_group = read_unified_cgroup(peer_pid)?;

    payload.truncate(received as usize);
    Ok(ReceivedPeerMessage {
        payload,
        evidence: KernelPeerEvidence {
            binding_uid: binding.binding_uid.clone(),
            capsule_uid: binding.capsule_uid.clone(),
            requester_uid: binding.requester_uid.clone(),
            requester_instance_uid: binding.requester_instance_uid.clone(),
            runtime_epoch_uid: binding.runtime_epoch_uid.clone(),
            peer_pid,
            peer_uid: credentials.uid,
            peer_gid: credentials.gid,
            observed_control_group,
            lifetime: Arc::new(LinuxPidfd { fd: pidfd }),
        },
    })
}

#[cfg(not(target_os = "linux"))]
pub fn receive_worker_authority_message(
    _fd: RawFd,
    _binding: &ProcessBinding,
) -> Result<ReceivedPeerMessage, ContainmentError> {
    Err(ContainmentError::PidfdUnavailable)
}

fn read_unified_cgroup(pid: u32) -> Result<String, ContainmentError> {
    let contents = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| ContainmentError::ProcessNotInCapsule)?;
    contents
        .lines()
        .find_map(|line| {
            let mut parts = line.splitn(3, ':');
            let hierarchy = parts.next()?;
            let controllers = parts.next()?;
            let path = parts.next()?;
            (hierarchy == "0" && controllers.is_empty()).then(|| path.to_string())
        })
        .filter(|path| validate_cgroup_path(path).is_ok())
        .ok_or(ContainmentError::ProcessNotInCapsule)
}

fn cgroup_is_within(observed: &str, expected: &str) -> bool {
    observed == expected
        || observed
            .strip_prefix(expected)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn validate_runtime_epoch(value: &str) -> Result<(), ContainmentError> {
    if value.is_empty()
        || value.len() > MAX_RUNTIME_EPOCH_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(ContainmentError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_cgroup_path(value: &str) -> Result<(), ContainmentError> {
    if !value.starts_with('/')
        || value.len() > MAX_CGROUP_PATH_BYTES
        || value.as_bytes().contains(&0)
        || value.contains("/../")
        || value.ends_with("/..")
        || value.contains("/./")
        || value.ends_with("/.")
        || value.chars().any(char::is_control)
    {
        return Err(ContainmentError::CgroupBindingMismatch);
    }
    Ok(())
}

#[cfg(test)]
struct TestLifetime {
    alive: bool,
    kernel_pid: u32,
}

#[cfg(test)]
impl PeerLifetime for TestLifetime {
    fn is_alive(&self) -> Result<bool, ContainmentError> {
        Ok(self.alive)
    }

    fn kernel_pid(&self) -> Result<u32, ContainmentError> {
        Ok(self.kernel_pid)
    }
}

#[cfg(test)]
impl KernelPeerEvidence {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn for_test(
        binding_uid: ProcessBindingUid,
        capsule_uid: CapsuleUid,
        requester_uid: RequesterUid,
        requester_instance_uid: RequesterInstanceUid,
        runtime_epoch_uid: impl Into<String>,
        peer_pid: u32,
        peer_uid: u32,
        peer_gid: u32,
        observed_control_group: impl Into<String>,
        pidfd_alive: bool,
        pidfd_pid: u32,
    ) -> Self {
        Self {
            binding_uid,
            capsule_uid,
            requester_uid,
            requester_instance_uid,
            runtime_epoch_uid: runtime_epoch_uid.into(),
            peer_pid,
            peer_uid,
            peer_gid,
            observed_control_group: observed_control_group.into(),
            lifetime: Arc::new(TestLifetime {
                alive: pidfd_alive,
                kernel_pid: pidfd_pid,
            }),
        }
    }
}

fn validate_binding_digest(value: &str) -> Result<(), ContainmentError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ContainmentError::CommunicationBindingMismatch);
    }
    Ok(())
}
