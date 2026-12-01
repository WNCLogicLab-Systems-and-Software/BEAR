use crate::runtime::communication::{
    CommunicationEdgeKind, CommunicationEdgeRequirement, CommunicationEndpointClass,
    WorkerCommunicationPlan,
};
use crate::runtime::containment::{CapsuleUid, ContainmentError, ProcessBindingUid};
use crate::runtime::process_binding::{
    KernelPeerEvidence, LinuxProcessEvidenceVerifier, ProcessBinding, ProcessEvidenceVerifier,
    configure_worker_authority_socket, receive_worker_authority_message,
};
use crate::runtime::requester_identity::RequesterIdentityRegistry;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_BINDING: AtomicU64 = AtomicU64::new(1);

struct Fixture {
    binding: ProcessBinding,
}

fn fixture() -> Fixture {
    let mut identities = RequesterIdentityRegistry::new();
    let service = identities
        .register_service("process-binding-service")
        .unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "process-binding-worker")
        .unwrap();
    let sequence = NEXT_BINDING.fetch_add(1, Ordering::Relaxed);

    Fixture {
        binding: ProcessBinding::new(
            ProcessBindingUid::new(format!("binding-{sequence}")).unwrap(),
            CapsuleUid::new(format!("capsule-{sequence}")).unwrap(),
            worker.requester_uid,
            worker.instance_uid,
            format!("runtime-{sequence}"),
            1000,
            format!("/user.slice/bear-worker-capsule-{sequence}.service"),
        )
        .unwrap(),
    }
}

fn matching_evidence(binding: &ProcessBinding) -> KernelPeerEvidence {
    KernelPeerEvidence::for_test(
        binding.binding_uid.clone(),
        binding.capsule_uid.clone(),
        binding.requester_uid.clone(),
        binding.requester_instance_uid.clone(),
        binding.runtime_epoch_uid().to_string(),
        4242,
        1000,
        1000,
        binding.expected_control_group().to_string(),
        true,
        4242,
    )
}

#[test]
fn process_binding_communication_plan_is_single_session_bound_and_default_deny() {
    let mut fixture = fixture();
    let plan = WorkerCommunicationPlan::strict_for_capsule(&fixture.binding.capsule_uid);
    fixture
        .binding
        .bind_communication_plan(
            &plan,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap();

    let allowed = CommunicationEdgeRequirement::new(
        CommunicationEndpointClass::UntrustedCapsuleTree,
        CommunicationEndpointClass::BearRuntime,
        CommunicationEdgeKind::ResultProposal,
    );
    fixture.binding.verify_communication_edge(&allowed).unwrap();

    let denied = CommunicationEdgeRequirement::new(
        CommunicationEndpointClass::UntrustedCapsuleTree,
        CommunicationEndpointClass::HostStateMemory,
        CommunicationEdgeKind::ResultProposal,
    );
    assert_eq!(
        fixture
            .binding
            .verify_communication_edge(&denied)
            .unwrap_err(),
        ContainmentError::CommunicationEdgeDenied
    );

    assert_eq!(
        fixture
            .binding
            .bind_communication_plan(
                &plan,
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )
            .unwrap_err(),
        ContainmentError::CommunicationBindingMismatch
    );
}

#[test]
fn process_binding_rejects_foreign_capsule_communication_plan() {
    let mut fixture = fixture();
    let foreign =
        WorkerCommunicationPlan::strict_for_capsule(&CapsuleUid::new("foreign-capsule").unwrap());

    assert_eq!(
        fixture
            .binding
            .bind_communication_plan(
                &foreign,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )
            .unwrap_err(),
        ContainmentError::CommunicationBindingMismatch
    );
}

#[test]
fn process_binding_accepts_live_kernel_peer_in_expected_capsule_cgroup() {
    let fixture = fixture();
    let evidence = matching_evidence(&fixture.binding);
    LinuxProcessEvidenceVerifier
        .verify_live_peer(&fixture.binding, &evidence)
        .unwrap();
}

#[test]
fn process_binding_rejects_right_pid_in_wrong_cgroup() {
    let fixture = fixture();
    let evidence = KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        fixture.binding.capsule_uid.clone(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        4242,
        1000,
        1000,
        "/user.slice/bear-worker-other.service",
        true,
        4242,
    );
    assert_eq!(
        LinuxProcessEvidenceVerifier
            .verify_live_peer(&fixture.binding, &evidence)
            .unwrap_err(),
        ContainmentError::CgroupBindingMismatch
    );
}

#[test]
fn process_binding_rejects_wrong_capsule_even_with_right_cgroup() {
    let fixture = fixture();
    let evidence = KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        CapsuleUid::new("other-capsule").unwrap(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        4242,
        1000,
        1000,
        fixture.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    assert_eq!(
        LinuxProcessEvidenceVerifier
            .verify_live_peer(&fixture.binding, &evidence)
            .unwrap_err(),
        ContainmentError::StaleCapsule
    );
}

#[test]
fn process_binding_rejects_dead_pidfd() {
    let fixture = fixture();
    let evidence = KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        fixture.binding.capsule_uid.clone(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        4242,
        1000,
        1000,
        fixture.binding.expected_control_group().to_string(),
        false,
        4242,
    );
    assert_eq!(
        LinuxProcessEvidenceVerifier
            .verify_live_peer(&fixture.binding, &evidence)
            .unwrap_err(),
        ContainmentError::PidfdDead
    );
}

#[test]
fn process_binding_rejects_pid_reuse_simulation_when_pidfd_identity_differs() {
    let fixture = fixture();
    let evidence = KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        fixture.binding.capsule_uid.clone(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        4242,
        1000,
        1000,
        fixture.binding.expected_control_group().to_string(),
        true,
        9001,
    );
    assert_eq!(
        LinuxProcessEvidenceVerifier
            .verify_live_peer(&fixture.binding, &evidence)
            .unwrap_err(),
        ContainmentError::ProcessBindingMismatch
    );
}

#[test]
fn process_binding_rejects_prior_runtime_binding() {
    let fixture = fixture();
    let evidence = KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        fixture.binding.capsule_uid.clone(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        "prior-runtime",
        4242,
        1000,
        1000,
        fixture.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    assert_eq!(
        LinuxProcessEvidenceVerifier
            .verify_live_peer(&fixture.binding, &evidence)
            .unwrap_err(),
        ContainmentError::StaleCapsule
    );
}

#[test]
fn process_binding_rejects_prior_capsule_binding_uid() {
    let fixture = fixture();
    let evidence = KernelPeerEvidence::for_test(
        ProcessBindingUid::new("prior-binding").unwrap(),
        fixture.binding.capsule_uid.clone(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        4242,
        1000,
        1000,
        fixture.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    assert_eq!(
        LinuxProcessEvidenceVerifier
            .verify_live_peer(&fixture.binding, &evidence)
            .unwrap_err(),
        ContainmentError::ProcessBindingMismatch
    );
}

#[test]
fn process_binding_rejects_kernel_peer_uid_mismatch() {
    let fixture = fixture();
    let evidence = KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        fixture.binding.capsule_uid.clone(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        4242,
        2000,
        2000,
        fixture.binding.expected_control_group().to_string(),
        true,
        4242,
    );
    assert_eq!(
        LinuxProcessEvidenceVerifier
            .verify_live_peer(&fixture.binding, &evidence)
            .unwrap_err(),
        ContainmentError::PeerCredentialMismatch
    );
}

#[test]
fn process_binding_accepts_descendant_cgroup_but_rejects_sibling_process() {
    let fixture = fixture();
    let descendant = KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        fixture.binding.capsule_uid.clone(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        4242,
        1000,
        1000,
        format!("{}/child", fixture.binding.expected_control_group()),
        true,
        4242,
    );
    LinuxProcessEvidenceVerifier
        .verify_live_peer(&fixture.binding, &descendant)
        .unwrap();

    let outside = KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        fixture.binding.capsule_uid.clone(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        4242,
        1000,
        1000,
        format!("{}-sibling", fixture.binding.expected_control_group()),
        true,
        4242,
    );
    assert_eq!(
        LinuxProcessEvidenceVerifier
            .verify_live_peer(&fixture.binding, &outside)
            .unwrap_err(),
        ContainmentError::CgroupBindingMismatch
    );
}

#[test]
fn process_binding_rejects_supervisor_supplied_malformed_evidence() {
    let fixture = fixture();
    let evidence = KernelPeerEvidence::for_test(
        fixture.binding.binding_uid.clone(),
        fixture.binding.capsule_uid.clone(),
        fixture.binding.requester_uid.clone(),
        fixture.binding.requester_instance_uid.clone(),
        fixture.binding.runtime_epoch_uid().to_string(),
        0,
        1000,
        1000,
        "",
        true,
        0,
    );
    assert_eq!(
        LinuxProcessEvidenceVerifier
            .verify_live_peer(&fixture.binding, &evidence)
            .unwrap_err(),
        ContainmentError::PeerEvidenceMalformed
    );
}

#[cfg(target_os = "linux")]
fn seqpacket_pair() -> Result<(OwnedFd, OwnedFd), ContainmentError> {
    let mut descriptors = [-1; 2];
    // SAFETY: descriptors points to exactly two integers for socketpair to
    // initialize. Successful descriptors are immediately owned by OwnedFd.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            descriptors.as_mut_ptr(),
        )
    } != 0
    {
        return Err(ContainmentError::PeerEvidenceMalformed);
    }

    // SAFETY: socketpair returned two fresh owned descriptors.
    Ok(unsafe {
        (
            OwnedFd::from_raw_fd(descriptors[0]),
            OwnedFd::from_raw_fd(descriptors[1]),
        )
    })
}

#[cfg(target_os = "linux")]
fn current_cgroup() -> String {
    std::fs::read_to_string("/proc/self/cgroup")
        .unwrap()
        .lines()
        .find_map(|line| {
            let mut parts = line.splitn(3, ':');
            let hierarchy = parts.next()?;
            let controllers = parts.next()?;
            let path = parts.next()?;
            (hierarchy == "0" && controllers.is_empty()).then(|| path.to_string())
        })
        .unwrap()
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "real Linux SCM_CREDENTIALS + SCM_PIDFD smoke test"]
fn process_binding_real_seqpacket_kernel_evidence() {
    let mut identities = RequesterIdentityRegistry::new();
    let service = identities.register_service("real-peer-service").unwrap();
    let worker = identities
        .register_worker(&service.requester_uid, "real-peer-worker")
        .unwrap();
    let binding = ProcessBinding::new(
        ProcessBindingUid::new("real-binding").unwrap(),
        CapsuleUid::new("real-capsule").unwrap(),
        worker.requester_uid,
        worker.instance_uid,
        "real-runtime",
        unsafe { libc::getuid() },
        current_cgroup(),
    )
    .unwrap();

    let (receiver, sender) = seqpacket_pair().unwrap();
    configure_worker_authority_socket(receiver.as_raw_fd()).unwrap();

    let payload = b"binding-probe";
    // SAFETY: sender is a live AF_UNIX SOCK_SEQPACKET descriptor and payload
    // is a valid byte slice for the duration of send.
    let sent = unsafe {
        libc::send(
            sender.as_raw_fd(),
            payload.as_ptr().cast(),
            payload.len(),
            libc::MSG_NOSIGNAL,
        )
    };
    assert_eq!(sent, payload.len() as isize);

    let received = receive_worker_authority_message(receiver.as_raw_fd(), &binding).unwrap();
    assert_eq!(received.payload, payload);
    LinuxProcessEvidenceVerifier
        .verify_live_peer(&binding, &received.evidence)
        .unwrap();

    let rendered = format!("{:?}", received.evidence);
    assert!(!rendered.contains(&current_cgroup()));
    assert!(rendered.contains("[KERNEL HANDLE]"));
}
