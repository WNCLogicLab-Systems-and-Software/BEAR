use crate::runtime::event_journal::RuntimeEventJournal;
use crate::runtime::events::{EventListener, RuntimeEvent};

#[test]
fn containment_events_include_stable_ids_profile_version_and_reasons_without_sensitive_payloads() {
    let journal = RuntimeEventJournal::new();
    for event in [
        RuntimeEvent::CapsuleLaunchRequested {
            capsule_uid: "capsule-safe".to_string(),
            requester_uid: "requester-safe".to_string(),
            profile_id: "bear.worker.strict-offline.v1".to_string(),
            profile_version: 1,
        },
        RuntimeEvent::CapsuleLaunchRejected {
            capsule_uid: "capsule-safe".to_string(),
            requester_uid: "requester-safe".to_string(),
            profile_id: "bear.worker.strict-offline.v1".to_string(),
            profile_version: 1,
            reason_code: "apparmor_profile_missing".to_string(),
        },
        RuntimeEvent::CapsuleStarted {
            capsule_uid: "capsule-safe".to_string(),
            unit_name: "bear-worker-capsule-safe.service".to_string(),
            profile_id: "bear.worker.strict-offline.v1".to_string(),
            profile_version: 1,
        },
        RuntimeEvent::ProcessBound {
            binding_uid: "binding-safe".to_string(),
            capsule_uid: "capsule-safe".to_string(),
            requester_uid: "requester-safe".to_string(),
        },
        RuntimeEvent::CapsuleReady {
            capsule_uid: "capsule-safe".to_string(),
            process_binding_uid: "binding-safe".to_string(),
            requester_uid: "requester-safe".to_string(),
            profile_id: "bear.worker.strict-offline.v1".to_string(),
            profile_version: 1,
        },
        RuntimeEvent::CapsuleQuarantined {
            capsule_uid: "capsule-safe".to_string(),
            requester_uid: "requester-safe".to_string(),
            reason_code: "requester_quarantined".to_string(),
        },
        RuntimeEvent::CapsuleTerminationRequested {
            capsule_uid: "capsule-safe".to_string(),
            reason_code: "runtime_shutdown".to_string(),
        },
        RuntimeEvent::CapsuleTerminated {
            capsule_uid: "capsule-safe".to_string(),
            reason_code: "runtime_shutdown".to_string(),
        },
        RuntimeEvent::StaleCapsuleReconciled {
            unit_name: "bear-worker-stale-safe.service".to_string(),
            reason_code: "stale_capsule".to_string(),
        },
        RuntimeEvent::ContainmentControlUnavailable {
            control: "systemd".to_string(),
            reason_code: "systemd_unavailable".to_string(),
        },
    ] {
        journal.on_event(&event);
    }

    let joined = journal.summaries(32).join("\n");
    for expected in [
        "capsule-safe",
        "requester-safe",
        "binding-safe",
        "bear.worker.strict-offline.v1",
        "profile=1",
        "requester_quarantined",
        "runtime_shutdown",
        "stale_capsule",
        "systemd_unavailable",
    ] {
        assert!(joined.contains(expected), "missing {expected} in {joined}");
    }

    for secret in [
        "/home/test-user/Projects/private/repo",
        "--token=top-secret",
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/secret",
        "worker-secret-output",
        "private-signing-key",
    ] {
        assert!(!joined.contains(secret));
    }
}
