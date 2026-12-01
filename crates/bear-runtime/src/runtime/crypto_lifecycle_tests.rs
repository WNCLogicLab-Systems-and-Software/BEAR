use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::runtime::capability_manager::CapabilityManager;
use crate::runtime::clock::FakeClock;
use crate::runtime::events::{EventListener, RuntimeEvent};
use crate::runtime::persistence_surface::PersistenceSurfaceClassifier;

struct RecordingListener {
    events: Arc<Mutex<Vec<RuntimeEvent>>>,
}

impl EventListener for RecordingListener {
    fn on_event(&self, event: &RuntimeEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

#[test]
fn trust_root_status_and_credential_revocation_emit_safe_lifecycle_events() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut manager = CapabilityManager::new();
    manager.add_event_listener(Box::new(RecordingListener {
        events: events.clone(),
    }));

    manager.emit_trust_root_status();
    let requester = manager
        .register_service_requester("crypto-lifecycle")
        .unwrap();
    let credential = manager
        .mint_requester_session_credential(&requester.requester_uid, &requester.instance_uid, 60)
        .unwrap();

    assert!(manager.revoke_requester_credential(credential.credential_uid()));
    assert!(!manager.revoke_requester_credential(credential.credential_uid()));

    let captured = events.lock().unwrap();
    assert!(captured.iter().any(|event| matches!(
        event,
        RuntimeEvent::TrustRootStatus {
            available: true,
            reason_code: None,
            ..
        }
    )));
    assert!(captured.iter().any(|event| matches!(
        event,
        RuntimeEvent::CredentialRevoked {
            credential_uid,
            requester_uid,
        } if credential_uid == credential.credential_uid().as_str()
            && requester_uid == requester.requester_uid.as_str()
    )));
}

#[test]
fn missing_durable_trust_root_reports_exact_fail_closed_reason() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let clock = Arc::new(FakeClock::new(1, 1_800_000_000));
    let path = std::env::temp_dir().join(format!(
        "workbenchos-missing-trust-root-{}-{}.bin",
        std::process::id(),
        17_u64
    ));
    let _ = std::fs::remove_file(&path);

    let mut manager = CapabilityManager::with_trust_root_path(
        clock,
        PersistenceSurfaceClassifier::new(PathBuf::from("/home/test")),
        path,
    );
    manager.add_event_listener(Box::new(RecordingListener {
        events: events.clone(),
    }));
    manager.emit_trust_root_status();

    let captured = events.lock().unwrap();
    assert!(captured.iter().any(|event| matches!(
        event,
        RuntimeEvent::TrustRootStatus {
            available: false,
            reason_code: Some(reason),
            ..
        } if reason == "trust_root_missing"
    )));
}
