use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::Value;

use super::statememory_protocol::{
    BearAckStatus, BearProvenanceDetails, BearProvenanceEvent, MAX_BEAR_PROVENANCE_BYTES,
    parse_bear_provenance,
};
use super::statememory_provenance_sender::{ProvenanceSender, serialize_bear_provenance};

static SOCKET_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn profile_event() -> BearProvenanceEvent {
    BearProvenanceEvent {
        protocol: "bear-provenance".to_string(),
        schema_version: 1,
        event_id: "bear-serialize-1".to_string(),
        origin: "bear".to_string(),
        occurred_at: "2026-08-19T22:00:00Z".to_string(),
        category: "operating-profile".to_string(),
        event_type: "profile.activated".to_string(),
        subject: "BEAR".to_string(),
        details: BearProvenanceDetails::ProfileActivated {
            previous_profile: "balanced".to_string(),
            profile: "development".to_string(),
            activation: "manual".to_string(),
            reason_codes: Vec::new(),
        },
    }
}

fn socket_path(label: &str) -> PathBuf {
    let sequence = SOCKET_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "workbenchos-statememory-provenance-serialize-{label}-{}-{sequence}.sock",
        std::process::id()
    ))
}

#[test]
fn statememory_provenance_serialization_is_compact_bounded_and_round_trips_profile_fixture() {
    let event = profile_event();
    let serialized = serialize_bear_provenance(&event).expect("valid typed event serializes");

    assert!(!serialized.is_empty());
    assert!(serialized.len() <= MAX_BEAR_PROVENANCE_BYTES);
    assert!(!serialized.contains(&b'\n'));
    assert!(!serialized.iter().any(|byte| byte.is_ascii_whitespace()));

    let value: Value = serde_json::from_slice(&serialized).expect("serialized bytes are JSON");
    assert_eq!(value["protocol"], "bear-provenance");
    assert_eq!(value["schema_version"], 1);
    assert_eq!(value["event_id"], "bear-serialize-1");
    assert_eq!(value["origin"], "bear");
    assert_eq!(value["category"], "operating-profile");
    assert_eq!(value["event_type"], "profile.activated");
    assert_eq!(value["subject"], "BEAR");
    assert_eq!(value["details"]["previous_profile"], "balanced");
    assert_eq!(value["details"]["profile"], "development");
    assert_eq!(value["details"]["activation"], "manual");

    let mut ndjson = serialized.clone();
    ndjson.push(b'\n');
    assert_eq!(
        parse_bear_provenance(&ndjson).expect("Rust protocol parser accepts serialized profile"),
        event
    );
}

#[test]
fn task3b_application_launch_provenance_accepts_canonical_kde_identity_without_execution_material()
{
    let event = BearProvenanceEvent {
        protocol: "bear-provenance".to_string(),
        schema_version: 1,
        event_id: "bear-task3b-dolphin-1".to_string(),
        origin: "bear".to_string(),
        occurred_at: "2026-09-24T03:00:00Z".to_string(),
        category: "user-action".to_string(),
        event_type: "application.launch".to_string(),
        subject: "org.kde.dolphin".to_string(),
        details: BearProvenanceDetails::ApplicationLaunched {
            application: "org.kde.dolphin".to_string(),
            outcome: "succeeded".to_string(),
            authority: "explicit-user-request".to_string(),
        },
    };

    let serialized =
        serialize_bear_provenance(&event).expect("canonical KDE application identity serializes");
    let value: Value = serde_json::from_slice(&serialized).expect("provenance is JSON");
    let details = value["details"].as_object().unwrap();

    assert_eq!(value["subject"], "org.kde.dolphin");
    assert_eq!(details["application"], "org.kde.dolphin");
    assert_eq!(details["outcome"], "succeeded");
    assert_eq!(details["authority"], "explicit-user-request");
    assert_eq!(details.len(), 3);
    for forbidden in ["prompt", "executable", "argv", "environment", "cwd"] {
        assert!(!details.contains_key(forbidden), "{forbidden}");
    }
}

#[test]
fn statememory_provenance_serialization_omits_absent_optional_detail_fields() {
    let resource = BearProvenanceEvent {
        protocol: "bear-provenance".to_string(),
        schema_version: 1,
        event_id: "bear-resource-clear".to_string(),
        origin: "bear".to_string(),
        occurred_at: "2026-08-19T22:00:00Z".to_string(),
        category: "resource-authority".to_string(),
        event_type: "resource.authority_changed".to_string(),
        subject: "cpu".to_string(),
        details: BearProvenanceDetails::ResourceAuthorityChanged {
            resource: "cpu".to_string(),
            change: "override_cleared".to_string(),
            value: None,
        },
    };
    let resource_json: Value = serde_json::from_slice(
        &serialize_bear_provenance(&resource).expect("resource clear serializes"),
    )
    .expect("resource event is JSON");
    assert!(
        !resource_json["details"]
            .as_object()
            .unwrap()
            .contains_key("value")
    );

    let lock = BearProvenanceEvent {
        protocol: "bear-provenance".to_string(),
        schema_version: 1,
        event_id: "bear-lock-clear".to_string(),
        origin: "bear".to_string(),
        occurred_at: "2026-08-19T22:00:00Z".to_string(),
        category: "operating-profile".to_string(),
        event_type: "profile.lock_changed".to_string(),
        subject: "operating-profile".to_string(),
        details: BearProvenanceDetails::ProfileLockChanged {
            locked: false,
            profile: None,
            expires_at_unix_seconds: None,
        },
    };
    let lock_json: Value =
        serde_json::from_slice(&serialize_bear_provenance(&lock).expect("lock clear serializes"))
            .expect("lock event is JSON");
    let details = lock_json["details"].as_object().unwrap();
    assert_eq!(details.get("locked"), Some(&Value::Bool(false)));
    assert!(!details.contains_key("profile"));
    assert!(!details.contains_key("expires_at_unix_seconds"));
}

#[test]
fn statememory_provenance_serialization_rejects_invalid_or_oversized_typed_events_before_io() {
    let mut oversized_subject = profile_event();
    oversized_subject.subject = "x".repeat(513);
    assert!(serialize_bear_provenance(&oversized_subject).is_err());

    let mut too_many_reasons = profile_event();
    too_many_reasons.details = BearProvenanceDetails::ProfileActivated {
        previous_profile: "balanced".to_string(),
        profile: "development".to_string(),
        activation: "automatic".to_string(),
        reason_codes: (0..17).map(|index| format!("reason_{index}")).collect(),
    };
    assert!(serialize_bear_provenance(&too_many_reasons).is_err());

    let mut mismatched_type = profile_event();
    mismatched_type.event_type = "resource.budget_approved".to_string();
    assert!(serialize_bear_provenance(&mismatched_type).is_err());
}

#[test]
fn statememory_provenance_sender_send_serializes_the_typed_event_before_transport() {
    let path = socket_path("typed-send");
    let _ = fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind typed sender test socket");
    let expected_event = profile_event();
    let expected_id = expected_event.event_id.clone();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept typed BEAR sender");
        let mut reader = BufReader::new(stream);
        let mut received = Vec::new();
        reader
            .read_until(b'\n', &mut received)
            .expect("read typed provenance frame");
        let parsed =
            parse_bear_provenance(&received).expect("typed sender emitted valid provenance");
        assert_eq!(parsed, expected_event);
        let ack = format!(
            "{{\"protocol\":\"bear-provenance-ack\",\"schema_version\":1,\"event_id\":\"{expected_id}\",\"status\":\"persisted\"}}\n"
        );
        reader
            .get_mut()
            .write_all(ack.as_bytes())
            .expect("write persisted ACK");
    });

    let sender = ProvenanceSender::with_timeout(path.clone(), Duration::from_millis(250));
    let ack = sender
        .send(&profile_event())
        .expect("typed sender serializes then sends");
    assert_eq!(ack.status, BearAckStatus::Persisted);
    assert_eq!(ack.event_id, "bear-serialize-1");

    server.join().expect("typed sender server completes");
    let _ = fs::remove_file(path);
}
