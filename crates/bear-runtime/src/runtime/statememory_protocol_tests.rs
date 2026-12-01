use super::RuntimeError;
use super::statememory_protocol::{
    BearAckStatus, BearProvenanceDetails, CoverageStatus, DeliveryMode, LiveEvidenceChange,
    MAX_LIVE_EVENT_BYTES, MAX_SNAPSHOT_BYTES, parse_bear_ack, parse_bear_provenance,
    parse_live_event, parse_snapshot,
};
use serde_json::{Value, json};

const SNAPSHOT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");
const SCHEMA2_INVALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/schema2-invalid.json");
const LIVE_EVENT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/live-event-valid.ndjson");
const BEAR_PROVENANCE_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/bear-provenance-valid.ndjson");
const BEAR_ACK_PERSISTED: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/bear-ack-persisted.ndjson");

#[test]
fn statememory_protocol_accepts_shared_snapshot_fixture() {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("schema-1 snapshot fixture must parse");

    assert_eq!(snapshot.revision, 42);
    assert_eq!(snapshot.snapshot_id, "snap-42");
    assert_eq!(
        snapshot
            .coverage
            .get("git")
            .expect("git coverage")
            .delivery_mode,
        DeliveryMode::LiveWatched
    );
    assert_eq!(
        snapshot
            .coverage
            .get("git")
            .expect("git coverage")
            .coverage_status,
        CoverageStatus::Healthy
    );
    assert_eq!(snapshot.states.projects.len(), 1);
    assert_eq!(snapshot.states.projects[0].state.name, "WorkbenchOS");
    assert_eq!(
        snapshot.states.git[0].state.branch.as_deref(),
        Some("design/statememory-bear-provenance-integration")
    );
    assert_eq!(snapshot.states.runtimes[0].state.name, "node");
    assert_eq!(
        snapshot.states.runtimes[0].state.version.as_deref(),
        Some("22.24.0")
    );
}

#[test]
fn statememory_protocol_rejects_schema_two_snapshot() {
    let error = parse_snapshot(SCHEMA2_INVALID).expect_err("schema 2 must be incompatible");
    assert_invalid(error, "incompatible_schema");
}

#[test]
fn statememory_protocol_tolerates_unknown_optional_snapshot_fields() {
    let mut value: Value = serde_json::from_slice(SNAPSHOT_VALID).expect("fixture json");
    value["future_optional"] = json!({"ignored": true});
    value["coverage"]["git"]["future_optional"] = json!("ignored");
    value["states"]["projects"][0]["future_optional"] = json!(7);

    let encoded = serde_json::to_vec(&value).expect("encode modified snapshot");
    let snapshot = parse_snapshot(&encoded).expect("unknown optional fields must be ignored");
    assert_eq!(snapshot.revision, 42);
}

#[test]
fn statememory_protocol_rejects_oversized_snapshot_before_json_decode() {
    let encoded = vec![b' '; MAX_SNAPSHOT_BYTES + 1];
    let error = parse_snapshot(&encoded).expect_err("oversized snapshot must fail");
    assert_invalid(error, "snapshot_too_large");
}

#[test]
fn statememory_protocol_rejects_overlong_subject_and_unknown_runtime_state_field() {
    let mut overlong: Value = serde_json::from_slice(SNAPSHOT_VALID).expect("fixture json");
    overlong["states"]["projects"][0]["subject"] = json!("x".repeat(513));
    let error = parse_snapshot(&serde_json::to_vec(&overlong).unwrap())
        .expect_err("overlong subject must fail");
    assert_invalid(error, "subject_too_long");

    let mut unknown_runtime: Value = serde_json::from_slice(SNAPSHOT_VALID).expect("fixture json");
    unknown_runtime["states"]["runtimes"][0]["state"]["unrestricted_extra"] =
        json!("must-not-cross-wire");
    let error = parse_snapshot(&serde_json::to_vec(&unknown_runtime).unwrap())
        .expect_err("unknown runtime field must fail closed");
    assert_invalid(error, "unknown_runtime_field");
}

#[test]
fn statememory_protocol_accepts_typed_shared_live_event_fixture() {
    let event = parse_live_event(LIVE_EVENT_VALID).expect("schema-1 live event fixture must parse");

    assert_eq!(event.event_id, "sm-43");
    assert_eq!(event.revision, 43);
    assert_eq!(event.subject, "WorkbenchOS");
    match event.change {
        LiveEvidenceChange::Git { before, after } => {
            assert_eq!(
                before.and_then(|state| state.branch),
                Some("design/statememory-bear-provenance-integration".to_string())
            );
            assert_eq!(
                after.and_then(|state| state.branch),
                Some("feature/statememory-bear-provenance-v1".to_string())
            );
        }
        other => panic!("expected typed git change, got {other:?}"),
    }
}

#[test]
fn statememory_protocol_rejects_wrong_live_origin_and_oversized_line() {
    let mut wrong_origin: Value = serde_json::from_slice(LIVE_EVENT_VALID).expect("fixture json");
    wrong_origin["origin"] = json!("bear");
    let error = parse_live_event(&serde_json::to_vec(&wrong_origin).unwrap())
        .expect_err("wrong live origin must fail");
    assert_invalid(error, "invalid_origin");

    let oversized = vec![b' '; MAX_LIVE_EVENT_BYTES + 1];
    let error = parse_live_event(&oversized).expect_err("oversized live event must fail");
    assert_invalid(error, "live_event_too_large");
}

#[test]
fn statememory_protocol_accepts_typed_bear_provenance_and_ack_fixtures() {
    let event = parse_bear_provenance(BEAR_PROVENANCE_VALID)
        .expect("shared BEAR provenance fixture must parse");
    assert_eq!(event.event_id, "bear-fixture-1");
    assert_eq!(event.category, "operating-profile");
    match event.details {
        BearProvenanceDetails::ProfileActivated {
            previous_profile,
            profile,
            activation,
            reason_codes,
        } => {
            assert_eq!(previous_profile, "balanced");
            assert_eq!(profile, "performance");
            assert_eq!(activation, "manual");
            assert!(reason_codes.is_empty());
        }
        other => panic!("expected profile activation details, got {other:?}"),
    }

    let ack = parse_bear_ack(BEAR_ACK_PERSISTED).expect("shared ACK fixture must parse");
    assert_eq!(ack.event_id, "bear-fixture-1");
    assert_eq!(ack.status, BearAckStatus::Persisted);
    assert!(ack.reason_code.is_none());
}

#[test]
fn statememory_protocol_rejects_forbidden_bear_provenance_fields() {
    let mut value: Value = serde_json::from_slice(BEAR_PROVENANCE_VALID).expect("fixture json");
    value["details"]["token"] = json!("should-never-cross");

    let error = parse_bear_provenance(&serde_json::to_vec(&value).unwrap())
        .expect_err("secret-prone field must fail closed");
    assert_invalid(error, "forbidden_field");
}

fn assert_invalid(error: RuntimeError, expected_code: &str) {
    match error {
        RuntimeError::InvalidConfiguration(message) => assert!(
            message.contains(expected_code),
            "expected error code {expected_code:?}, got {message:?}"
        ),
        other => panic!("expected InvalidConfiguration, got {other:?}"),
    }
}
