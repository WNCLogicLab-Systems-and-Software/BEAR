use super::error::RuntimeError;
use super::manager::RuntimeManager;
use super::project_memory::ProjectMemoryContext;
use super::software_inventory::{
    SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection, SoftwareTool,
    SoftwareToolId,
};
use super::statememory_protocol::{CoverageStatus, parse_live_event, parse_snapshot};
use super::statememory_service::{
    EvidenceFreshness, StateMemoryAccess, StateMemoryConnectionStatus, StateMemoryRuntimeService,
};
use super::workspace_context::WorkspaceContextState;

#[path = "statememory_startup_tests.rs"]
mod statememory_startup_tests;

const SNAPSHOT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");
const LIVE_EVENT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/live-event-valid.ndjson");

#[test]
fn statememory_service_starts_unknown_and_without_authority_dependencies() {
    let service = StateMemoryRuntimeService::new();

    assert_eq!(
        service.connection_status(),
        StateMemoryConnectionStatus::NeverConnected
    );
    assert_eq!(service.freshness_for("git"), EvidenceFreshness::Unknown);
    assert!(service.current_snapshot().is_none());
    assert!(service.recent_events().is_empty());
}

#[test]
fn statememory_service_uses_coverage_health_and_twenty_minute_periodic_window() {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let mut service = StateMemoryRuntimeService::new();

    service.reconcile_snapshot(snapshot.clone(), 1_787_166_900);
    assert_eq!(
        service.connection_status(),
        StateMemoryConnectionStatus::Connected
    );
    assert_eq!(service.freshness_for("git"), EvidenceFreshness::Current);
    assert_eq!(
        service.freshness_for("runtimes"),
        EvidenceFreshness::Current,
        "periodic coverage is current through exactly minute 20"
    );

    service.reconcile_snapshot(snapshot, 1_787_166_901);
    assert_eq!(
        service.freshness_for("runtimes"),
        EvidenceFreshness::Stale,
        "periodic coverage becomes stale after minute 20"
    );
}

#[test]
fn statememory_service_reports_unavailable_disconnected_and_incompatible_honestly() {
    let mut snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    snapshot
        .coverage
        .get_mut("runtimes")
        .expect("runtime coverage")
        .coverage_status = CoverageStatus::Unavailable;
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    assert_eq!(
        service.freshness_for("runtimes"),
        EvidenceFreshness::Unavailable
    );
    service.mark_disconnected(1_787_166_600);
    assert_eq!(
        service.freshness_for("git"),
        EvidenceFreshness::Disconnected
    );
    assert_eq!(
        service.freshness_for("runtimes"),
        EvidenceFreshness::Unavailable,
        "an unavailable periodic collector does not masquerade as live disconnect"
    );

    service.mark_incompatible();
    assert_eq!(
        service.connection_status(),
        StateMemoryConnectionStatus::Incompatible
    );
    assert_eq!(
        service.freshness_for("git"),
        EvidenceFreshness::Incompatible
    );
}

#[test]
fn statememory_service_keeps_late_live_event_as_history_without_rollback() {
    let mut snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    snapshot.revision = 50;
    snapshot.snapshot_id = "snap-50".to_string();
    let expected_branch = snapshot.states.git[0].state.branch.clone();

    let mut event = parse_live_event(LIVE_EVENT_VALID).expect("fixture event");
    event.revision = 49;
    event.event_id = "sm-49".to_string();

    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);
    service.apply_live_event(event, 1_787_166_601);

    assert_eq!(service.current_revision(), 50);
    assert_eq!(
        service.current_snapshot().unwrap().states.git[0]
            .state
            .branch,
        expected_branch
    );
    assert_eq!(service.recent_events().len(), 1);
    assert_eq!(service.recent_events().back().unwrap().revision, 49);
}

#[test]
fn statememory_service_accepts_same_revision_snapshot_as_authoritative_refresh() {
    let mut first = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    first.revision = 50;
    first.snapshot_id = "snap-50-a".to_string();

    let mut refresh = first.clone();
    refresh.snapshot_id = "snap-50-b".to_string();
    refresh.states.git[0].state.branch = Some("refreshed-without-new-event".to_string());

    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(first, 1_787_166_600);
    service.reconcile_snapshot(refresh, 1_787_166_601);

    assert_eq!(service.current_revision(), 50);
    assert_eq!(
        service.current_snapshot().unwrap().states.git[0]
            .state
            .branch
            .as_deref(),
        Some("refreshed-without-new-event")
    );
}

#[test]
fn statememory_service_applies_only_newer_live_event_to_current_evidence() {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let event = parse_live_event(LIVE_EVENT_VALID).expect("fixture event");
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    service.apply_live_event(event, 1_787_166_601);

    assert_eq!(service.current_revision(), 43);
    assert_eq!(
        service.current_snapshot().unwrap().states.git[0]
            .state
            .branch
            .as_deref(),
        Some("feature/statememory-bear-provenance-v1")
    );
}

#[test]
fn statememory_access_renders_status_and_evidence_without_changing_authority() {
    let runtime = runtime_with_snapshot_and_conflict();

    let status = runtime
        .statememory_status()
        .expect("registered StateMemory status is readable");
    assert!(status.contains("STATEMEMORY STATUS"));
    assert!(status.contains("Connection: connected"));
    assert!(status.contains("Revision: 42"));
    assert!(status.contains("git: current"));
    assert!(status.contains("runtimes: current"));
    assert!(status.contains("Conflicts: 1"));

    let show = runtime
        .statememory_show()
        .expect("registered StateMemory evidence is readable");
    assert!(show.contains("STATEMEMORY EVIDENCE"));
    assert!(show.contains("WorkbenchOS"));
    assert!(show.contains("design/statememory-bear-provenance-integration"));
    assert!(show.contains("node@22.24.0"));
    assert!(show.contains("22.24.0"));
}

#[test]
fn statememory_access_renders_conflicts_with_bear_remaining_authoritative() {
    let runtime = runtime_with_snapshot_and_conflict();

    let conflicts = runtime
        .statememory_conflicts()
        .expect("registered StateMemory conflicts are readable");
    assert!(conflicts.contains("STATEMEMORY CONFLICTS"));
    assert!(conflicts.contains("node@22.24.0"));
    assert!(conflicts.contains("Field: version"));
    assert!(conflicts.contains("BEAR: 23.0.0"));
    assert!(conflicts.contains("StateMemory: 22.24.0"));
    assert!(conflicts.contains("2026-08-19T18:55:00Z"));
    assert!(conflicts.contains("BEAR remains authoritative"));
}

#[test]
fn statememory_evidence_labels_cached_snapshot_after_disconnect() {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);
    service.mark_disconnected(1_787_166_601);

    let mut runtime = RuntimeManager::new();
    runtime.register(Box::new(service));

    let output = runtime.statememory_show().expect("cached evidence view");
    assert!(output.contains("Connection: disconnected"));
    assert!(output.contains("Evidence mode: cached/historical"));
    assert!(output.contains("Revision: 42"));
}

#[test]
fn statememory_evidence_hides_snapshot_when_protocol_is_incompatible() {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);
    service.mark_incompatible();

    let mut runtime = RuntimeManager::new();
    runtime.register(Box::new(service));

    let output = runtime
        .statememory_show()
        .expect("incompatible evidence view");
    assert!(output.contains("Connection: incompatible"));
    assert!(output.contains("Evidence mode: unavailable"));
    assert!(!output.contains("design/statememory-bear-provenance-integration"));
}

#[test]
fn statememory_access_derives_ai_context_through_existing_boundary() {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    let mut runtime = RuntimeManager::new();
    runtime.register(Box::new(service));

    let approved = ProjectMemoryContext {
        project_id: "project-000001".to_string(),
        project_name: "WorkbenchOS".to_string(),
        root_path: "/home/tester/Projects/WorkbenchOS".to_string(),
        entries: Vec::new(),
    };
    let workspace = WorkspaceContextState {
        active_project: Some("WorkbenchOS".to_string()),
        current_task: None,
    };

    let context = runtime
        .statememory_ai_context(Some(&approved), &workspace)
        .expect("StateMemory AI context should use the registered service");

    assert_eq!(context.connection, StateMemoryConnectionStatus::Connected);
    assert_eq!(context.revision, 42);
    assert_eq!(
        context.project.expect("matched project").name,
        "WorkbenchOS"
    );
}

#[test]
fn statememory_access_reports_missing_optional_service_without_panicking() {
    let runtime = RuntimeManager::new();

    assert_missing_service(runtime.statememory_status());
    assert_missing_service(runtime.statememory_show());
    assert_missing_service(runtime.statememory_conflicts());
}

fn runtime_with_snapshot_and_conflict() -> RuntimeManager {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    let native_inventory = SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: 1_787_166_600,
        package_managers: SoftwareSection::unavailable("not needed for conflict test"),
        tools: SoftwareSection::available(vec![
            SoftwareTool::new(SoftwareToolId::Node, "Node.js", Some("23.0.0"), true)
                .expect("valid native Node tool"),
        ]),
        proton: SoftwareSection::unavailable("not needed for conflict test"),
    };
    service.refresh_conflicts(&native_inventory);

    let mut runtime = RuntimeManager::new();
    runtime.register(Box::new(service));
    runtime
}

fn assert_missing_service(result: Result<String, RuntimeError>) {
    match result {
        Err(RuntimeError::ResourceUnavailable(message)) => {
            assert!(message.contains("StateMemory service is not registered"));
        }
        other => panic!("expected missing StateMemory service error, got {other:?}"),
    }
}
