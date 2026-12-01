use std::collections::BTreeMap;

use super::project_memory::ProjectMemoryContext;
use super::statememory_ai_context::StateMemoryContextSnapshot;
use super::statememory_protocol::{
    DeliveryMode, EnvironmentEvidence, EvidenceRecord, parse_live_event, parse_snapshot,
};
use super::statememory_service::{StateMemoryConnectionStatus, StateMemoryRuntimeService};
use super::workspace_context::WorkspaceContextState;

const SNAPSHOT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");

const LIVE_EVENT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/live-event-valid.ndjson");

fn service_with_snapshot() -> StateMemoryRuntimeService {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);
    service
}

fn approved_project() -> ProjectMemoryContext {
    ProjectMemoryContext {
        project_id: "project-000001".to_string(),
        project_name: "WorkbenchOS".to_string(),
        root_path: "/home/tester/Projects/WorkbenchOS".to_string(),
        entries: Vec::new(),
    }
}

fn workspace(name: &str) -> WorkspaceContextState {
    WorkspaceContextState {
        active_project: Some(name.to_string()),
        current_task: None,
    }
}

#[test]
fn approved_project_match_includes_git_and_approved_root_only() {
    let service = service_with_snapshot();
    let approved = approved_project();
    let context = StateMemoryContextSnapshot::from_service(
        &service,
        Some(&approved),
        &workspace("WorkbenchOS"),
    );

    assert_eq!(context.connection, StateMemoryConnectionStatus::Connected);
    assert_eq!(context.revision, 42);
    let project = context.project.expect("matched project");
    assert_eq!(project.name, "WorkbenchOS");
    assert_eq!(
        project.approved_root.as_deref(),
        Some("/home/tester/Projects/WorkbenchOS")
    );
    assert_eq!(
        project.branch.as_deref(),
        Some("design/statememory-bear-provenance-integration")
    );
    assert_eq!(
        project.head.as_deref(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(project.dirty, Some(false));
}

#[test]
fn workspace_only_match_never_exposes_absolute_root() {
    let service = service_with_snapshot();
    let context =
        StateMemoryContextSnapshot::from_service(&service, None, &workspace("WorkbenchOS"));

    assert_eq!(
        context
            .project
            .expect("unique workspace match")
            .approved_root,
        None
    );
}

#[test]
fn ambiguous_workspace_project_returns_health_metadata_only() {
    let mut snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let mut duplicate = snapshot.states.projects[0].clone();
    duplicate.state.path = "/tmp/other/WorkbenchOS".to_string();
    snapshot.states.projects.push(duplicate);
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    let context =
        StateMemoryContextSnapshot::from_service(&service, None, &workspace("WorkbenchOS"));

    assert_eq!(context.revision, 42);
    assert!(context.project.is_none());
    assert!(context.runtimes.is_empty());
    assert!(context.environments.is_empty());
    assert!(context.recent_events.is_empty());
}

#[test]
fn incompatible_state_never_exposes_snapshot_details() {
    let mut service = service_with_snapshot();
    service.mark_incompatible();
    let approved = approved_project();

    let context = StateMemoryContextSnapshot::from_service(
        &service,
        Some(&approved),
        &workspace("WorkbenchOS"),
    );

    assert_eq!(
        context.connection,
        StateMemoryConnectionStatus::Incompatible
    );
    assert!(context.project.is_none());
    assert!(context.runtimes.is_empty());
    assert!(context.environments.is_empty());
    assert!(context.recent_events.is_empty());
}

#[test]
fn derived_runtime_and_environment_summaries_drop_private_paths_and_values() {
    let mut snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    snapshot.states.runtimes[0].state.project = Some("WorkbenchOS".to_string());
    snapshot.states.environments.push(EvidenceRecord {
        subject: "WorkbenchOS:requirements".to_string(),
        observed_at: "2026-08-19T19:00:00Z".to_string(),
        source: "statememory".to_string(),
        confidence: "direct".to_string(),
        delivery_mode: DeliveryMode::Periodic,
        state: EnvironmentEvidence {
            project: "WorkbenchOS".to_string(),
            project_path: "/home/tester/Projects/WorkbenchOS".to_string(),
            descriptor_path: "/home/tester/Projects/WorkbenchOS/requirements.txt".to_string(),
            size: 123,
            sha256: "secret-sha".to_string(),
            requirements: BTreeMap::from([("private-package".to_string(), "9.9.9".to_string())]),
        },
    });
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);
    let approved = approved_project();

    let context = StateMemoryContextSnapshot::from_service(
        &service,
        Some(&approved),
        &workspace("WorkbenchOS"),
    );

    assert_eq!(context.runtimes.len(), 1);
    assert_eq!(context.runtimes[0].name, "node");
    assert_eq!(context.runtimes[0].version.as_deref(), Some("22.24.0"));
    assert_eq!(context.runtimes[0].manager.as_deref(), Some("nvm"));
    assert_eq!(context.environments.len(), 1);
    assert_eq!(context.environments[0].descriptor, "requirements.txt");
    assert_eq!(context.environments[0].size, 123);
    assert_eq!(context.environments[0].requirement_count, 1);

    let debug = format!("{context:?}");
    for private in [
        "/home/tester/.nvm",
        "secret-sha",
        "private-package",
        "9.9.9",
        "/home/tester/Projects/WorkbenchOS/requirements.txt",
    ] {
        assert!(!debug.contains(private), "derived context leaked {private}");
    }
}

#[test]
fn approved_project_matches_by_subject_without_workspace_dependency() {
    let mut snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");

    snapshot.states.projects[0].state.name = "Workbench Display".to_string();

    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    let approved = approved_project();
    let context = StateMemoryContextSnapshot::from_service(
        &service,
        Some(&approved),
        &workspace("Different Workspace"),
    );

    let project = context
        .project
        .expect("approved root plus matching subject must identify project");

    assert_eq!(project.name, "Workbench Display");
    assert_eq!(
        project.approved_root.as_deref(),
        Some("/home/tester/Projects/WorkbenchOS")
    );
    assert_eq!(
        project.branch.as_deref(),
        Some("design/statememory-bear-provenance-integration")
    );
}

#[test]
fn workspace_project_can_match_unique_statememory_subject() {
    let mut snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");

    snapshot.states.projects[0].state.name = "Workbench Display".to_string();

    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    let context =
        StateMemoryContextSnapshot::from_service(&service, None, &workspace("WorkbenchOS"));

    let project = context
        .project
        .expect("unique subject match must identify workspace project");

    assert_eq!(project.name, "Workbench Display");
    assert_eq!(project.approved_root, None);
    assert_eq!(
        project.branch.as_deref(),
        Some("design/statememory-bear-provenance-integration")
    );
}

#[test]
fn runtime_and_environment_context_is_sorted_before_capping() {
    let mut snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");

    let base_runtime = snapshot.states.runtimes[0].clone();
    snapshot.states.runtimes.clear();

    for name in ["zeta", "beta", "alpha", "delta", "charlie"] {
        let mut record = base_runtime.clone();
        record.state.name = name.to_string();
        record.state.project = Some("WorkbenchOS".to_string());
        snapshot.states.runtimes.push(record);
    }

    for descriptor in ["z.txt", "a.txt", "m.txt"] {
        snapshot.states.environments.push(EvidenceRecord {
            subject: format!("WorkbenchOS:{descriptor}"),
            observed_at: "2026-08-19T19:00:00Z".to_string(),
            source: "statememory".to_string(),
            confidence: "direct".to_string(),
            delivery_mode: DeliveryMode::Periodic,
            state: EnvironmentEvidence {
                project: "WorkbenchOS".to_string(),
                project_path: "/home/tester/Projects/WorkbenchOS".to_string(),
                descriptor_path: format!("/home/tester/Projects/WorkbenchOS/{descriptor}"),
                size: 123,
                sha256: "not-exposed".to_string(),
                requirements: BTreeMap::new(),
            },
        });
    }

    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    let approved = approved_project();
    let context = StateMemoryContextSnapshot::from_service(
        &service,
        Some(&approved),
        &workspace("WorkbenchOS"),
    );

    let runtime_names = context
        .runtimes
        .iter()
        .map(|runtime| runtime.name.as_str())
        .collect::<Vec<_>>();

    assert_eq!(runtime_names, vec!["alpha", "beta", "charlie"]);

    let descriptors = context
        .environments
        .iter()
        .map(|environment| environment.descriptor.as_str())
        .collect::<Vec<_>>();

    assert_eq!(descriptors, vec!["a.txt", "m.txt"]);
}

#[test]
fn recent_project_events_are_newest_first_and_capped_at_two() {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    let base_event = parse_live_event(LIVE_EVENT_VALID).expect("fixture live event");

    for (revision, event_type) in [
        (43_u64, "event-43"),
        (44_u64, "event-44"),
        (45_u64, "event-45"),
    ] {
        let mut event = base_event.clone();
        event.event_id = format!("sm-{revision}");
        event.revision = revision;
        event.event_type = event_type.to_string();
        event.subject = "WorkbenchOS".to_string();

        service.apply_live_event(event, 1_787_166_600 + revision);
    }

    let approved = approved_project();
    let context = StateMemoryContextSnapshot::from_service(
        &service,
        Some(&approved),
        &workspace("WorkbenchOS"),
    );

    assert_eq!(context.recent_events.len(), 2);

    let revisions = context
        .recent_events
        .iter()
        .map(|event| event.revision)
        .collect::<Vec<_>>();

    assert_eq!(revisions, vec![45, 44]);
}
