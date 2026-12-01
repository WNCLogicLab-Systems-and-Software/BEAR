use super::capability_manager::CapabilityManager;
use super::event_bus::EventBus;
use super::events::RuntimeEvent;
use super::operating_profile::OperatingProfile;
use super::resource_manager::ResourceManager;
use super::resources::ResourceType;
use super::statememory_protocol::{parse_live_event, parse_snapshot};
use super::statememory_service::StateMemoryRuntimeService;

const SNAPSHOT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");
const LIVE_EVENT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/live-event-valid.ndjson");

#[test]
fn statememory_observation_is_explicitly_sourced_on_event_bus() {
    let bus = EventBus::new();
    let event = RuntimeEvent::StateMemoryObserved {
        event_id: "sm-43".to_string(),
        revision: 43,
        category: "git".to_string(),
        event_type: "branch.changed".to_string(),
        subject: "WorkbenchOS".to_string(),
    };

    bus.publish(&event);

    assert_eq!(
        bus.recent_summaries(1),
        vec!["StateMemory observed git branch.changed for WorkbenchOS"]
    );
    match event {
        RuntimeEvent::StateMemoryObserved {
            event_id,
            revision,
            category,
            event_type,
            subject,
        } => {
            assert_eq!(event_id, "sm-43");
            assert_eq!(revision, 43);
            assert_eq!(category, "git");
            assert_eq!(event_type, "branch.changed");
            assert_eq!(subject, "WorkbenchOS");
        }
        other => panic!("expected explicitly sourced StateMemory event, got {other:?}"),
    }
}

#[test]
fn accepting_statememory_observation_does_not_mutate_native_authority() {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let live_event = parse_live_event(LIVE_EVENT_VALID).expect("fixture live event");
    let mut service = StateMemoryRuntimeService::new();
    service.reconcile_snapshot(snapshot, 1_787_166_600);

    let capability_manager = CapabilityManager::new();
    let resource_manager = ResourceManager::with_explicit_capacities(&[
        (ResourceType::CPU, 8),
        (ResourceType::Memory, 16_384),
        (ResourceType::GPU, 8_192),
    ]);
    let active_profile = OperatingProfile::Development;

    let grants_before = capability_manager.active_grants_count();
    let capacities_before = resource_manager
        .capacity_snapshot()
        .expect("native capacity snapshot");
    let profile_before = active_profile;

    let runtime_event = service.accept_live_event(live_event, 1_787_166_601);

    assert_eq!(capability_manager.active_grants_count(), grants_before);
    assert_eq!(
        resource_manager
            .capacity_snapshot()
            .expect("native capacity snapshot after observation"),
        capacities_before
    );
    assert_eq!(active_profile, profile_before);
    assert_eq!(service.current_revision(), 43);
    assert!(matches!(
        runtime_event,
        RuntimeEvent::StateMemoryObserved {
            revision: 43,
            category,
            event_type,
            subject,
            ..
        } if category == "git" && event_type == "branch.changed" && subject == "WorkbenchOS"
    ));
}
