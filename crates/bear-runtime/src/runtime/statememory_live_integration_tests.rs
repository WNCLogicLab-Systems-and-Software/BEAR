use std::sync::{Arc, Mutex};

use super::event_bus::EventBus;
use super::events::{EventListener, RuntimeEvent};
use super::statememory_protocol::{parse_live_event, parse_snapshot};
use super::statememory_provenance::{BearProvenanceContext, BearProvenanceMapper};
use super::statememory_service::StateMemoryRuntimeService;
use super::statememory_transport::StateMemoryTransportEvent;

const SNAPSHOT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");
const LIVE_EVENT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/live-event-valid.ndjson");

#[derive(Default)]
struct RecordingListener {
    events: Arc<Mutex<Vec<RuntimeEvent>>>,
}

impl EventListener for RecordingListener {
    fn on_event(&self, event: &RuntimeEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

#[test]
fn statememory_transport_events_update_evidence_and_publish_read_only_observation() {
    let bus = Arc::new(EventBus::new());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    bus.subscribe(Arc::new(RecordingListener {
        events: recorded.clone(),
    }));

    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let live = parse_live_event(LIVE_EVENT_VALID).expect("fixture live event");
    let expected_id = live.event_id.clone();
    let expected_revision = live.revision;
    let expected_category = live.category.clone();
    let expected_event_type = live.event_type.clone();
    let expected_subject = live.subject.clone();

    let mut service = StateMemoryRuntimeService::new();
    service.set_event_bus(bus);
    service.handle_transport_event(StateMemoryTransportEvent::Snapshot(snapshot), 1_787_166_600);
    service.handle_transport_event(StateMemoryTransportEvent::Live(live), 1_787_166_601);

    assert_eq!(service.current_revision(), expected_revision);
    assert_eq!(service.recent_events().len(), 1);

    let recorded_events = recorded.lock().unwrap();
    let observations = recorded_events
        .iter()
        .filter_map(|event| match event {
            RuntimeEvent::StateMemoryObserved {
                event_id,
                revision,
                category,
                event_type,
                subject,
            } => Some((event_id, revision, category, event_type, subject)),
            _ => None,
        })
        .collect::<Vec<_>>();

    assert_eq!(observations.len(), 1);
    let (event_id, revision, category, event_type, subject) = observations[0];
    assert_eq!(event_id, &expected_id);
    assert_eq!(*revision, expected_revision);
    assert_eq!(category, &expected_category);
    assert_eq!(event_type, &expected_event_type);
    assert_eq!(subject, &expected_subject);
}

#[test]
fn statememory_observation_never_maps_back_to_bear_provenance() {
    let observed = RuntimeEvent::StateMemoryObserved {
        event_id: "sm-43".to_string(),
        revision: 43,
        category: "git".to_string(),
        event_type: "git.changed".to_string(),
        subject: "WorkbenchOS".to_string(),
    };
    let context = BearProvenanceContext::new("bear-test-1", "2026-08-19T22:00:00Z");

    assert!(BearProvenanceMapper::from_runtime_event(&observed, &context).is_none());
}
