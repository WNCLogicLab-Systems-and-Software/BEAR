use std::sync::{Arc, Mutex};

use super::event_bus::EventBus;
use super::events::{EventListener, RuntimeEvent};
use super::health::HealthStatus;
use super::manager::RuntimeManager;
use super::service::RuntimeService;
use super::statememory_protocol::{parse_live_event, parse_snapshot};
use super::statememory_service::{STATEMEMORY_SERVICE_NAME, StateMemoryRuntimeService};
use super::statememory_transport::{StateMemoryPaths, StateMemoryTransportEvent};

#[path = "statememory_main_composition_tests.rs"]
mod statememory_main_composition_tests;
#[path = "statememory_provenance_listener_tests.rs"]
mod statememory_provenance_listener_tests;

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
fn runtime_registration_injects_shared_event_bus_into_statememory_service() {
    let mut runtime = RuntimeManager::new();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let bus: Arc<EventBus> = runtime.event_bus();
    bus.subscribe(Arc::new(RecordingListener {
        events: recorded.clone(),
    }));

    runtime.register(Box::new(StateMemoryRuntimeService::new()));

    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let live = parse_live_event(LIVE_EVENT_VALID).expect("fixture live event");
    let expected_event_id = live.event_id.clone();
    let expected_revision = live.revision;

    let entry = runtime
        .registry_mut()
        .get_mut(STATEMEMORY_SERVICE_NAME)
        .expect("registered StateMemory service");
    let service = entry
        .service
        .as_any_mut()
        .downcast_mut::<StateMemoryRuntimeService>()
        .expect("StateMemory runtime service type");

    service.handle_transport_event(StateMemoryTransportEvent::Snapshot(snapshot), 1_787_166_600);
    service.handle_transport_event(StateMemoryTransportEvent::Live(live), 1_787_166_601);

    let events = recorded.lock().unwrap();
    assert!(
        events.iter().any(|event| {
            matches!(
                event,
                RuntimeEvent::StateMemoryObserved { event_id, revision, .. }
                    if event_id == &expected_event_id && *revision == expected_revision
            )
        }),
        "registered StateMemory service must publish observations on RuntimeManager's shared EventBus"
    );
}

#[test]
fn statememory_service_lifecycle_owns_outbound_provenance_without_blocking_on_missing_socket() {
    let base = std::env::temp_dir().join(format!(
        "workbenchos-statememory-provenance-lifecycle-{}",
        std::process::id()
    ));
    let state_root = base.join("state");
    let runtime_root = base.join("runtime");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&runtime_root).expect("create isolated runtime root");

    let paths = StateMemoryPaths::from_roots(state_root, runtime_root);
    let mut runtime = RuntimeManager::new();
    let bus = runtime.event_bus();
    let listeners_before = bus.listener_count();

    runtime.register(Box::new(StateMemoryRuntimeService::with_paths(paths)));
    assert_eq!(
        bus.listener_count(),
        listeners_before + 1,
        "StateMemory registration must subscribe exactly one outbound provenance listener"
    );

    let entry = runtime
        .registry_mut()
        .get_mut(STATEMEMORY_SERVICE_NAME)
        .expect("registered StateMemory service");
    let service = entry
        .service
        .as_any_mut()
        .downcast_mut::<StateMemoryRuntimeService>()
        .expect("StateMemory runtime service type");

    assert!(!service.provenance_worker_running());
    service
        .initialize()
        .expect("missing optional provenance socket must not block StateMemory/BEAR startup");
    assert!(service.provenance_worker_running());

    bus.publish(&RuntimeEvent::HealthChanged {
        name: "software-inventory".to_string(),
        old: HealthStatus::Initializing,
        new: HealthStatus::Healthy,
    });
    assert!(
        service.provenance_pending_len() >= 1,
        "curated runtime evidence must stay queued while the optional provenance socket is unavailable"
    );

    service
        .shutdown()
        .expect("StateMemory provenance worker shuts down cleanly");
    assert!(!service.provenance_worker_running());

    let _ = std::fs::remove_dir_all(base);
}
