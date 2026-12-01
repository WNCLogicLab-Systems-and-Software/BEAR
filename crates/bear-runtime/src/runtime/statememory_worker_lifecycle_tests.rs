use std::fs;
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::event_bus::EventBus;
use super::events::{EventListener, RuntimeEvent};
use super::service::RuntimeService;
use super::statememory_protocol::parse_live_event;
use super::statememory_service::StateMemoryRuntimeService;
use super::statememory_transport::StateMemoryPaths;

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
fn statememory_service_owns_live_transport_worker_and_stops_it_cleanly() {
    let base = unique_root("statememory-worker");
    let state_root = base.join("state");
    let runtime_root = base.join("runtime");
    fs::create_dir_all(state_root.join("export")).expect("create state export root");
    fs::create_dir_all(&runtime_root).expect("create runtime root");
    fs::write(state_root.join("export/current-v1.json"), SNAPSHOT_VALID).expect("write snapshot");

    let paths = StateMemoryPaths::from_roots(state_root, runtime_root);
    let live = parse_live_event(LIVE_EVENT_VALID).expect("fixture live event");
    let expected_revision = live.revision;
    let expected_event_id = live.event_id.clone();

    // Construct before the socket exists so constructor probing cannot consume the
    // only test connection. The worker must reconnect after initialize().
    let mut service = StateMemoryRuntimeService::with_paths(paths.clone());

    let listener = UnixListener::bind(&paths.live_socket).expect("bind temporary live socket");
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept BEAR transport connection");
        stream
            .write_all(LIVE_EVENT_VALID)
            .expect("write live event");
        if !LIVE_EVENT_VALID.ends_with(b"\n") {
            stream.write_all(b"\n").expect("write live event newline");
        }
        stream.flush().expect("flush live event");
        thread::sleep(Duration::from_millis(100));
    });

    let bus = Arc::new(EventBus::new());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    bus.subscribe(Arc::new(RecordingListener {
        events: recorded.clone(),
    }));
    service.set_event_bus(bus);

    assert!(!service.transport_worker_running());
    service
        .initialize()
        .expect("StateMemory initialize remains nonfatal");
    assert!(service.transport_worker_running());

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && service.current_revision() < expected_revision {
        thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(service.current_revision(), expected_revision);
    let observations = recorded.lock().unwrap();
    assert!(observations.iter().any(|event| {
        matches!(
            event,
            RuntimeEvent::StateMemoryObserved { event_id, revision, .. }
                if event_id == &expected_event_id && *revision == expected_revision
        )
    }));
    drop(observations);

    service.shutdown().expect("StateMemory shutdown");
    assert!(!service.transport_worker_running());
    server.join().expect("temporary StateMemory server exits");
    let _ = fs::remove_dir_all(base);
}

fn unique_root(label: &str) -> std::path::PathBuf {
    let unique = format!(
        "workbenchos-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos()
    );
    std::env::temp_dir().join(unique)
}
