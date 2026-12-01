use std::fs;
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use super::RuntimeError;
use super::statememory_protocol::MAX_SNAPSHOT_BYTES;
use super::statememory_transport::{
    StateMemoryPaths, StateMemoryTransport, StateMemoryTransportEvent, load_snapshot,
};

const SNAPSHOT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");
const SCHEMA2_INVALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/schema2-invalid.json");
const LIVE_EVENT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/live-event-valid.ndjson");

static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

#[test]
fn statememory_transport_loads_valid_snapshot_with_bounded_reads() {
    let root = temp_root("snapshot-valid");
    let path = root.join("current-v1.json");
    fs::create_dir_all(&root).unwrap();
    fs::write(&path, SNAPSHOT_VALID).unwrap();

    let snapshot = load_snapshot(&path).expect("valid snapshot must load");
    assert_eq!(snapshot.revision, 42);

    cleanup(root);
}

#[test]
fn statememory_transport_snapshot_loader_distinguishes_missing_malformed_oversized_and_schema2() {
    let root = temp_root("snapshot-errors");
    fs::create_dir_all(&root).unwrap();
    let missing = root.join("missing.json");
    assert!(matches!(
        load_snapshot(&missing),
        Err(RuntimeError::ResourceUnavailable(_))
    ));

    let malformed = root.join("malformed.json");
    fs::write(&malformed, b"{not-json").unwrap();
    assert!(matches!(
        load_snapshot(&malformed),
        Err(RuntimeError::InvalidConfiguration(_))
    ));

    let oversized = root.join("oversized.json");
    fs::write(&oversized, vec![b' '; MAX_SNAPSHOT_BYTES + 1]).unwrap();
    let error = load_snapshot(&oversized).expect_err("oversized snapshot must fail");
    assert!(error.to_string().contains("snapshot_too_large"));

    let schema2 = root.join("schema2.json");
    fs::write(&schema2, SCHEMA2_INVALID).unwrap();
    let error = load_snapshot(&schema2).expect_err("schema 2 must fail");
    assert!(error.to_string().contains("incompatible_schema"));

    cleanup(root);
}

#[test]
fn statememory_transport_bear_first_connection_is_nonfatal_unavailable() {
    let root = temp_root("bear-first");
    fs::create_dir_all(&root).unwrap();
    let paths = StateMemoryPaths::from_roots(root.join("state"), root.join("runtime"));
    let transport = StateMemoryTransport::new(paths);

    assert!(matches!(
        transport.connect_live(),
        Err(RuntimeError::ResourceUnavailable(_))
    ));

    cleanup(root);
}

#[test]
fn statememory_transport_state_memory_first_accepts_same_uid_peer() {
    let root = temp_root("statememory-first");
    let runtime = root.join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let paths = StateMemoryPaths::from_roots(root.join("state"), runtime.clone());
    let listener = UnixListener::bind(&paths.live_socket).unwrap();
    let server = thread::spawn(move || {
        let (_stream, _) = listener.accept().unwrap();
    });

    let transport = StateMemoryTransport::new(paths);
    let stream = transport
        .connect_live()
        .expect("same-user local peer must connect");
    drop(stream);
    server.join().unwrap();

    cleanup(root);
}

#[test]
fn statememory_transport_reconciles_snapshot_before_resumed_live_events() {
    let root = temp_root("ordering");
    let state_root = root.join("state");
    let runtime_root = root.join("runtime");
    fs::create_dir_all(state_root.join("export")).unwrap();
    fs::create_dir_all(&runtime_root).unwrap();
    let paths = StateMemoryPaths::from_roots(state_root, runtime_root);
    fs::write(&paths.snapshot, SNAPSHOT_VALID).unwrap();

    let listener = UnixListener::bind(&paths.live_socket).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.write_all(LIVE_EVENT_VALID).unwrap();
        thread::sleep(Duration::from_millis(100));
    });

    let transport = StateMemoryTransport::new(paths);
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || transport.run(worker_stop, tx));

    let mut observed = Vec::new();
    for _ in 0..6 {
        if let Ok(event) = rx.recv_timeout(Duration::from_secs(2)) {
            observed.push(event);
            if observed
                .iter()
                .any(|event| matches!(event, StateMemoryTransportEvent::Live(_)))
            {
                break;
            }
        }
    }
    stop.store(true, Ordering::Release);
    worker
        .join()
        .unwrap()
        .expect("transport loop exits cleanly");
    server.join().unwrap();

    let live_index = observed
        .iter()
        .position(|event| matches!(event, StateMemoryTransportEvent::Live(_)))
        .expect("live event emitted");
    let connected_index = observed[..live_index]
        .iter()
        .rposition(|event| matches!(event, StateMemoryTransportEvent::Connected))
        .expect("connected emitted before live");
    assert!(
        observed[..connected_index]
            .iter()
            .any(|event| matches!(event, StateMemoryTransportEvent::Snapshot(_))),
        "snapshot reconciliation must precede connected/live state"
    );

    cleanup(root);
}

fn temp_root(label: &str) -> PathBuf {
    let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "workbenchos-statememory-{label}-{}-{sequence}",
        std::process::id()
    ))
}

fn cleanup(path: PathBuf) {
    let _ = fs::remove_dir_all(path);
}
