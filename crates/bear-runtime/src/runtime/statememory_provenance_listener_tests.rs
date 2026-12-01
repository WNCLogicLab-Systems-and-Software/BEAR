use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::runtime::events::{EventListener, RuntimeEvent};
use crate::runtime::health::HealthStatus;
use crate::runtime::statememory_provenance_listener::StateMemoryProvenanceListener;

#[test]
fn statememory_provenance_listener_only_enqueues_curated_events_and_never_feedback() {
    let listener = StateMemoryProvenanceListener::new(4_242, 1_787_180_000);
    assert_eq!(listener.pending_len(), 0);

    listener.on_event(&RuntimeEvent::HealthChanged {
        name: "software-inventory".to_string(),
        old: HealthStatus::Initializing,
        new: HealthStatus::Healthy,
    });

    assert_eq!(
        listener.pending_len(),
        1,
        "curated BEAR events must be serialized and queued without waiting for StateMemory I/O"
    );

    listener.on_event(&RuntimeEvent::StateMemoryObserved {
        event_id: "sm-feedback-1".to_string(),
        revision: 42,
        category: "git".to_string(),
        event_type: "git.changed".to_string(),
        subject: "WorkbenchOS".to_string(),
    });

    assert_eq!(
        listener.pending_len(),
        1,
        "StateMemory observations must never feed back into BEAR provenance"
    );
}

#[test]
fn statememory_provenance_worker_retries_identical_frame_after_lost_ack_and_drains_on_ack() {
    let socket_path = std::env::temp_dir().join(format!(
        "workbenchos-statememory-listener-retry-{}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&socket_path);
    let server = UnixListener::bind(&socket_path).expect("bind local provenance test socket");
    let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let server_received = received.clone();

    let server_thread = thread::spawn(move || {
        for attempt in 0..2 {
            let (stream, _) = server.accept().expect("accept BEAR provenance sender");
            let mut reader = BufReader::new(stream);
            let mut frame = Vec::new();
            reader
                .read_until(b'\n', &mut frame)
                .expect("read provenance frame");
            let payload = frame
                .strip_suffix(b"\n")
                .expect("provenance is newline terminated")
                .to_vec();
            server_received.lock().unwrap().push(payload.clone());

            if attempt == 0 {
                // Simulate StateMemory persisting the frame but losing the ACK/connection.
                continue;
            }

            let value: serde_json::Value =
                serde_json::from_slice(&payload).expect("serialized provenance JSON");
            let event_id = value["event_id"].as_str().expect("event id");
            let ack = format!(
                "{{\"protocol\":\"bear-provenance-ack\",\"schema_version\":1,\"event_id\":\"{event_id}\",\"status\":\"duplicate\"}}\n"
            );
            reader
                .get_mut()
                .write_all(ack.as_bytes())
                .expect("write duplicate ACK after retry");
        }
    });

    let mut listener = StateMemoryProvenanceListener::new(4_242, 1_787_180_000);
    listener.on_event(&RuntimeEvent::HealthChanged {
        name: "software-inventory".to_string(),
        old: HealthStatus::Initializing,
        new: HealthStatus::Healthy,
    });
    assert_eq!(listener.pending_len(), 1);

    listener
        .start_delivery_worker_with_timeout(socket_path.clone(), Duration::from_millis(50))
        .expect("start asynchronous provenance delivery worker");
    assert!(listener.delivery_worker_running());

    let deadline = Instant::now() + Duration::from_secs(2);
    while listener.pending_len() != 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        listener.pending_len(),
        0,
        "duplicate/persisted ACK must drain the exact queued event after retry"
    );

    listener
        .shutdown_delivery_worker()
        .expect("delivery worker shuts down cleanly");
    assert!(!listener.delivery_worker_running());

    server_thread.join().expect("server thread completes");
    let frames = received.lock().unwrap();
    assert_eq!(frames.len(), 2, "lost ACK must cause one retry");
    assert_eq!(
        frames[0], frames[1],
        "at-least-once retry must resend byte-identical serialized provenance"
    );
    let first: serde_json::Value = serde_json::from_slice(&frames[0]).expect("first frame JSON");
    let second: serde_json::Value = serde_json::from_slice(&frames[1]).expect("second frame JSON");
    assert_eq!(
        first["event_id"], second["event_id"],
        "retry must preserve the original BEAR event ID"
    );

    let _ = fs::remove_file(socket_path);
}
