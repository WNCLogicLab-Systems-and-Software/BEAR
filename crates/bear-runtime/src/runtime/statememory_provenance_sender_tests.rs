use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use super::statememory_protocol::{BearAckStatus, MAX_ACK_BYTES, MAX_BEAR_PROVENANCE_BYTES};
use super::statememory_provenance_sender::{
    PROVENANCE_ACK_TIMEOUT, PROVENANCE_RECONNECT_INITIAL, PROVENANCE_RECONNECT_MAX,
    ProvenanceBackoff, ProvenanceSender,
};

static SOCKET_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn socket_path(label: &str) -> PathBuf {
    let sequence = SOCKET_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "workbenchos-statememory-provenance-{label}-{}-{sequence}.sock",
        std::process::id()
    ))
}

fn ack_line(event_id: &str, status: &str, reason_code: Option<&str>) -> Vec<u8> {
    let payload = match reason_code {
        Some(reason_code) => format!(
            r#"{{"protocol":"bear-provenance-ack","schema_version":1,"event_id":"{event_id}","status":"{status}","reason_code":"{reason_code}"}}"#
        ),
        None => format!(
            r#"{{"protocol":"bear-provenance-ack","schema_version":1,"event_id":"{event_id}","status":"{status}"}}"#
        ),
    };
    [payload.as_bytes(), b"\n"].concat()
}

#[test]
fn statememory_provenance_sender_writes_one_bounded_ndjson_frame_and_accepts_same_uid_ack() {
    let path = socket_path("persisted");
    let _ = fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind local provenance test socket");
    let payload = br#"{"protocol":"bear-provenance","event_id":"event-1"}"#.to_vec();
    let expected = payload.clone();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept BEAR sender");
        let mut reader = BufReader::new(stream);
        let mut received = Vec::new();
        reader
            .read_until(b'\n', &mut received)
            .expect("read provenance frame");
        assert_eq!(received, [expected.as_slice(), b"\n"].concat());
        reader
            .get_mut()
            .write_all(&ack_line("event-1", "persisted", None))
            .expect("write persisted ACK");
    });

    let sender = ProvenanceSender::with_timeout(path.clone(), Duration::from_millis(250));
    let ack = sender
        .send_serialized("event-1", &payload)
        .expect("same-UID local StateMemory peer accepts provenance");
    assert_eq!(ack.status, BearAckStatus::Persisted);
    assert_eq!(ack.event_id, "event-1");

    server.join().expect("server thread completes");
    let _ = fs::remove_file(path);
}

#[test]
fn statememory_provenance_sender_rejects_malformed_oversized_and_mismatched_acks() {
    for (label, response) in [
        ("malformed", b"not-json\n".to_vec()),
        (
            "oversized",
            [vec![b'x'; MAX_ACK_BYTES + 1], b"\n".to_vec()].concat(),
        ),
        ("mismatched", ack_line("other-event", "persisted", None)),
    ] {
        let path = socket_path(label);
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind local provenance test socket");
        let response = response.clone();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept BEAR sender");
            let mut reader = BufReader::new(stream);
            let mut received = Vec::new();
            reader
                .read_until(b'\n', &mut received)
                .expect("read provenance frame");
            reader
                .get_mut()
                .write_all(&response)
                .expect("write invalid ACK fixture");
        });

        let sender = ProvenanceSender::with_timeout(path.clone(), Duration::from_millis(250));
        assert!(
            sender.send_serialized("expected-event", b"{}").is_err(),
            "{label} ACK must not resolve delivery"
        );

        server.join().expect("server thread completes");
        let _ = fs::remove_file(path);
    }
}

#[test]
fn statememory_provenance_sender_times_out_on_lost_ack_and_never_accepts_oversized_event() {
    let path = socket_path("timeout");
    let _ = fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind local provenance test socket");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept BEAR sender");
        let mut reader = BufReader::new(stream);
        let mut received = Vec::new();
        reader
            .read_until(b'\n', &mut received)
            .expect("read provenance frame");
        thread::sleep(Duration::from_millis(150));
    });

    let sender = ProvenanceSender::with_timeout(path.clone(), Duration::from_millis(30));
    assert!(sender.send_serialized("lost-ack", b"{}").is_err());
    server.join().expect("server thread completes");
    let _ = fs::remove_file(path);

    let nonexistent = socket_path("oversized-outbound");
    let sender = ProvenanceSender::with_timeout(nonexistent, Duration::from_millis(30));
    assert!(
        sender
            .send_serialized("too-large", &vec![b'x'; MAX_BEAR_PROVENANCE_BYTES + 1])
            .is_err()
    );
}

#[test]
fn statememory_provenance_sender_uses_frozen_timeout_and_bounded_exponential_backoff() {
    assert_eq!(PROVENANCE_ACK_TIMEOUT, Duration::from_secs(2));
    assert_eq!(PROVENANCE_RECONNECT_INITIAL, Duration::from_millis(250));
    assert_eq!(PROVENANCE_RECONNECT_MAX, Duration::from_secs(5));

    let mut backoff = ProvenanceBackoff::new();
    assert_eq!(backoff.current(), Duration::from_millis(250));
    backoff.advance();
    assert_eq!(backoff.current(), Duration::from_millis(500));
    backoff.advance();
    assert_eq!(backoff.current(), Duration::from_secs(1));
    backoff.advance();
    assert_eq!(backoff.current(), Duration::from_secs(2));
    backoff.advance();
    assert_eq!(backoff.current(), Duration::from_secs(4));
    backoff.advance();
    assert_eq!(backoff.current(), Duration::from_secs(5));
    backoff.advance();
    assert_eq!(backoff.current(), Duration::from_secs(5));
    backoff.reset();
    assert_eq!(backoff.current(), Duration::from_millis(250));
}
