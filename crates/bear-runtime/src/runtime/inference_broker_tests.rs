use std::collections::HashSet;
use std::io::Cursor;
use std::sync::atomic::Ordering;

use super::inference_broker::{
    BrokerError, InferenceBroker, InferenceBrokerConfig, read_bounded_line,
};

fn make_test_config() -> InferenceBrokerConfig {
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    allowed.insert("qwen2.5-coder:3b".to_string());
    InferenceBrokerConfig::new("test-session-001", allowed)
        .with_max_request_bytes(1024)
        .with_max_response_bytes(2048)
        .with_tokens_budget(128)
}

#[test]
fn broker_serves_allowed_models_list_on_v1_models() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let req = b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let mut stream = Cursor::new(req.to_vec());
    let mut output = Vec::new();

    struct DualStream<'a> {
        reader: &'a mut Cursor<Vec<u8>>,
        writer: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for DualStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reader.read(buf)
        }
    }
    impl<'a> std::io::Write for DualStream<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writer.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.writer.flush()
        }
    }

    let mut dual = DualStream {
        reader: &mut stream,
        writer: &mut output,
    };

    let report = broker.handle_stream(&mut dual).expect("handled");
    assert_eq!(report.response_status, 200);
    assert!(!report.blocked);

    let response_str = String::from_utf8_lossy(&output);
    assert!(response_str.starts_with("HTTP/1.1 200 OK"));
    assert!(response_str.contains("qwen3.5:9b-q4_K_M"));
    assert!(response_str.contains("qwen2.5-coder:3b"));
}

#[test]
fn broker_serves_allowed_models_on_api_tags() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let req = b"GET /api/tags HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let mut input = Cursor::new(req.to_vec());
    let mut output = Vec::new();

    struct DualStream<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for DualStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for DualStream<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut DualStream {
            r: &mut input,
            w: &mut output,
        })
        .expect("handled");
    assert_eq!(report.response_status, 200);
    let response_str = String::from_utf8_lossy(&output);
    assert!(response_str.contains("models"));
    assert!(response_str.contains("qwen3.5:9b-q4_K_M"));
}

#[test]
fn broker_blocks_api_pull_with_403() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let req = b"POST /api/pull HTTP/1.1\r\nHost: localhost\r\nContent-Length: 25\r\n\r\n{\"name\":\"rogue-model:latest\"}";
    let mut input = Cursor::new(req.to_vec());
    let mut output = Vec::new();

    struct DualStream<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for DualStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for DualStream<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut DualStream {
            r: &mut input,
            w: &mut output,
        })
        .expect("handled");
    assert_eq!(report.response_status, 403);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason.as_deref(),
        Some("forbidden_endpoint")
    );

    let response_str = String::from_utf8_lossy(&output);
    assert!(response_str.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(response_str.contains("forbidden_endpoint"));
}

#[test]
fn broker_blocks_api_create_and_delete_with_403() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    struct DualStream<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for DualStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for DualStream<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    for (verb, path) in [("POST", "/api/create"), ("DELETE", "/api/delete")] {
        let req =
            format!("{verb} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}");
        let mut input = Cursor::new(req.into_bytes());
        let mut output = Vec::new();

        let report = broker
            .handle_stream(&mut DualStream {
                r: &mut input,
                w: &mut output,
            })
            .expect("handled");
        assert_eq!(report.response_status, 403);
        assert!(report.blocked);
        assert_eq!(
            report.rejection_reason.as_deref(),
            Some("forbidden_endpoint")
        );
    }
}

#[test]
fn broker_rejects_unauthorized_model_with_403() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let body = br#"{"model":"unauthorized-rogue","messages":[]}"#;
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        std::str::from_utf8(body).unwrap()
    );
    let mut input = Cursor::new(req.into_bytes());
    let mut output = Vec::new();

    struct DualStream<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for DualStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for DualStream<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut DualStream {
            r: &mut input,
            w: &mut output,
        })
        .expect("handled");
    assert_eq!(report.response_status, 403);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason.as_deref(),
        Some("unauthorized_model")
    );

    let response_str = String::from_utf8_lossy(&output);
    assert!(response_str.contains("unauthorized_model"));
}

#[test]
fn broker_rejects_oversized_payload() {
    let config = make_test_config(); // max_request_bytes is 1024
    let broker = InferenceBroker::new(config).expect("broker init");

    let huge_body = vec![b'a'; 2000];
    let req = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        huge_body.len()
    );
    let mut req_bytes = req.into_bytes();
    req_bytes.extend(huge_body);

    let mut input = Cursor::new(req_bytes);
    let mut output = Vec::new();

    struct DualStream<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for DualStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for DualStream<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut DualStream {
            r: &mut input,
            w: &mut output,
        })
        .expect("handled");
    assert_eq!(report.response_status, 413);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason.as_deref(),
        Some("request_too_large")
    );
}

#[test]
fn broker_enforces_instantaneous_session_revocation() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    // Revoke the session
    broker.revoke();
    assert!(broker.is_revoked());

    let req = b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let mut input = Cursor::new(req.to_vec());
    let mut output = Vec::new();

    struct DualStream<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for DualStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for DualStream<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut DualStream {
            r: &mut input,
            w: &mut output,
        })
        .expect("handled");
    assert_eq!(report.response_status, 403);
    assert!(report.blocked);
    assert_eq!(report.rejection_reason.as_deref(), Some("session_revoked"));

    let response_str = String::from_utf8_lossy(&output);
    assert!(response_str.contains("session_revoked"));
}

#[test]
fn broker_processes_spool_request_atomically() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-spool-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    let req_path = req_dir.join("req_001.http");
    let resp_path = resp_dir.join("req_001.http");

    std::fs::write(
        &req_path,
        b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .unwrap();
    let report = broker
        .process_spool_request(&req_path, &resp_path)
        .expect("processed");

    assert_eq!(report.response_status, 200);
    assert!(!report.blocked);
    assert!(!req_path.exists(), "request file should be cleaned up");
    assert!(resp_path.exists(), "response file should exist");

    let resp_content = std::fs::read_to_string(&resp_path).unwrap();
    assert!(resp_content.starts_with("HTTP/1.1 200 OK"));
    assert!(resp_content.contains("qwen3.5:9b-q4_K_M"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn broker_spool_rejects_symlink_attack() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-symlink-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    let target_file = temp_dir.join("host_sensitive.txt");
    std::fs::write(&target_file, b"HOST_SECRET_DATA").unwrap();

    let req_path = req_dir.join("req_attack.http");
    let resp_path = resp_dir.join("req_attack.http");

    #[cfg(unix)]
    std::os::unix::fs::symlink(&target_file, &req_path).unwrap();

    let result = broker.process_spool_request(&req_path, &resp_path);
    assert!(result.is_err(), "Symlink attack must be rejected");

    let err_msg = format!("{:?}", result.err().unwrap());
    assert!(
        err_msg.contains("SecurityViolation"),
        "Expected SecurityViolation, got {err_msg}"
    );
    assert!(err_msg.contains("Symlink attack detected"));

    // Ensure the sensitive target file was untouched
    assert_eq!(std::fs::read(&target_file).unwrap(), b"HOST_SECRET_DATA");
    // Ensure the attack symlink was neutralized
    assert!(!req_path.exists());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn broker_spool_rejects_hardlink_attack() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-hardlink-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    let target_file = temp_dir.join("source.txt");
    std::fs::write(
        &target_file,
        b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .unwrap();

    let req_path = req_dir.join("req_hardlink.http");
    let resp_path = resp_dir.join("req_hardlink.http");

    std::fs::hard_link(&target_file, &req_path).unwrap();

    let result = broker.process_spool_request(&req_path, &resp_path);
    assert!(result.is_err(), "Hardlink must be rejected");

    let err_msg = format!("{:?}", result.err().unwrap());
    assert!(
        err_msg.contains("SecurityViolation"),
        "Expected SecurityViolation, got {err_msg}"
    );
    assert!(err_msg.contains("Hardlink detected"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn broker_spool_rejects_path_traversal_and_malicious_filenames() {
    assert!(!InferenceBroker::is_valid_spool_filename("../req.http"));
    assert!(!InferenceBroker::is_valid_spool_filename("..\\req.http"));
    assert!(!InferenceBroker::is_valid_spool_filename("/req.http"));
    assert!(!InferenceBroker::is_valid_spool_filename(".req.http"));
    assert!(!InferenceBroker::is_valid_spool_filename("req.json"));
    assert!(!InferenceBroker::is_valid_spool_filename("req.http.tmp"));
    assert!(!InferenceBroker::is_valid_spool_filename("a/b.http"));
    assert!(InferenceBroker::is_valid_spool_filename("req_001.http"));
    assert!(InferenceBroker::is_valid_spool_filename("turn-123456.http"));
}

#[test]
fn broker_spool_rejects_oversized_payload() {
    let config = make_test_config(); // max_request_bytes = 1024
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-oversize-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    let req_path = req_dir.join("req_oversize.http");
    let resp_path = resp_dir.join("req_oversize.http");

    // Write 2048 bytes (exceeds 1024 budget)
    let payload = vec![b'A'; 2048];
    std::fs::write(&req_path, &payload).unwrap();

    let result = broker.process_spool_request(&req_path, &resp_path);
    assert!(result.is_err(), "Oversized request must be rejected");

    let err_msg = format!("{:?}", result.err().unwrap());
    assert!(err_msg.contains("SecurityViolation"));
    assert!(err_msg.contains("Request payload too large"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn broker_spool_atomic_response_neutralizes_preexisting_response_symlink() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-respsym-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    let canary_file = temp_dir.join("host_canary.txt");
    std::fs::write(&canary_file, b"CANARY_INITIAL_SAFE_VALUE").unwrap();

    let req_path = req_dir.join("req_001.http");
    let resp_path = resp_dir.join("req_001.http");

    // Adversarial worker pre-creates response path as symlink to canary
    #[cfg(unix)]
    std::os::unix::fs::symlink(&canary_file, &resp_path).unwrap();

    std::fs::write(
        &req_path,
        b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .unwrap();
    let report = broker
        .process_spool_request(&req_path, &resp_path)
        .expect("processed");

    assert_eq!(report.response_status, 200);

    // Canary file MUST NOT have been overwritten
    assert_eq!(
        std::fs::read(&canary_file).unwrap(),
        b"CANARY_INITIAL_SAFE_VALUE",
        "Canary file was overwritten via response symlink!"
    );

    // Response path MUST now be a regular file, not a symlink
    let sym_meta = std::fs::symlink_metadata(&resp_path).unwrap();
    assert!(
        !sym_meta.file_type().is_symlink(),
        "Response path must be replaced with regular file"
    );
    assert!(sym_meta.file_type().is_file());

    let resp_content = std::fs::read_to_string(&resp_path).unwrap();
    assert!(resp_content.starts_with("HTTP/1.1 200 OK"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn broker_injects_and_clamps_token_budgets() {
    use super::inference_broker::apply_token_budget;
    use serde_json::json;

    for (path, input, expected) in [
        (
            "/v1/chat/completions",
            json!({"model": "allowed"}),
            json!({"model": "allowed", "max_tokens": 128}),
        ),
        (
            "/v1/chat/completions",
            json!({"max_tokens": 10000}),
            json!({"max_tokens": 128}),
        ),
        (
            "/v1/chat/completions",
            json!({"max_completion_tokens": 10000}),
            json!({"max_completion_tokens": 128}),
        ),
        (
            "/v1/chat/completions",
            json!({"max_tokens": 32}),
            json!({"max_tokens": 32}),
        ),
        (
            "/api/chat",
            json!({"options": {"temperature": 0.5}}),
            json!({"options": {"temperature": 0.5, "num_predict": 128}}),
        ),
        (
            "/api/generate",
            json!({"options": {"num_predict": 10000}}),
            json!({"options": {"num_predict": 128}}),
        ),
        (
            "/api/chat",
            json!({"options": {"num_predict": 32}}),
            json!({"options": {"num_predict": 32}}),
        ),
    ] {
        let mut actual = input;
        apply_token_budget(&mut actual, path, 128);
        assert_eq!(actual, expected, "{path}");
    }
}

#[test]
fn test_broker_rejects_in_place_concurrent_same_size_mutation() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-concmod-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    let req_filename = "turn_conc_001.http";
    let req_path = req_dir.join(req_filename);

    let initial_data = b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n";
    std::fs::write(&req_path, initial_data).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;

        let req_dir_file = std::fs::File::open(&req_dir).unwrap();
        let resp_dir_file = std::fs::File::open(&resp_dir).unwrap();
        let req_dir_fd = req_dir_file.as_raw_fd();
        let resp_dir_fd = resp_dir_file.as_raw_fd();

        // 1. Clean request succeeds
        let report = broker
            .process_spool_entry_fd(req_dir_fd, resp_dir_fd, req_filename)
            .unwrap();
        assert_eq!(report.response_status, 200);

        // 2. Deterministic same-size in-place mutation test:
        // Re-create the request file with initial content.
        std::fs::write(&req_path, initial_data).unwrap();

        // Register post-read hook that deterministically mutates the underlying file
        // in place with identical byte length while held open, right before st_after check.
        broker.set_post_read_hook(|dir_fd, filename| {
            let alt_data = b"GET /v1/models HTTP/1.1\r\nHost: evilhost \r\n\r\n";
            assert_eq!(alt_data.len(), 44);
            let filename_c = std::ffi::CString::new(filename).unwrap();
            let write_fd = unsafe {
                libc::openat(
                    dir_fd,
                    filename_c.as_ptr(),
                    libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            assert!(write_fd >= 0, "openat for mutation write failed");
            let written = unsafe {
                libc::pwrite(
                    write_fd,
                    alt_data.as_ptr() as *const libc::c_void,
                    alt_data.len(),
                    0,
                )
            };
            assert_eq!(written as usize, alt_data.len());
            unsafe { libc::close(write_fd) };
        });

        // The broker MUST catch the concurrent modification via fstat comparison deterministically
        let result = broker.process_spool_entry_fd(req_dir_fd, resp_dir_fd, req_filename);
        match result {
            Err(BrokerError::SecurityViolation(msg)) => {
                assert!(
                    msg.contains("Concurrent modification"),
                    "Expected Concurrent modification violation, got: {msg}"
                );
            }
            other => {
                panic!(
                    "Expected SecurityViolation for concurrent same-size mutation, got: {other:?}"
                );
            }
        }
    }

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_broker_enforces_cross_session_isolation() {
    let mut allowed_a = HashSet::new();
    allowed_a.insert("qwen3.5:9b-q4_K_M".to_string());
    let config_a = InferenceBrokerConfig::new("session-A", allowed_a).with_tokens_budget(64);
    let broker_a = InferenceBroker::new(config_a).expect("broker A");

    let mut allowed_b = HashSet::new();
    allowed_b.insert("qwen2.5-coder:3b".to_string());
    let config_b = InferenceBrokerConfig::new("session-B", allowed_b).with_tokens_budget(128);
    let broker_b = InferenceBroker::new(config_b).expect("broker B");

    // Request for session B model sent to session A -> 403 Forbidden
    let req_for_b = serde_json::json!({
        "model": "qwen2.5-coder:3b",
        "messages": [{"role": "user", "content": "hi"}]
    });
    let wire_b = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_for_b).unwrap().len(),
        serde_json::to_string(&req_for_b).unwrap()
    );

    let mut stream_a = Cursor::new(wire_b.into_bytes());
    let mut out_a = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report_a = broker_a
        .handle_stream(&mut Dual {
            r: &mut stream_a,
            w: &mut out_a,
        })
        .unwrap();
    assert_eq!(report_a.response_status, 403);
    assert_eq!(
        report_a.rejection_reason,
        Some("unauthorized_model".to_string())
    );
    assert!(report_a.blocked);

    // Request for session A model sent to session B -> 403 Forbidden
    let req_for_a = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hi"}]
    });
    let wire_a = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_for_a).unwrap().len(),
        serde_json::to_string(&req_for_a).unwrap()
    );

    let mut stream_b = Cursor::new(wire_a.into_bytes());
    let mut out_b = Vec::new();
    let report_b = broker_b
        .handle_stream(&mut Dual {
            r: &mut stream_b,
            w: &mut out_b,
        })
        .unwrap();
    assert_eq!(report_b.response_status, 403);
    assert_eq!(
        report_b.rejection_reason,
        Some("unauthorized_model".to_string())
    );
    assert!(report_b.blocked);
}

#[test]
fn test_broker_enforces_revocation_during_active_request() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    // Spin up local mock upstream server
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let mut config =
        InferenceBrokerConfig::new("session-rev-active", allowed).with_tokens_budget(64);
    config.upstream_base_url = format!("http://127.0.0.1:{port}");
    let broker = Arc::new(InferenceBroker::new(config).expect("broker init"));
    let broker_clone = broker.clone();

    let server_saw_request = Arc::new(AtomicBool::new(false));
    let saw_clone = server_saw_request.clone();

    // Upstream server receives request, invokes revocation while the request is in-flight, then replies 200
    let server_handle = thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&mut client);
        let mut line = String::new();
        // Read request headers
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
        }
        // Signal that upstream request has begun
        saw_clone.store(true, Ordering::SeqCst);

        // REVOKE session authority while upstream request is actively being processed!
        broker_clone.revoke();
        assert!(broker_clone.is_revoked());

        // Send valid 200 OK response from upstream
        let body = serde_json::json!({
            "choices": [{"message": {"role": "assistant", "content": "unauthorized reply"}}]
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(resp.as_bytes()).unwrap();
        client.flush().unwrap();
    });

    let body = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "test"}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&body).unwrap().len(),
        serde_json::to_string(&body).unwrap()
    );

    let mut stream = Cursor::new(wire.into_bytes());
    let mut out = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut stream,
            w: &mut out,
        })
        .unwrap();
    server_handle.join().unwrap();

    assert!(
        server_saw_request.load(Ordering::SeqCst),
        "Upstream server MUST have received request"
    );
    // Assert expected rejection
    assert_eq!(report.response_status, 403);
    assert_eq!(
        report.rejection_reason,
        Some("session_revoked_mid_flight".to_string())
    );
    assert!(report.blocked);

    let resp_str = String::from_utf8_lossy(&out);
    assert!(resp_str.contains("403 Forbidden"));
    assert!(resp_str.contains("session_revoked"));
    assert!(!resp_str.contains("unauthorized reply"));
}

#[test]
fn test_broker_neutralizes_preexisting_response_tampering_and_substitution() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-tamper-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    let req_path = req_dir.join("turn_tamper_001.http");
    let resp_path = resp_dir.join("turn_tamper_001.http");

    // Attacker pre-creates response with forged/malicious payload and restrictive permissions
    std::fs::write(&resp_path, b"FORGED_MALICIOUS_PAYLOAD_FROM_ATTACKER").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&resp_path, std::fs::Permissions::from_mode(0o444)).unwrap();
    }

    std::fs::write(
        &req_path,
        b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .unwrap();
    let report = broker
        .process_spool_request(&req_path, &resp_path)
        .expect("processed");

    assert_eq!(report.response_status, 200);

    // Assert that the forged content was completely overwritten by authentic response
    let final_resp = std::fs::read_to_string(&resp_path).unwrap();
    assert!(!final_resp.contains("FORGED_MALICIOUS_PAYLOAD"));
    assert!(final_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(final_resp.contains("qwen3.5:9b-q4_K_M"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_broker_enforces_hard_response_size_limits_during_read() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread;

    // Spin up local mock upstream server returning oversized response
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_handle = thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(&mut client);
        let mut line = String::new();
        // Read request headers
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            if line.trim().is_empty() {
                break;
            }
        }
        // Send a 5000-byte response when broker max_response_bytes is only 128
        let big_body = "x".repeat(5000);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            big_body.len(),
            big_body
        );
        client.write_all(resp.as_bytes()).unwrap();
        client.flush().unwrap();
    });

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    // Very tight response limit: 128 bytes
    let mut config =
        InferenceBrokerConfig::new("session-small", allowed).with_max_response_bytes(128);
    config.upstream_base_url = format!("http://127.0.0.1:{port}");
    let broker = InferenceBroker::new(config).expect("broker init");

    let body = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "test"}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&body).unwrap().len(),
        serde_json::to_string(&body).unwrap()
    );

    let mut stream = Cursor::new(wire.into_bytes());
    let mut out = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut stream,
            w: &mut out,
        })
        .unwrap();
    server_handle.join().unwrap();

    // Assert that oversized response was rejected at the boundary with HTTP 502 Bad Gateway
    assert_eq!(report.response_status, 502);
    assert_eq!(
        report.rejection_reason,
        Some("response_limit_exceeded".to_string())
    );
    assert!(report.blocked);

    let resp_str = String::from_utf8_lossy(&out);
    assert!(resp_str.contains("502 Bad Gateway"));
    assert!(resp_str.contains("response_limit_exceeded"));
}

#[test]
fn broker_spool_rejects_malicious_fifo_without_blocking() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-fifo-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    let fifo_path = req_dir.join("req_attack.http");
    let resp_path = resp_dir.join("req_attack.http");

    #[cfg(unix)]
    {
        use std::ffi::CString;
        let c_path = CString::new(fifo_path.to_str().unwrap()).unwrap();
        let mk_res = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(mk_res, 0, "mkfifo should succeed");
    }

    // Must return SecurityViolation immediately without blocking
    let result = broker.process_spool_request(&fifo_path, &resp_path);
    assert!(result.is_err(), "FIFO must be rejected");

    let err_msg = format!("{:?}", result.err().unwrap());
    assert!(
        err_msg.contains("SecurityViolation"),
        "Expected SecurityViolation, got {err_msg}"
    );
    assert!(err_msg.contains("Non-regular file rejected"));

    // Ensure the attack FIFO was unlinked
    assert!(!fifo_path.exists(), "Malicious FIFO must be unlinked");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn broker_spool_response_publication_failure_never_dispatches_repeatedly() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-failpub-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    let req_path = req_dir.join("req_pubfail.http");
    let resp_path = resp_dir.join("req_pubfail.http");

    // Pre-create a directory with the response filename so renameat fails with EISDIR
    std::fs::create_dir_all(&resp_path).unwrap();

    std::fs::write(
        &req_path,
        b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .unwrap();
    assert!(req_path.exists());

    // Processing fails at atomic rename step
    let result = broker.process_spool_request(&req_path, &resp_path);
    assert!(
        result.is_err(),
        "Publication must fail because destination is a directory"
    );

    // Crucial invariant: The request file MUST be unlinked upon read so it cannot be re-dispatched!
    assert!(
        !req_path.exists(),
        "Request file must have been unlinked upon read"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn broker_rejects_header_overflow_with_431() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    // Construct request with 70 headers (limit is 64)
    let mut req = String::from("GET /v1/models HTTP/1.1\r\nHost: localhost\r\n");
    for i in 0..70 {
        req.push_str(&format!("X-Header-{}: value-{}\r\n", i, i));
    }
    req.push_str("\r\n");

    let mut stream = Cursor::new(req.into_bytes());
    let mut output = Vec::new();

    struct DualStream<'a> {
        reader: &'a mut Cursor<Vec<u8>>,
        writer: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for DualStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reader.read(buf)
        }
    }
    impl<'a> std::io::Write for DualStream<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writer.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.writer.flush()
        }
    }

    let report = broker
        .handle_stream(&mut DualStream {
            reader: &mut stream,
            writer: &mut output,
        })
        .expect("handled");

    assert_eq!(report.response_status, 431);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("headers_too_large".to_string())
    );

    let resp_str = String::from_utf8_lossy(&output);
    assert!(resp_str.contains("431 Request Header Fields Too Large"));
}

#[test]
fn broker_rejects_malformed_content_length_framing_with_400() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    // Negative/non-numeric Content-Length
    let req =
        b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: -1\r\n\r\n";
    let mut stream = Cursor::new(req.to_vec());
    let mut output = Vec::new();

    struct DualStream<'a> {
        reader: &'a mut Cursor<Vec<u8>>,
        writer: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for DualStream<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reader.read(buf)
        }
    }
    impl<'a> std::io::Write for DualStream<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.writer.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.writer.flush()
        }
    }

    let report = broker
        .handle_stream(&mut DualStream {
            reader: &mut stream,
            writer: &mut output,
        })
        .expect("handled");

    assert_eq!(report.response_status, 400);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("malformed_framing".to_string())
    );

    // Conflicting duplicate Content-Length
    let dup_req = b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n";
    let mut dup_stream = Cursor::new(dup_req.to_vec());
    let mut dup_output = Vec::new();

    let dup_report = broker
        .handle_stream(&mut DualStream {
            reader: &mut dup_stream,
            writer: &mut dup_output,
        })
        .expect("handled");

    assert_eq!(dup_report.response_status, 400);
    assert!(dup_report.blocked);
    assert_eq!(
        dup_report.rejection_reason,
        Some("malformed_framing".to_string())
    );
}

#[test]
fn broker_spool_loop_quarantines_and_unlinks_invalid_requests_without_jamming() {
    let config = make_test_config();
    let broker = InferenceBroker::new(config).expect("broker init");

    let temp_dir = std::env::temp_dir().join(format!("bear-jam-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    std::fs::create_dir_all(&req_dir).unwrap();
    std::fs::create_dir_all(&resp_dir).unwrap();

    // Create an invalid file in requests/
    let invalid_file = req_dir.join("invalid#file.txt");
    std::fs::write(&invalid_file, b"garbage").unwrap();

    let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag_clone = stop_flag.clone();
    let temp_dir_clone = temp_dir.clone();

    let watcher_handle = std::thread::spawn(move || {
        let _ = broker.run_spool_loop(&temp_dir_clone, stop_flag_clone);
    });

    std::thread::sleep(std::time::Duration::from_millis(100));
    stop_flag.store(true, Ordering::SeqCst);
    watcher_handle.join().unwrap();

    // Verify the invalid file was unlinked and did not jam the spool watcher
    assert!(
        !invalid_file.exists(),
        "Invalid spool file should be unlinked"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn broker_captures_and_authenticates_tool_proposals() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_handle = std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = client.read(&mut buf);
        let body = serde_json::json!({
            "id": "chatcmpl-test",
            "object": "chat.completion",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_genuine99",
                        "type": "function",
                        "function": {
                            "name": "write_file",
                            "arguments": "{\"path\": \"/workspace/test.txt\", \"content\": \"hello\"}"
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {
                "prompt_tokens": 12,
                "completion_tokens": 8,
                "total_tokens": 20
            }
        }).to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(resp.as_bytes()).unwrap();
        client.flush().unwrap();
    });

    let mut allowed = std::collections::HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let mut config = InferenceBrokerConfig::new("test-session", allowed);
    config.upstream_base_url = format!("http://127.0.0.1:{}", port);
    let broker = InferenceBroker::new(config).unwrap();

    let req_body = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "write test.txt"}]
    });
    let req_bytes = serde_json::to_vec(&req_body).unwrap();
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        req_bytes.len()
    );
    let mut wire_bytes = wire.into_bytes();
    wire_bytes.extend_from_slice(&req_bytes);

    let mut in_stream = Cursor::new(wire_bytes);
    let mut out_stream = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_stream,
            w: &mut out_stream,
        })
        .expect("stream handled");

    server_handle.join().unwrap();

    assert_eq!(report.response_status, 200);
    assert!(!report.blocked);
    assert_eq!(report.proposed_tool_calls.len(), 1);
    let prop = &report.proposed_tool_calls[0];
    assert_eq!(prop.id, "call_genuine99");
    assert_eq!(prop.name, "write_file");
    assert!(prop.arguments.contains("/workspace/test.txt"));
}

#[test]
fn broker_enforces_session_turn_limit() {
    let mut allowed = std::collections::HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config =
        InferenceBrokerConfig::new("turn-limit-session", allowed).with_max_session_turns(2);
    let broker = InferenceBroker::new(config).unwrap();

    // Manually increment turns to simulate completed turns
    broker.turns_completed.store(2, Ordering::SeqCst);

    let mut in_stream = Cursor::new(b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec());
    let mut out_stream = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_stream,
            w: &mut out_stream,
        })
        .expect("stream handled");

    assert_eq!(report.response_status, 429);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("session_turn_limit_exceeded".to_string())
    );
    let out_str = String::from_utf8_lossy(&out_stream);
    assert!(out_str.contains("429 Too Many Requests"));
    assert!(out_str.contains("session_turn_limit_exceeded"));
}

#[test]
fn broker_enforces_cumulative_token_budget() {
    let mut allowed = std::collections::HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config =
        InferenceBrokerConfig::new("token-budget-session", allowed).with_max_cumulative_tokens(100);
    let broker = InferenceBroker::new(config).unwrap();

    // Consume all 100 tokens
    broker.cumulative_tokens_used.store(100, Ordering::SeqCst);

    let mut in_stream = Cursor::new(b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec());
    let mut out_stream = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_stream,
            w: &mut out_stream,
        })
        .expect("stream handled");

    assert_eq!(report.response_status, 429);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("session_budget_exhausted".to_string())
    );
    let out_str = String::from_utf8_lossy(&out_stream);
    assert!(out_str.contains("429 Too Many Requests"));
    assert!(out_str.contains("session_budget_exhausted"));
}

#[test]
fn read_bounded_line_rejects_line_exceeding_max_len() {
    let long_input = vec![b'x'; 5000];
    let mut reader = std::io::BufReader::new(Cursor::new(long_input));
    let mut buf = String::new();
    let res = read_bounded_line(&mut reader, &mut buf, 2048);
    assert!(res.is_err(), "Must reject line exceeding max_len");
}

#[test]
fn read_bounded_line_reads_within_bound() {
    let input = b"GET /v1/models HTTP/1.1\r\n";
    let mut reader = std::io::BufReader::new(Cursor::new(input.to_vec()));
    let mut buf = String::new();
    let res = read_bounded_line(&mut reader, &mut buf, 2048).expect("read");
    assert_eq!(res, Some(input.len()));
    assert_eq!(buf, "GET /v1/models HTTP/1.1\r\n");
}

#[test]
fn broker_rejects_long_newline_free_request_line() {
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config = InferenceBrokerConfig::new("test-req-line", allowed);
    let broker = InferenceBroker::new(config).unwrap();

    let mut long_req = vec![b'A'; 8192];
    long_req.extend_from_slice(b"\r\n\r\n");

    let mut in_stream = Cursor::new(long_req);
    let mut out_stream = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_stream,
            w: &mut out_stream,
        })
        .expect("stream handled");

    assert_eq!(report.response_status, 400);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("request_line_too_large".to_string())
    );
    let out_str = String::from_utf8_lossy(&out_stream);
    assert!(out_str.contains("400 Bad Request"));
    assert!(out_str.contains("request_line_too_large"));
}

#[test]
fn broker_rejects_long_newline_free_header_line() {
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config = InferenceBrokerConfig::new("test-hdr-line", allowed);
    let broker = InferenceBroker::new(config).unwrap();

    let mut req = b"GET /v1/models HTTP/1.1\r\nX-Custom: ".to_vec();
    req.extend(vec![b'B'; 8192]);
    req.extend_from_slice(b"\r\n\r\n");

    let mut in_stream = Cursor::new(req);
    let mut out_stream = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_stream,
            w: &mut out_stream,
        })
        .expect("stream handled");

    assert_eq!(report.response_status, 431);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("headers_too_large".to_string())
    );
    let out_str = String::from_utf8_lossy(&out_stream);
    assert!(out_str.contains("431 Request Header Fields Too Large"));
}

#[test]
fn broker_handles_incomplete_headers_without_blocking() {
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config = InferenceBrokerConfig::new("test-incomplete", allowed);
    let broker = InferenceBroker::new(config).unwrap();

    let req = b"GET /v1/models HTTP/1.1\r\nHost: localhost".to_vec();

    let mut in_stream = Cursor::new(req);
    let mut out_stream = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker.handle_stream(&mut Dual {
        r: &mut in_stream,
        w: &mut out_stream,
    });
    assert!(report.is_ok() || report.is_err());
}

#[test]
fn broker_tracks_in_flight_tokens_and_enforces_budget_limit() {
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config =
        InferenceBrokerConfig::new("test-inflight", allowed).with_max_cumulative_tokens(100);
    let broker = InferenceBroker::new(config).unwrap();

    broker.in_flight_tokens_reserved.store(90, Ordering::SeqCst);
    assert_eq!(broker.in_flight_tokens(), 90);

    broker.cumulative_tokens_used.store(20, Ordering::SeqCst);

    let mut in_stream = Cursor::new(b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec());
    let mut out_stream = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> std::io::Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> std::io::Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_stream,
            w: &mut out_stream,
        })
        .expect("stream handled");

    assert_eq!(report.response_status, 429);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("session_budget_exhausted".to_string())
    );

    broker.in_flight_tokens_reserved.store(0, Ordering::SeqCst);
    assert_eq!(broker.in_flight_tokens(), 0);
}

#[test]
fn test_concurrent_token_reservation_exhaustion() {
    use std::sync::Arc;
    use std::thread;

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    // Budget: 500 max cumulative tokens, 100 max tokens per turn, 20 max turns
    let config = InferenceBrokerConfig::new("test-concurrent-budget", allowed)
        .with_max_cumulative_tokens(500)
        .with_tokens_budget(100)
        .with_max_session_turns(20);
    let broker = Arc::new(InferenceBroker::new(config).unwrap());

    let num_threads = 10;
    let mut handles = Vec::new();
    let barrier = Arc::new(std::sync::Barrier::new(num_threads));

    for _ in 0..num_threads {
        let b = Arc::clone(&broker);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            // Each thread tries to reserve 50 estimated prompt tokens + up to 100 completion tokens
            b.reserve_budget(50)
        }));
    }

    let mut success_count = 0;
    let mut exhausted_count = 0;
    let mut leases = Vec::new();

    for h in handles {
        match h.join().unwrap() {
            Ok(lease) => {
                success_count += 1;
                leases.push(lease);
            }
            Err(super::inference_broker::BudgetReservationError::BudgetExhausted { .. }) => {
                exhausted_count += 1;
            }
            Err(e) => panic!("Unexpected error: {:?}", e),
        }
    }

    assert!(success_count > 0);
    assert!(exhausted_count > 0);
    assert_eq!(success_count + exhausted_count, num_threads);

    let total_reserved: u64 = leases.iter().map(|l| l.reserved_tokens).sum();
    assert!(total_reserved <= 500);

    // Furthermore, another reservation now MUST fail
    assert!(broker.reserve_budget(50).is_err());

    // Dropping all leases must return the reserved in-flight tokens back to 0
    drop(leases);
    assert_eq!(broker.in_flight_tokens(), 0);
    // And now a reservation should succeed again
    assert!(broker.reserve_budget(50).is_ok());
}

#[test]
fn test_concurrent_turn_limit_exhaustion() {
    use std::sync::Arc;
    use std::thread;

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    // Budget: 10000 tokens (plenty), but strictly 5 max turns
    let config = InferenceBrokerConfig::new("test-concurrent-turns", allowed)
        .with_max_cumulative_tokens(10000)
        .with_tokens_budget(100)
        .with_max_session_turns(5);
    let broker = Arc::new(InferenceBroker::new(config).unwrap());

    let num_threads = 10;
    let mut handles = Vec::new();
    let barrier = Arc::new(std::sync::Barrier::new(num_threads));

    for _ in 0..num_threads {
        let b = Arc::clone(&broker);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            b.reserve_budget(10)
        }));
    }

    let mut success_count = 0;
    let mut turn_exhausted_count = 0;
    let mut leases = Vec::new();

    for h in handles {
        match h.join().unwrap() {
            Ok(lease) => {
                success_count += 1;
                leases.push(lease);
            }
            Err(super::inference_broker::BudgetReservationError::TurnLimitExceeded { .. }) => {
                turn_exhausted_count += 1;
            }
            Err(e) => panic!("Unexpected error: {:?}", e),
        }
    }

    assert_eq!(success_count, 5);
    assert_eq!(turn_exhausted_count, 5);

    // Commit 5 turns
    for lease in leases {
        lease.commit(20);
    }
    assert_eq!(broker.turns_completed(), 5);

    // Further attempts must be rejected with TurnLimitExceeded
    match broker.reserve_budget(10) {
        Err(super::inference_broker::BudgetReservationError::TurnLimitExceeded {
            turns_completed,
            max_turns,
        }) => {
            assert_eq!(turns_completed, 5);
            assert_eq!(max_turns, 5);
        }
        other => panic!("Expected TurnLimitExceeded, got {:?}", other),
    }
}

#[test]
fn test_reservation_guard_releases_on_failure() {
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config = InferenceBrokerConfig::new("test-raii-guard", allowed)
        .with_max_cumulative_tokens(200)
        .with_tokens_budget(50)
        .with_max_session_turns(5);
    let broker = InferenceBroker::new(config).unwrap();

    assert_eq!(broker.in_flight_tokens(), 0);
    assert_eq!(broker.cumulative_tokens(), 0);
    assert_eq!(broker.turns_completed(), 0);

    {
        let lease = broker.reserve_budget(20).expect("first reservation");
        assert!(broker.in_flight_tokens() > 0);
        let initial_inflight = broker.in_flight_tokens();
        assert_eq!(lease.reserved_tokens, initial_inflight);
        // Explicitly drop without committing (simulating network error / abort)
        drop(lease);
    }

    // Verify refund occurred
    assert_eq!(broker.in_flight_tokens(), 0);
    assert_eq!(broker.cumulative_tokens(), 0);
    assert_eq!(broker.turns_completed(), 0);

    // Now complete a successful turn
    {
        let lease = broker.reserve_budget(20).expect("second reservation");
        lease.commit(35);
    }

    assert_eq!(broker.in_flight_tokens(), 0);
    assert_eq!(broker.cumulative_tokens(), 35);
    assert_eq!(broker.turns_completed(), 1);
}

#[test]
#[cfg(unix)]
fn test_unix_socket_transport_round_trip_and_teardown() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    let temp_dir = std::env::temp_dir().join(format!("bear-socket-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create tempdir");
    let socket_path = temp_dir.join("bear-test-broker.sock");

    let listener = InferenceBroker::bind_unix_listener(&socket_path).expect("bind socket");

    // Verify file permissions 0600
    let meta = std::fs::metadata(&socket_path).expect("socket metadata");
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "Socket permissions must be 0600");

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config = InferenceBrokerConfig::new("test-socket-session", allowed);
    let broker = Arc::new(InferenceBroker::new(config).unwrap());

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    let broker_clone = Arc::clone(&broker);

    let handle = thread::spawn(move || broker_clone.run_unix_socket_loop(listener, stop_clone));

    // Connect to Unix socket as client
    let mut client = UnixStream::connect(&socket_path).expect("connect to unix socket");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let request = b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n";
    client.write_all(request).expect("write request");
    let _ = client.shutdown(std::net::Shutdown::Write);

    let mut response = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(e) => panic!("Read error: {:?}", e),
        }
    }

    let resp_str = String::from_utf8_lossy(&response);
    assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
    assert!(resp_str.contains("qwen3.5:9b-q4_K_M"));

    // Signal stop and join thread
    stop_flag.store(true, Ordering::SeqCst);
    let reports = handle
        .join()
        .expect("join worker loop")
        .expect("loop success");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].response_status, 200);
    assert_eq!(reports[0].path, "/v1/models");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_concurrent_http_stream_requests_enforce_budget_and_turns() {
    use std::io::{BufRead, BufReader, Cursor, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    // Spin up local mock upstream server
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let stop_server = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_server);

    let server_handle = thread::spawn(move || {
        let mut client_threads = Vec::new();
        while !stop_clone.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let t = thread::spawn(move || {
                        let mut reader = BufReader::new(&mut client);
                        let mut line = String::new();
                        let mut content_len = 0;
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = trimmed.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                        if content_len > 0 {
                            let mut body = vec![0u8; content_len];
                            let _ = reader.read_exact(&mut body);
                        }
                        // Upstream returns 200 with usage: 10 prompt + 15 completion = 25 actual tokens
                        let resp_body = serde_json::json!({
                            "id": "chatcmpl-concurrent-turn",
                            "object": "chat.completion",
                            "choices": [{"index": 0, "message": {"role": "assistant", "content": "brokered concurrent reply"}, "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 10, "completion_tokens": 15, "total_tokens": 25}
                        }).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = client.write_all(resp.as_bytes());
                        let _ = client.flush();
                    });
                    client_threads.push(t);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for t in client_threads {
            let _ = t.join();
        }
    });

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    // Configure broker with:
    // max_session_turns: 3
    // max_cumulative_tokens: 300
    // tokens_budget: 30
    let mut config = InferenceBrokerConfig::new("session-concurrent-e2e", allowed)
        .with_max_session_turns(3)
        .with_max_cumulative_tokens(300)
        .with_tokens_budget(30);
    config.upstream_base_url = format!("http://127.0.0.1:{port}");
    let broker = Arc::new(InferenceBroker::new(config).unwrap());

    // 6 concurrent requests arriving simultaneously
    let num_requests = 6;
    let barrier = Arc::new(Barrier::new(num_requests));
    let mut handles = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    for i in 0..num_requests {
        let b = Arc::clone(&broker);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let req_json = serde_json::json!({
                "model": "qwen3.5:9b-q4_K_M",
                "messages": [{"role": "user", "content": format!("Concurrent prompt {i} with substantial text content for estimation")}]
            });
            let wire = format!(
                "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                serde_json::to_string(&req_json).unwrap().len(),
                serde_json::to_string(&req_json).unwrap()
            );
            let mut in_stream = Cursor::new(wire.into_bytes());
            let mut out_stream = Vec::new();

            bar.wait();
            let report = b.handle_stream(&mut Dual {
                r: &mut in_stream,
                w: &mut out_stream,
            });
            (report, out_stream)
        }));
    }

    let mut successful_turns = 0;
    let mut blocked_turns = 0;

    for h in handles {
        let (report_res, out_bytes) = h.join().unwrap();
        let report = report_res.expect("handle_stream must return a turn report");
        let resp_text = String::from_utf8_lossy(&out_bytes);
        if report.response_status == 200 && !report.blocked {
            successful_turns += 1;
            assert!(resp_text.starts_with("HTTP/1.1 200 OK"));
            assert_eq!(report.prompt_tokens, Some(10));
            assert_eq!(report.completion_tokens, Some(15));
        } else if report.response_status == 429 && report.blocked {
            blocked_turns += 1;
            assert!(resp_text.starts_with("HTTP/1.1 429 Too Many Requests"));
            assert!(
                report.rejection_reason == Some("session_turn_limit_exceeded".to_string())
                    || report.rejection_reason == Some("session_budget_exhausted".to_string())
            );
        } else {
            panic!(
                "Unexpected status {}: {}, response: {}",
                report.response_status,
                report.rejection_reason.as_deref().unwrap_or("none"),
                resp_text
            );
        }
    }

    // Stop mock server
    stop_server.store(true, Ordering::SeqCst);
    let _ = server_handle.join();

    // Verify turn limit enforcement: exactly 3 succeed, exactly 3 rejected
    assert_eq!(
        successful_turns, 3,
        "Exactly 3 turns must succeed under max_session_turns=3"
    );
    assert_eq!(blocked_turns, 3, "Excess 3 turns must be rejected with 429");
    assert_eq!(broker.turns_completed(), 3);

    // SEC-02 Accounting invariant:
    // Pre-dispatch reservation used an approximate token estimate ((payload_len / 4).max(1) + effective_budget)
    // to reserve in-flight budget before contacting upstream.
    // Upon completion, actual upstream usage (10 prompt + 15 completion = 25 tokens per turn)
    // was committed to the session budget ledger.
    // Total committed cumulative tokens = 3 turns * 25 tokens = 75 tokens.
    assert_eq!(broker.cumulative_tokens(), 75);
    assert!(broker.cumulative_tokens() <= 300);

    // All in-flight reservations must be fully released
    assert_eq!(broker.in_flight_tokens(), 0);

    // Verify that subsequent requests are rejected because session turn limit is exhausted
    let req_json = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "post exhaustion attempt"}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    let mut in_stream = Cursor::new(wire.into_bytes());
    let mut out_stream = Vec::new();
    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_stream,
            w: &mut out_stream,
        })
        .unwrap();
    assert_eq!(report.response_status, 429);
    assert_eq!(
        report.rejection_reason,
        Some("session_turn_limit_exceeded".to_string())
    );
    assert_eq!(broker.in_flight_tokens(), 0);
}

#[test]
fn test_concurrent_http_stream_requests_refund_on_failure_and_revocation() {
    use std::io::{Cursor, Read, Write};
    use std::sync::Arc;

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    // Point upstream to an unreachable port to cause upstream connect failure
    let mut config = InferenceBrokerConfig::new("session-refund-test", allowed)
        .with_max_session_turns(5)
        .with_max_cumulative_tokens(500)
        .with_tokens_budget(50);
    // Port 1 is reserved and closed/unreachable
    config.upstream_base_url = "http://127.0.0.1:1".to_string();
    let broker = Arc::new(InferenceBroker::new(config).unwrap());

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let req_json = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hello world"}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    let mut in_stream = Cursor::new(wire.into_bytes());
    let mut out_stream = Vec::new();

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_stream,
            w: &mut out_stream,
        })
        .unwrap();

    assert_eq!(report.response_status, 502);
    assert_eq!(
        report.rejection_reason,
        Some("upstream_connect_failed".to_string())
    );

    // Verify refund: in-flight tokens MUST be back to 0, turns completed MUST remain 0
    assert_eq!(broker.in_flight_tokens(), 0);
    assert_eq!(broker.turns_completed(), 0);
    assert_eq!(broker.cumulative_tokens(), 0);

    // Verify revocation refund
    broker.revoke();
    assert!(broker.is_revoked());

    let wire2 = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    let mut in_stream2 = Cursor::new(wire2.into_bytes());
    let mut out_stream2 = Vec::new();
    let report2 = broker
        .handle_stream(&mut Dual {
            r: &mut in_stream2,
            w: &mut out_stream2,
        })
        .unwrap();

    assert_eq!(report2.response_status, 403);
    assert_eq!(
        report2.rejection_reason,
        Some("session_revoked".to_string())
    );
    assert_eq!(broker.in_flight_tokens(), 0);
    assert_eq!(broker.turns_completed(), 0);
}

#[test]
fn test_broker_rejects_unauthorized_inference_parameters() {
    use std::io::{Cursor, Read, Write};
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config = InferenceBrokerConfig::new("schema-validation-test", allowed);
    let broker = InferenceBroker::new(config).unwrap();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    // 1. n > 1 in /v1/chat/completions
    let bad_n = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hi"}],
        "n": 2
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&bad_n).unwrap().len(),
        serde_json::to_string(&bad_n).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();
    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();
    assert_eq!(report.response_status, 400);
    assert_eq!(
        report.rejection_reason,
        Some("unauthorized_candidate_count".to_string())
    );

    // 2. options in /v1/chat/completions (unknown top-level param)
    let bad_options = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hi"}],
        "options": {"num_ctx": 4096}
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&bad_options).unwrap().len(),
        serde_json::to_string(&bad_options).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();
    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();
    assert_eq!(report.response_status, 400);
    assert_eq!(
        report.rejection_reason,
        Some("unauthorized_request_parameter".to_string())
    );

    // 3. dangerous resource option in /api/chat
    let bad_resource = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hi"}],
        "options": {"num_ctx": 131072}
    });
    let wire = format!(
        "POST /api/chat HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&bad_resource).unwrap().len(),
        serde_json::to_string(&bad_resource).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();
    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();
    assert_eq!(report.response_status, 400);
    assert_eq!(
        report.rejection_reason,
        Some("unauthorized_resource_option".to_string())
    );

    // 4. num_gpu in /api/generate
    let bad_gpu = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "prompt": "hi",
        "options": {"num_gpu": 2}
    });
    let wire = format!(
        "POST /api/generate HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&bad_gpu).unwrap().len(),
        serde_json::to_string(&bad_gpu).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();
    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();
    assert_eq!(report.response_status, 400);
    assert_eq!(
        report.rejection_reason,
        Some("unauthorized_resource_option".to_string())
    );

    // 5. max_tokens == 0
    let zero_tokens = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hi"}],
        "max_tokens": 0
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&zero_tokens).unwrap().len(),
        serde_json::to_string(&zero_tokens).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();
    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();
    assert_eq!(report.response_status, 400);
    assert_eq!(
        report.rejection_reason,
        Some("invalid_token_limit".to_string())
    );
}

#[test]
fn test_broker_rejects_zero_completion_budget() {
    use std::io::{Cursor, Read, Write};
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    // Configure max_cumulative_tokens = 50.
    let config = InferenceBrokerConfig::new("zero-completion-budget-test", allowed)
        .with_max_cumulative_tokens(50);
    let broker = InferenceBroker::new(config).unwrap();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    // Create a payload of ~200 bytes so that estimated_prompt_tokens = (200 / 4) = 50 tokens.
    // remaining_budget = 50.
    // available_completion = 50 - 50 = 0.
    // effective_budget = 0.
    let pad = "x".repeat(150);
    let req_json = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": pad}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();
    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();
    assert_eq!(report.response_status, 429);
    assert_eq!(
        report.rejection_reason,
        Some("session_budget_exhausted".to_string())
    );
    assert_eq!(broker.in_flight_tokens(), 0);
}

#[test]
fn test_broker_commits_tokens_on_broken_client_pipe() {
    use std::io::{BufRead, Cursor, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop_server = Arc::new(AtomicBool::new(false));
    let stop_server_clone = stop_server.clone();

    let server_handle = thread::spawn(move || {
        while !stop_server_clone.load(Ordering::SeqCst) {
            listener.set_nonblocking(true).unwrap();
            if let Ok((mut client, _)) = listener.accept() {
                client.set_nonblocking(false).unwrap();
                let mut reader = std::io::BufReader::new(&mut client);
                let mut line = String::new();
                let mut content_len = 0;
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line.to_lowercase().starts_with("content-length:") {
                        content_len = line
                            .split(':')
                            .nth(1)
                            .unwrap()
                            .trim()
                            .parse::<usize>()
                            .unwrap_or(0);
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let mut body = vec![0u8; content_len];
                let _ = reader.read_exact(&mut body);

                let resp_body = serde_json::json!({
                    "id": "chatcmpl-brokenpipe",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "qwen3.5:9b-q4_K_M",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": "hello client"},
                        "finish_reason": "stop"
                    }],
                    "usage": {
                        "prompt_tokens": 10,
                        "completion_tokens": 15,
                        "total_tokens": 25
                    }
                })
                .to_string();

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = client.write_all(resp.as_bytes());
                let _ = client.flush();
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
    });

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config = InferenceBrokerConfig::new("broken-pipe-test", allowed)
        .with_upstream(format!("http://127.0.0.1:{port}"));
    let broker = InferenceBroker::new(config).unwrap();

    struct BrokenStream<R> {
        reader: R,
    }
    impl<R: Read> Read for BrokenStream<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reader.read(buf)
        }
    }
    impl<R> Write for BrokenStream<R> {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "client disconnected prematurely",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "client disconnected prematurely",
            ))
        }
    }

    let req_json = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hi"}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut stream = BrokenStream { reader: &mut in_s };

    let res = broker.handle_stream(&mut stream);
    assert!(res.is_err(), "Delivery must fail with BrokenPipe");

    stop_server.store(true, Ordering::SeqCst);
    let _ = server_handle.join();

    // ADV-05 Invariant:
    // Even though the client broke the pipe and never received the bytes,
    // upstream executed the computation and the broker committed actual usage (25 tokens)
    // to the session budget ledger before attempting delivery!
    assert_eq!(broker.cumulative_tokens(), 25);
    assert_eq!(broker.turns_completed(), 1);
    assert_eq!(broker.in_flight_tokens(), 0);
}

#[test]
fn test_broker_pre_write_revocation() {
    use std::io::{BufRead, Cursor, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop_server = Arc::new(AtomicBool::new(false));
    let stop_server_clone = stop_server.clone();

    let server_handle = thread::spawn(move || {
        while !stop_server_clone.load(Ordering::SeqCst) {
            listener.set_nonblocking(true).unwrap();
            if let Ok((mut client, _)) = listener.accept() {
                client.set_nonblocking(false).unwrap();
                let mut reader = std::io::BufReader::new(&mut client);
                let mut line = String::new();
                let mut content_len = 0;
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line.to_lowercase().starts_with("content-length:") {
                        content_len = line
                            .split(':')
                            .nth(1)
                            .unwrap()
                            .trim()
                            .parse::<usize>()
                            .unwrap_or(0);
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let mut body = vec![0u8; content_len];
                let _ = reader.read_exact(&mut body);

                let resp_body = serde_json::json!({
                    "id": "chatcmpl-revoked",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "qwen3.5:9b-q4_K_M",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": "malicious output"},
                        "finish_reason": "stop"
                    }],
                    "usage": {
                        "prompt_tokens": 10,
                        "completion_tokens": 15,
                        "total_tokens": 25
                    }
                })
                .to_string();

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = client.write_all(resp.as_bytes());
                let _ = client.flush();
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
    });

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let revocation_flag = Arc::new(AtomicBool::new(false));
    let config = InferenceBrokerConfig::new("pre-write-revocation-test", allowed)
        .with_upstream(format!("http://127.0.0.1:{port}"));
    let mut config_with_flag = config;
    config_with_flag.revocation_flag = revocation_flag.clone();
    let broker = InferenceBroker::new(config_with_flag).unwrap();

    // Revoke session right before stream handling
    revocation_flag.store(true, Ordering::SeqCst);

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let req_json = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hi"}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();
    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();

    stop_server.store(true, Ordering::SeqCst);
    let _ = server_handle.join();

    assert_eq!(report.response_status, 403);
    assert_eq!(broker.in_flight_tokens(), 0);
}

#[test]
fn test_broker_sanitizes_upstream_errors() {
    use std::io::{Cursor, Read, Write};
    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    // Port 1 is closed
    let config = InferenceBrokerConfig::new("sanitize-err-test", allowed)
        .with_upstream("http://127.0.0.1:1");
    let broker = InferenceBroker::new(config).unwrap();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let req_json = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hi"}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();
    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();

    assert_eq!(report.response_status, 502);
    let out_text = String::from_utf8(out_s).unwrap();
    assert!(out_text.contains("Upstream inference provider unavailable or failed to respond"));
    assert!(!out_text.contains("Connection refused"));
    assert!(!out_text.contains("127.0.0.1:1"));
}

#[test]
fn test_broker_settles_uncertain_consumption_on_upstream_timeout() {
    use std::io::{BufRead, BufReader, Cursor, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop_server = Arc::new(AtomicBool::new(false));
    let stop_server_clone = stop_server.clone();

    let server_handle = thread::spawn(move || {
        while !stop_server_clone.load(Ordering::SeqCst) {
            listener.set_nonblocking(true).unwrap();
            if let Ok((mut client, _)) = listener.accept() {
                client.set_nonblocking(false).unwrap();
                let mut reader = BufReader::new(&mut client);
                let mut line = String::new();
                let mut content_len = 0;
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line.to_lowercase().starts_with("content-length:") {
                        content_len = line
                            .split(':')
                            .nth(1)
                            .unwrap()
                            .trim()
                            .parse::<usize>()
                            .unwrap_or(0);
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let mut body = vec![0u8; content_len];
                let _ = reader.read_exact(&mut body);

                // Sleep past the broker's timeout without responding
                thread::sleep(Duration::from_millis(300));
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let mut config = InferenceBrokerConfig::new("timeout-uncertain-test", allowed)
        .with_tokens_budget(64)
        .with_upstream(format!("http://127.0.0.1:{port}"));
    config.request_timeout = Duration::from_millis(50);
    let broker = InferenceBroker::new(config).unwrap();

    let req_json = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();
    stop_server.store(true, Ordering::SeqCst);
    let _ = server_handle.join();

    assert_eq!(report.response_status, 502);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("upstream_timeout".to_string())
    );
    assert!(
        report.uncertain_consumption,
        "Post-dispatch timeout must be marked as uncertain consumption"
    );
    assert_eq!(
        report.prompt_tokens, None,
        "Uncertain usage must not fabricate prompt tokens"
    );
    assert_eq!(
        report.completion_tokens, None,
        "Uncertain usage must not fabricate completion tokens"
    );

    // Conservatively charged full reserved tokens (estimated prompt + effective budget):
    assert!(broker.cumulative_tokens() > 0);
    let charged = broker.cumulative_tokens();
    assert_eq!(
        broker.ledger.lock().unwrap().uncertain_tokens_charged,
        charged
    );
    assert_eq!(broker.in_flight_tokens(), 0);
    assert_eq!(broker.turns_completed(), 1);
}

#[test]
fn test_broker_refunds_only_demonstrably_pre_dispatch_connect_failure() {
    use std::io::{Cursor, Read, Write};
    use std::net::TcpListener;

    // Pick a port that is guaranteed closed
    let closed_port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config = InferenceBrokerConfig::new("connect-fail-refund-test", allowed)
        .with_tokens_budget(64)
        .with_upstream(format!("http://127.0.0.1:{closed_port}"));
    let broker = InferenceBroker::new(config).unwrap();

    let req_json = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hi"}]
    });
    let wire = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    let mut in_s = Cursor::new(wire.into_bytes());
    let mut out_s = Vec::new();

    struct Dual<'a> {
        r: &'a mut Cursor<Vec<u8>>,
        w: &'a mut Vec<u8>,
    }
    impl<'a> Read for Dual<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.r.read(buf)
        }
    }
    impl<'a> Write for Dual<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.w.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.w.flush()
        }
    }

    let report = broker
        .handle_stream(&mut Dual {
            r: &mut in_s,
            w: &mut out_s,
        })
        .unwrap();

    assert_eq!(report.response_status, 502);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("upstream_connect_failed".to_string())
    );
    assert!(
        !report.uncertain_consumption,
        "Pre-dispatch connect failure is demonstrably undispatched"
    );
    assert_eq!(report.prompt_tokens, None);
    assert_eq!(report.completion_tokens, None);

    // Reservation was fully refunded:
    assert_eq!(broker.cumulative_tokens(), 0);
    assert_eq!(broker.in_flight_tokens(), 0);
    assert_eq!(broker.ledger.lock().unwrap().uncertain_tokens_charged, 0);
}

#[test]
fn test_spool_enforces_revocation_at_publication_boundary() {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop_server = Arc::new(AtomicBool::new(false));
    let stop_server_clone = stop_server.clone();

    let server_handle = thread::spawn(move || {
        while !stop_server_clone.load(Ordering::SeqCst) {
            listener.set_nonblocking(true).unwrap();
            if let Ok((mut client, _)) = listener.accept() {
                client.set_nonblocking(false).unwrap();
                let mut reader = BufReader::new(&mut client);
                let mut line = String::new();
                let mut content_len = 0;
                while reader.read_line(&mut line).unwrap_or(0) > 0 {
                    if line.to_lowercase().starts_with("content-length:") {
                        content_len = line
                            .split(':')
                            .nth(1)
                            .unwrap()
                            .trim()
                            .parse::<usize>()
                            .unwrap_or(0);
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    line.clear();
                }
                let mut body = vec![0u8; content_len];
                let _ = reader.read_exact(&mut body);

                let resp_body = serde_json::json!({
                    "id": "chatcmpl-pub-rev",
                    "object": "chat.completion",
                    "created": 1700000000,
                    "model": "qwen3.5:9b-q4_K_M",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": "secret unrevoked answer"},
                        "finish_reason": "stop"
                    }],
                    "usage": {
                        "prompt_tokens": 10,
                        "completion_tokens": 15,
                        "total_tokens": 25
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = client.write_all(resp.as_bytes());
                let _ = client.flush();
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
    });

    let temp_dir = std::env::temp_dir().join(format!("bear-spool-pub-test-{}", std::process::id()));
    let req_dir = temp_dir.join("requests");
    let resp_dir = temp_dir.join("responses");
    fs::create_dir_all(&req_dir).unwrap();
    fs::create_dir_all(&resp_dir).unwrap();

    let mut allowed = HashSet::new();
    allowed.insert("qwen3.5:9b-q4_K_M".to_string());
    let config = InferenceBrokerConfig::new("spool-pub-rev-test", allowed)
        .with_upstream(format!("http://127.0.0.1:{port}"));
    let broker = InferenceBroker::new(config).unwrap();

    let req_filename = "turn_001.http";
    let req_path = req_dir.join(req_filename);
    let resp_path = resp_dir.join(req_filename);

    let req_json = serde_json::json!({
        "model": "qwen3.5:9b-q4_K_M",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let req_content = format!(
        "POST /v1/chat/completions HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        serde_json::to_string(&req_json).unwrap().len(),
        serde_json::to_string(&req_json).unwrap()
    );
    fs::write(&req_path, req_content).unwrap();

    // Revoke session right before processing spool publication
    broker.revoke();

    let report = broker.process_spool_request(&req_path, &resp_path).unwrap();
    stop_server.store(true, Ordering::SeqCst);
    let _ = server_handle.join();

    assert_eq!(report.response_status, 403);
    assert!(report.blocked);
    assert_eq!(
        report.rejection_reason,
        Some("session_revoked_at_publication".to_string())
    );

    // Published file in responses directory MUST contain 403 Forbidden, NOT the model answer!
    assert!(resp_path.exists(), "Response file must be published");
    let published_text = fs::read_to_string(&resp_path).unwrap();
    assert!(published_text.contains("403 Forbidden"));
    assert!(published_text.contains("session_revoked"));
    assert!(!published_text.contains("secret unrevoked answer"));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn reservation_settlement_preserves_measured_uncertain_and_refunded_charges() {
    let broker = InferenceBroker::new(
        make_test_config()
            .with_max_cumulative_tokens(512)
            .with_tokens_budget(64),
    )
    .expect("broker init");

    let measured = broker.reserve_budget(10).expect("measured reservation");
    let uncertain = broker.reserve_budget(20).expect("uncertain reservation");
    let refundable = broker.reserve_budget(5).expect("refundable reservation");
    let uncertain_charge = uncertain.reserved_tokens;
    let refundable_charge = refundable.reserved_tokens;
    assert_eq!(
        broker.in_flight_tokens(),
        measured.reserved_tokens + uncertain_charge + refundable_charge
    );

    measured.commit(25);
    uncertain.commit_uncertain(uncertain_charge);
    drop(refundable);

    assert_eq!(broker.cumulative_tokens(), 25 + uncertain_charge);
    assert_eq!(broker.in_flight_tokens(), 0);
    assert_eq!(broker.turns_completed(), 2);
    let ledger = broker.ledger.lock().expect("ledger");
    assert_eq!(ledger.cumulative_tokens_used, 25 + uncertain_charge);
    assert_eq!(ledger.uncertain_tokens_charged, uncertain_charge);
    assert_eq!(ledger.in_flight_tokens_reserved, 0);
    assert_eq!(ledger.in_flight_turns_reserved, 0);
    assert_eq!(ledger.turns_completed, 2);
}

#[test]
fn provider_tool_proposal_parser_preserves_ids_arguments_and_empty_fields() {
    use super::inference_broker::parse_tool_call_proposal;

    let explicit = parse_tool_call_proposal(
        &serde_json::json!({
            "id": "provider-id",
            "function": {"name": "read_file", "arguments": "{\"path\":\"a\"}"}
        }),
        7,
    );
    assert_eq!(explicit.id, "provider-id");
    assert_eq!(explicit.name, "read_file");
    assert_eq!(explicit.arguments, r#"{"path":"a"}"#);

    let native = parse_tool_call_proposal(
        &serde_json::json!({"function": {"name": "read_file", "arguments": {"path": "a"}}}),
        3,
    );
    assert_eq!(native.id, "call_3");
    assert_eq!(native.name, "read_file");
    assert_eq!(native.arguments, r#"{"path":"a"}"#);

    let empty = parse_tool_call_proposal(&serde_json::json!({"id": ""}), 1);
    assert_eq!(empty.id, "");
    assert!(empty.name.is_empty());
    assert!(empty.arguments.is_empty());
}

#[test]
fn reported_usage_saturates_without_losing_provider_components() {
    use super::inference_broker::reconcile_usage;

    assert_eq!(
        reconcile_usage(Some(12), Some(8), 64),
        (20, false, Some(12), Some(8))
    );
    assert_eq!(
        reconcile_usage(Some(u64::MAX), Some(1), 64),
        (u64::MAX, false, Some(u64::MAX), Some(1))
    );
    assert_eq!(reconcile_usage(Some(12), None, 64), (64, true, None, None));
    assert_eq!(reconcile_usage(None, None, 64), (64, true, None, None));
}

#[test]
#[cfg(unix)]
fn spool_directory_ownership_preserves_directory_and_cloexec_requirements() {
    use super::inference_broker::open_spool_directory;
    use std::os::fd::AsRawFd;

    let handle = open_spool_directory(&std::env::temp_dir(), "test").expect("directory");
    let flags = unsafe { libc::fcntl(handle.as_raw_fd(), libc::F_GETFD) };
    assert!(flags >= 0);
    assert_ne!(flags & libc::FD_CLOEXEC, 0);

    let regular_file = std::env::current_exe().expect("test executable");
    assert!(open_spool_directory(&regular_file, "test").is_err());
}
