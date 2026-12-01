use super::worker_result::{
    MAX_RESULT_SUMMARY_BYTES, MAX_WORKER_RESULT_BYTES, WORKER_RESULT_DIRECTORY,
    WORKER_RESULT_FILENAME, WORKER_RESULT_SCHEMA_VERSION, WorkerCheckStatus, WorkerResultCheck,
    WorkerResultError, WorkerResultOutcome, WorkerResultProposal, decode_worker_result,
    read_worker_result, worker_result_path,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_RESULT_TEST: AtomicU64 = AtomicU64::new(1);

struct ResultTestDirectory {
    root: PathBuf,
}

impl ResultTestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_RESULT_TEST.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "bear-worker-result-test-{}-{}-{label}",
            std::process::id(),
            sequence
        ));
        fs::create_dir_all(root.join(WORKER_RESULT_DIRECTORY)).unwrap();
        Self { root }
    }

    fn write(&self, bytes: &[u8]) {
        fs::write(worker_result_path(&self.root), bytes).unwrap();
    }
}

impl Drop for ResultTestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn proposal() -> WorkerResultProposal {
    WorkerResultProposal {
        schema_version: WORKER_RESULT_SCHEMA_VERSION,
        outcome: WorkerResultOutcome::Completed,
        summary: "Implemented bounded result reporting.".to_string(),
        changed_paths: vec!["src/runtime/example.rs".to_string()],
        checks: vec![WorkerResultCheck {
            name: "cargo test --locked worker_result".to_string(),
            status: WorkerCheckStatus::Passed,
            detail: Some("focused result contract tests passed".to_string()),
        }],
    }
}

#[test]
fn worker_result_round_trips_bounded_typed_proposal() {
    let proposal = proposal();
    let bytes = proposal.to_json_bytes().unwrap();
    assert!(bytes.len() <= MAX_WORKER_RESULT_BYTES);
    assert_eq!(decode_worker_result(&bytes).unwrap(), proposal);
}

#[test]
fn worker_result_enforces_size_bounds() {
    let mut oversized = proposal();
    oversized.summary = "x".repeat(MAX_RESULT_SUMMARY_BYTES + 1);
    assert_eq!(
        oversized.to_json_bytes().unwrap_err(),
        WorkerResultError::InvalidProposal
    );

    assert_eq!(
        decode_worker_result(&vec![b'x'; MAX_WORKER_RESULT_BYTES + 1]).unwrap_err(),
        WorkerResultError::ResultTooLarge
    );
}

#[test]
fn worker_result_rejects_unknown_authority_and_grant_fields() {
    let mut value = serde_json::to_value(proposal()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("authority".to_string(), serde_json::json!("root"));
    assert_eq!(
        decode_worker_result(&serde_json::to_vec(&value).unwrap()).unwrap_err(),
        WorkerResultError::InvalidJson
    );

    let mut value = serde_json::to_value(proposal()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("grant_uid".to_string(), serde_json::json!("grant-forged"));
    assert_eq!(
        decode_worker_result(&serde_json::to_vec(&value).unwrap()).unwrap_err(),
        WorkerResultError::InvalidJson
    );
}

#[test]
fn worker_result_rejects_invalid_utf8_control_characters_and_path_escape() {
    assert_eq!(
        decode_worker_result(&[0xff, 0xfe]).unwrap_err(),
        WorkerResultError::InvalidUtf8
    );

    let mut controlled = proposal();
    controlled.summary = "bad\u{1b}summary".to_string();
    assert_eq!(
        controlled.to_json_bytes().unwrap_err(),
        WorkerResultError::InvalidProposal
    );

    let mut escaped = proposal();
    escaped.changed_paths = vec!["../host".to_string()];
    assert_eq!(
        escaped.to_json_bytes().unwrap_err(),
        WorkerResultError::InvalidProposal
    );
}

#[test]
fn worker_result_rejects_absolute_nested_traversal_and_reserved_paths() {
    for changed_path in [
        "/etc/passwd",
        "src/../../host",
        "./src/runtime/example.rs",
        ".git/config",
        ".bear-runtime/control",
        ".bear-result/result.json",
        ".bear-context.json",
    ] {
        let mut escaped = proposal();
        escaped.changed_paths = vec![changed_path.to_string()];
        assert_eq!(
            escaped.to_json_bytes().unwrap_err(),
            WorkerResultError::InvalidProposal,
            "path must remain a capsule-local proposal only: {changed_path}"
        );
    }
}

#[test]
fn worker_result_reports_missing_and_corrupted_result() {
    let temp = ResultTestDirectory::new("missing-corrupt");
    assert_eq!(
        read_worker_result(&temp.root).unwrap_err(),
        WorkerResultError::MissingResult
    );

    temp.write(br#"{"schema_version":1,"outcome":"completed""#);
    assert_eq!(
        read_worker_result(&temp.root).unwrap_err(),
        WorkerResultError::InvalidJson
    );
}

#[cfg(unix)]
#[test]
fn worker_result_rejects_symlinked_output_root_and_result_file() {
    use std::os::unix::fs::symlink;

    let outside = ResultTestDirectory::new("outside");
    outside.write(&proposal().to_json_bytes().unwrap());

    let root = std::env::temp_dir().join(format!(
        "bear-worker-result-symlink-{}-{}",
        std::process::id(),
        NEXT_RESULT_TEST.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&root).unwrap();
    symlink(
        outside.root.join(WORKER_RESULT_DIRECTORY),
        root.join(WORKER_RESULT_DIRECTORY),
    )
    .unwrap();
    assert_eq!(
        read_worker_result(&root).unwrap_err(),
        WorkerResultError::OutputRootInvalid
    );
    fs::remove_dir_all(&root).unwrap();

    let local = ResultTestDirectory::new("result-link");
    symlink(
        worker_result_path(&outside.root),
        local
            .root
            .join(WORKER_RESULT_DIRECTORY)
            .join(WORKER_RESULT_FILENAME),
    )
    .unwrap();
    assert_eq!(
        read_worker_result(&local.root).unwrap_err(),
        WorkerResultError::ResultPathInvalid
    );
}

#[test]
fn worker_result_content_is_data_and_is_never_executed() {
    let temp = ResultTestDirectory::new("never-executed");
    let marker = temp.root.join("must-not-exist");
    let mut proposal = proposal();
    proposal.summary = format!("$(touch {})", marker.display());
    temp.write(&proposal.to_json_bytes().unwrap());

    let decoded = read_worker_result(&temp.root).unwrap();
    assert_eq!(decoded.summary, proposal.summary);
    assert!(!marker.exists());
}
