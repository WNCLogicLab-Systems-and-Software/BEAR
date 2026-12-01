use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEST: AtomicU64 = AtomicU64::new(1);

struct TestTree {
    root: PathBuf,
}

impl TestTree {
    fn new(label: &str) -> Self {
        let sequence = NEXT_TEST.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "bear-landlock-test-{}-{sequence}-{label}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }
}

impl Drop for TestTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn capsule_init() -> &'static str {
    env!("CARGO_BIN_EXE_bear-capsule-init")
}

fn run_self_test(workspace: &Path, denied: &Path, marker: Option<&Path>) -> std::process::Output {
    let mut command = Command::new(capsule_init());
    command
        .arg("--self-test-landlock")
        .arg(workspace)
        .arg(denied)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(marker) = marker {
        command.arg(marker);
    }
    command.output().unwrap()
}

#[test]
fn landlock_allows_workspace_rw_denies_sibling_read_write_and_descendants() {
    let tree = TestTree::new("enforcement");
    let workspace = tree.root.join("workspace");
    let sibling = tree.root.join("host-secret.txt");
    fs::create_dir(&workspace).unwrap();
    fs::write(workspace.join("allowed.txt"), "allowed\n").unwrap();
    fs::write(&sibling, "secret\n").unwrap();

    let output = run_self_test(&workspace, &sibling, None);
    assert!(
        output.status.success(),
        "self-test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(
        fs::read_to_string(workspace.join("worker-write.txt")).unwrap(),
        "allowed"
    );
    assert_eq!(fs::read_to_string(&sibling).unwrap(), "secret\n");
}

#[test]
fn landlock_setup_failure_occurs_before_worker_launch_marker() {
    let tree = TestTree::new("fail-before-launch");
    let missing_workspace = tree.root.join("missing-workspace");
    let denied = tree.root.join("host-secret.txt");
    let marker = tree.root.join("worker-launched");
    fs::write(&denied, "secret\n").unwrap();

    let output = run_self_test(&missing_workspace, &denied, Some(&marker));
    assert!(!output.status.success());
    assert!(!marker.exists());
    assert!(String::from_utf8_lossy(&output.stderr).contains("landlock_apply_failed"));
}
