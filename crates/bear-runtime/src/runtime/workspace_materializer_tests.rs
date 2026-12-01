use crate::runtime::containment::{CapsuleUid, ContainmentError};
use crate::runtime::worker_context_bundle::{WORKER_CONTEXT_TARGET, WorkerContextBundle};
use crate::runtime::worker_result::{
    WORKER_RESULT_DIRECTORY, WORKER_RESULT_SCHEMA_VERSION, WorkerResultOutcome,
    WorkerResultProposal, worker_result_path,
};
use crate::runtime::workspace_materializer::{
    GitWorkspaceMaterializer, MaterializedWorkspace, WorkspaceMaterializer, WorkspaceSource,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEST_DIRECTORY: AtomicU64 = AtomicU64::new(1);
const GIT: &str = "/usr/bin/git";

struct TestDirectory {
    root: PathBuf,
}

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_TEST_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "bear-workspace-test-{}-{}-{label}",
            std::process::id(),
            sequence
        ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_git(repo: Option<&Path>, args: &[&str]) -> String {
    let mut command = Command::new(GIT);
    if let Some(repo) = repo {
        command.arg("-C").arg(repo);
    }
    let output = command
        .args(args)
        .env_clear()
        .env("HOME", "/nonexistent")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "git failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

fn create_source_repository(root: &Path) -> (PathBuf, String) {
    let repo = root.join("source");
    fs::create_dir(&repo).unwrap();
    run_git(Some(&repo), &["init"]);
    fs::write(repo.join("tracked.txt"), "original\n").unwrap();
    run_git(Some(&repo), &["add", "--", "tracked.txt"]);
    run_git(
        Some(&repo),
        &[
            "-c",
            "user.name=BEAR Test",
            "-c",
            "user.email=bear-test@example.invalid",
            "commit",
            "-m",
            "initial",
        ],
    );
    let revision = run_git(Some(&repo), &["rev-parse", "HEAD"]);
    assert_eq!(revision.len(), 40);
    (fs::canonicalize(repo).unwrap(), revision)
}

fn materializer(root: &Path) -> GitWorkspaceMaterializer {
    GitWorkspaceMaterializer::new(root.join("workspaces"))
}

fn source(repo: &Path, revision: &str) -> WorkspaceSource {
    WorkspaceSource {
        source_id: "repo:workbenchos-test".to_string(),
        approved_root: repo.to_path_buf(),
        revision: revision.to_string(),
    }
}

#[test]
fn workspace_materializer_copies_exact_revision_into_private_root() {
    let temp = TestDirectory::new("exact-revision");
    let (repo, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);

    let workspace = materializer
        .materialize(
            &CapsuleUid::new("capsule-task4-a").unwrap(),
            &source(&repo, &revision),
        )
        .unwrap();

    assert!(workspace.root.starts_with(temp.root.join("workspaces")));
    assert_eq!(
        fs::read_to_string(workspace.root.join("tracked.txt")).unwrap(),
        "original\n"
    );
    assert_eq!(
        run_git(Some(&workspace.root), &["rev-parse", "HEAD"]),
        revision
    );

    fs::write(repo.join("tracked.txt"), "second\n").unwrap();
    run_git(Some(&repo), &["add", "--", "tracked.txt"]);
    run_git(
        Some(&repo),
        &[
            "-c",
            "user.name=BEAR Test",
            "-c",
            "user.email=bear-test@example.invalid",
            "commit",
            "-m",
            "second",
        ],
    );

    assert_eq!(
        fs::read_to_string(workspace.root.join("tracked.txt")).unwrap(),
        "original\n"
    );

    materializer.destroy(&workspace).unwrap();
    assert!(!workspace.root.exists());
}

#[test]
fn workspace_materializer_rejects_relative_parent_and_symlink_sources() {
    let temp = TestDirectory::new("source-rejections");
    let (repo, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);
    let capsule = CapsuleUid::new("capsule-task4-b").unwrap();

    let mut relative = source(&repo, &revision);
    relative.approved_root = PathBuf::from("../source");
    assert_eq!(
        materializer.materialize(&capsule, &relative).unwrap_err(),
        ContainmentError::WorkspaceSourceInvalid
    );

    let mut parent = source(&repo, &revision);
    parent.approved_root = repo.join("..").join("source");
    assert_eq!(
        materializer.materialize(&capsule, &parent).unwrap_err(),
        ContainmentError::WorkspaceSourceInvalid
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link = temp.root.join("source-link");
        symlink(&repo, &link).unwrap();
        let mut linked = source(&repo, &revision);
        linked.approved_root = link;
        assert_eq!(
            materializer.materialize(&capsule, &linked).unwrap_err(),
            ContainmentError::WorkspaceSourceInvalid
        );
    }
}

#[test]
fn workspace_materializer_requires_full_exact_commit_id() {
    let temp = TestDirectory::new("revision");
    let (repo, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);
    let capsule = CapsuleUid::new("capsule-task4-c").unwrap();

    for invalid in ["HEAD", &revision[..12], "not-a-commit"] {
        let mut candidate = source(&repo, &revision);
        candidate.revision = invalid.to_string();
        assert_eq!(
            materializer.materialize(&capsule, &candidate).unwrap_err(),
            ContainmentError::WorkspaceSourceInvalid
        );
    }
}

#[test]
fn workspace_mutations_and_git_metadata_do_not_touch_host_repository() {
    let temp = TestDirectory::new("isolation");
    let (repo, revision) = create_source_repository(&temp.root);
    let host_head_before = fs::read(repo.join(".git/HEAD")).unwrap();
    let host_config_before = fs::read(repo.join(".git/config")).unwrap();
    let host_file_before = fs::read(repo.join("tracked.txt")).unwrap();
    let materializer = materializer(&temp.root);

    let workspace = materializer
        .materialize(
            &CapsuleUid::new("capsule-task4-d").unwrap(),
            &source(&repo, &revision),
        )
        .unwrap();

    fs::write(workspace.root.join("tracked.txt"), "worker change\n").unwrap();
    run_git(
        Some(&workspace.root),
        &["config", "user.name", "Malicious Worker"],
    );

    assert_eq!(fs::read(repo.join(".git/HEAD")).unwrap(), host_head_before);
    assert_eq!(
        fs::read(repo.join(".git/config")).unwrap(),
        host_config_before
    );
    assert_eq!(
        fs::read(repo.join("tracked.txt")).unwrap(),
        host_file_before
    );
    assert!(!workspace.root.join(".git/objects/info/alternates").exists());

    materializer.destroy(&workspace).unwrap();
}

#[cfg(unix)]
#[test]
fn workspace_git_objects_are_not_hardlinked_to_host_objects() {
    use std::collections::BTreeSet;
    use std::os::unix::fs::MetadataExt;

    fn object_file_ids(root: &Path) -> BTreeSet<(u64, u64)> {
        fn visit(path: &Path, ids: &mut BTreeSet<(u64, u64)>) {
            for entry in fs::read_dir(path).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let metadata = fs::symlink_metadata(&path).unwrap();
                if metadata.is_dir() {
                    visit(&path, ids);
                } else if metadata.is_file() {
                    ids.insert((metadata.dev(), metadata.ino()));
                }
            }
        }

        let mut ids = BTreeSet::new();
        visit(root, &mut ids);
        ids
    }

    let temp = TestDirectory::new("hardlinks");
    let (repo, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);

    let workspace = materializer
        .materialize(
            &CapsuleUid::new("capsule-task4-e").unwrap(),
            &source(&repo, &revision),
        )
        .unwrap();

    let host_ids = object_file_ids(&repo.join(".git/objects"));
    let workspace_ids = object_file_ids(&workspace.root.join(".git/objects"));
    assert!(host_ids.is_disjoint(&workspace_ids));

    materializer.destroy(&workspace).unwrap();
}

#[cfg(unix)]
#[test]
fn source_symlink_entries_do_not_cause_materialization_writes_outside_destination() {
    use std::os::unix::fs::symlink;

    let temp = TestDirectory::new("symlink-entry");
    let (repo, _) = create_source_repository(&temp.root);
    let outside = temp.root.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("sentinel"), "safe\n").unwrap();

    symlink(&outside, repo.join("escape")).unwrap();
    run_git(Some(&repo), &["add", "--", "escape"]);
    run_git(
        Some(&repo),
        &[
            "-c",
            "user.name=BEAR Test",
            "-c",
            "user.email=bear-test@example.invalid",
            "commit",
            "-m",
            "symlink",
        ],
    );
    let revision = run_git(Some(&repo), &["rev-parse", "HEAD"]);
    let materializer = materializer(&temp.root);

    let workspace = materializer
        .materialize(
            &CapsuleUid::new("capsule-task4-f").unwrap(),
            &source(&repo, &revision),
        )
        .unwrap();

    assert!(
        fs::symlink_metadata(workspace.root.join("escape"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(outside.join("sentinel")).unwrap(),
        "safe\n"
    );

    materializer.destroy(&workspace).unwrap();
}

#[test]
fn workspace_destroy_requires_exact_bear_identity_and_root() {
    let temp = TestDirectory::new("destroy-identity");
    let (repo, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);

    let workspace = materializer
        .materialize(
            &CapsuleUid::new("capsule-task4-g").unwrap(),
            &source(&repo, &revision),
        )
        .unwrap();

    let forged = MaterializedWorkspace {
        materialization_uid: workspace.materialization_uid.clone(),
        root: repo.clone(),
        source_revision: workspace.source_revision.clone(),
    };
    assert_eq!(
        materializer.destroy(&forged).unwrap_err(),
        ContainmentError::WorkspaceIdentityMismatch
    );
    assert!(repo.exists());
    assert!(workspace.root.exists());

    let wrong_identity = MaterializedWorkspace {
        materialization_uid: "bear-materialization-forged".to_string(),
        root: workspace.root.clone(),
        source_revision: workspace.source_revision.clone(),
    };
    assert_eq!(
        materializer.destroy(&wrong_identity).unwrap_err(),
        ContainmentError::WorkspaceIdentityMismatch
    );
    assert!(workspace.root.exists());

    materializer.destroy(&workspace).unwrap();
}

#[test]
fn workspace_materializer_reserves_runtime_directory_and_stages_trusted_supervisor() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TestDirectory::new("runtime-assets");
    let (repo, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);
    let workspace = materializer
        .materialize(
            &CapsuleUid::new("capsule-task11-runtime").unwrap(),
            &source(&repo, &revision),
        )
        .unwrap();

    let supervisor = temp.root.join("bear-capsule-init");
    fs::write(&supervisor, b"trusted-supervisor").unwrap();
    fs::set_permissions(&supervisor, fs::Permissions::from_mode(0o700)).unwrap();

    let staged = materializer
        .stage_capsule_supervisor(&workspace, &supervisor)
        .unwrap();
    assert_eq!(
        staged,
        workspace.root.join(".bear-runtime/bear-capsule-init")
    );
    assert_eq!(fs::read(&staged).unwrap(), b"trusted-supervisor");
    assert_eq!(
        fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
        0o500
    );
    assert_eq!(
        materializer
            .stage_capsule_supervisor(&workspace, &supervisor)
            .unwrap_err(),
        ContainmentError::WorkspaceMaterializationFailed
    );

    materializer.destroy(&workspace).unwrap();
}

#[test]
fn workspace_materializer_rejects_source_owned_bear_runtime_directory() {
    let temp = TestDirectory::new("reserved-runtime");
    let (repo, _) = create_source_repository(&temp.root);
    fs::create_dir(repo.join(".bear-runtime")).unwrap();
    fs::write(repo.join(".bear-runtime/poison"), "untrusted").unwrap();
    run_git(Some(&repo), &["add", "--", ".bear-runtime/poison"]);
    run_git(
        Some(&repo),
        &[
            "-c",
            "user.name=BEAR Test",
            "-c",
            "user.email=bear-test@example.invalid",
            "commit",
            "-m",
            "reserved runtime",
        ],
    );
    let revision = run_git(Some(&repo), &["rev-parse", "HEAD"]);
    let materializer = materializer(&temp.root);

    assert_eq!(
        materializer
            .materialize(
                &CapsuleUid::new("capsule-task11-reserved").unwrap(),
                &source(&repo, &revision),
            )
            .unwrap_err(),
        ContainmentError::WorkspaceMaterializationFailed
    );
}

#[test]
fn workspace_materializer_stages_worker_context_outside_rw_workspace() {
    let temp = TestDirectory::new("worker-context");
    let (source, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);
    let capsule = CapsuleUid::new("phase24d-context").unwrap();
    let workspace = materializer
        .materialize(
            &capsule,
            &WorkspaceSource {
                source_id: "repo:workbenchos".to_string(),
                approved_root: source,
                revision: revision.clone(),
            },
        )
        .unwrap();

    let bundle = WorkerContextBundle::new(
        "repo:workbenchos",
        revision,
        Some("Inspect and test only.".to_string()),
        None,
    )
    .unwrap();
    let staged = materializer
        .stage_worker_context(&workspace, &bundle)
        .unwrap();

    assert!(!staged.host_source.starts_with(&workspace.root));
    assert_eq!(staged.capsule_target, PathBuf::from(WORKER_CONTEXT_TARGET));
    assert_eq!(staged.context_digest, bundle.digest().unwrap());
    assert_eq!(
        fs::read(&staged.host_source).unwrap(),
        bundle.to_json_bytes().unwrap()
    );
    assert!(workspace.root.join(".bear-context.json").is_file());

    materializer.destroy(&workspace).unwrap();
}

#[test]
fn workspace_materializer_reserves_worker_result_directory() {
    let temp = TestDirectory::new("reserved-result");
    let (repo, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);
    let workspace = materializer
        .materialize(
            &CapsuleUid::new("phase24d-result-reserved").unwrap(),
            &source(&repo, &revision),
        )
        .unwrap();

    assert!(workspace.root.join(WORKER_RESULT_DIRECTORY).is_dir());
    materializer.destroy(&workspace).unwrap();
}

#[test]
fn workspace_materializer_rejects_source_owned_worker_result_directory() {
    let temp = TestDirectory::new("source-owned-result");
    let (repo, _) = create_source_repository(&temp.root);
    fs::create_dir(repo.join(WORKER_RESULT_DIRECTORY)).unwrap();
    fs::write(repo.join(WORKER_RESULT_DIRECTORY).join("result.json"), "{}").unwrap();
    run_git(Some(&repo), &["add", "--", WORKER_RESULT_DIRECTORY]);
    run_git(
        Some(&repo),
        &[
            "-c",
            "user.name=BEAR Test",
            "-c",
            "user.email=bear-test@example.invalid",
            "commit",
            "-m",
            "poison reserved result",
        ],
    );
    let revision = run_git(Some(&repo), &["rev-parse", "HEAD"]);
    let materializer = materializer(&temp.root);

    assert_eq!(
        materializer
            .materialize(
                &CapsuleUid::new("phase24d-result-poison").unwrap(),
                &source(&repo, &revision),
            )
            .unwrap_err(),
        ContainmentError::WorkspaceMaterializationFailed
    );
}

#[test]
fn workspace_materializer_collects_bounded_result_from_exact_private_workspace() {
    let temp = TestDirectory::new("collect-result");
    let (repo, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);
    let workspace = materializer
        .materialize(
            &CapsuleUid::new("phase24d-result-collect").unwrap(),
            &source(&repo, &revision),
        )
        .unwrap();

    let proposal = WorkerResultProposal {
        schema_version: WORKER_RESULT_SCHEMA_VERSION,
        outcome: WorkerResultOutcome::Completed,
        summary: "private worker completed".to_string(),
        changed_paths: vec!["tracked.txt".to_string()],
        checks: Vec::new(),
    };
    fs::write(
        worker_result_path(&workspace.root),
        proposal.to_json_bytes().unwrap(),
    )
    .unwrap();

    assert_eq!(
        materializer.collect_worker_result(&workspace).unwrap(),
        proposal
    );
    materializer.destroy(&workspace).unwrap();
}

#[test]
fn worker_context_workspace_mutation_cannot_rewrite_host_staged_context() {
    let temp = TestDirectory::new("context-reimport-denial");
    let (repo, revision) = create_source_repository(&temp.root);
    let materializer = materializer(&temp.root);
    let capsule = CapsuleUid::new("phase24d-context-reimport").unwrap();
    let workspace = materializer
        .materialize(&capsule, &source(&repo, &revision))
        .unwrap();

    let bundle = WorkerContextBundle::new(
        "repo:workbenchos-test",
        revision,
        Some("Read the trusted context without rewriting it.".to_string()),
        None,
    )
    .unwrap();
    let staged = materializer
        .stage_worker_context(&workspace, &bundle)
        .unwrap();
    let trusted_before = fs::read(&staged.host_source).unwrap();

    let mutation = fs::write(
        workspace.root.join(".bear-context.json"),
        br#"{"schema_version":1,"project_identity":"worker-forged"}"#,
    );
    assert_eq!(
        mutation.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied,
        "worker-visible context placeholder must remain read-only"
    );

    assert_eq!(fs::read(&staged.host_source).unwrap(), trusted_before);
    assert_eq!(
        fs::read(&staged.host_source).unwrap(),
        bundle.to_json_bytes().unwrap()
    );

    materializer.destroy(&workspace).unwrap();
}
