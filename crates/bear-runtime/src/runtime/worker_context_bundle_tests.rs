use super::containment::{CapsuleUid, HostContainmentCapabilities, ResourceBudget};
use super::containment_compiler::{
    ContainmentCompiler, WorkerCapsuleSpec, WorkerContextBindingSpec, WorkspaceBindingSpec,
};
use super::containment_profile::strict_offline_v1_profile;
use super::statememory_ai_context::{
    StateMemoryContextSnapshot, StateMemoryProjectContext, StateMemoryRuntimeContext,
};
use super::statememory_service::StateMemoryConnectionStatus;
use super::systemd_capsule_backend::{
    SystemdBindPath, SystemdPropertyName, SystemdPropertyValue, compile_systemd_properties,
};
use super::worker_context_bundle::{
    MAX_WORKER_TASK_BYTES, WORKER_CONTEXT_TARGET, WorkerContextBundle, WorkerContextError,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn full_host() -> HostContainmentCapabilities {
    HostContainmentCapabilities {
        systemd_user_manager: true,
        cgroup_v2: true,
        landlock_abi: Some(8),
        apparmor_enabled: true,
        apparmor_profile_available: true,
        seccomp_available: true,
        pidfd_available: true,
        namespace_isolation_available: true,
        no_new_privs_available: true,
        private_filesystem_view_available: true,
    }
}

fn spec(capsule_uid: CapsuleUid) -> WorkerCapsuleSpec {
    WorkerCapsuleSpec {
        capsule_uid,
        workspace: WorkspaceBindingSpec {
            source_identity: "repo:workbenchos".to_string(),
            source_revision: "0123456789abcdef0123456789abcdef01234567".to_string(),
            materialization_identity: "materialization-task3".to_string(),
            host_materialized_root: PathBuf::from("/var/tmp/bear/task3/workspace"),
        },
        executable: PathBuf::from("/usr/bin/true"),
        argv: Vec::new(),
        working_directory: PathBuf::from("/workspace"),
        requested_environment_keys: vec!["PATH".to_string()],
        resource_budget: ResourceBudget::new(64 * 1024 * 1024, 96 * 1024 * 1024, 100, 100, 32)
            .unwrap(),
    }
}

#[test]
fn worker_context_is_deterministic_bounded_and_revision_bound() {
    let revision = "0123456789abcdef0123456789abcdef01234567";
    let first = WorkerContextBundle::new(
        "repo:workbenchos",
        revision,
        Some("Run the focused tests and report the result.".to_string()),
        None,
    )
    .unwrap();
    let second = first.clone();

    assert_eq!(
        first.to_json_bytes().unwrap(),
        second.to_json_bytes().unwrap()
    );
    assert_eq!(first.digest().unwrap(), second.digest().unwrap());
    assert_eq!(first.digest().unwrap().len(), 64);
    assert_eq!(first.validate_for("repo:workbenchos", revision), Ok(()));
    assert_eq!(
        first.validate_for("repo:other", revision).unwrap_err(),
        WorkerContextError::ProjectMismatch
    );
}

#[test]
fn worker_context_rejects_oversized_task() {
    let task = "x".repeat(MAX_WORKER_TASK_BYTES + 1);
    assert_eq!(
        WorkerContextBundle::new(
            "repo:workbenchos",
            "0123456789abcdef0123456789abcdef01234567",
            Some(task),
            None,
        )
        .unwrap_err(),
        WorkerContextError::InvalidTask
    );
}

#[test]
fn statememory_worker_evidence_excludes_host_paths() {
    let snapshot = StateMemoryContextSnapshot {
        connection: StateMemoryConnectionStatus::Connected,
        revision: 42,
        conflicts: 0,
        freshness: BTreeMap::new(),
        project: Some(StateMemoryProjectContext {
            name: "WorkbenchOS".to_string(),
            approved_root: Some("/home/private/Projects/WorkbenchOS".to_string()),
            branch: Some("feature/phase24d".to_string()),
            head: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            dirty: Some(false),
        }),
        runtimes: vec![StateMemoryRuntimeContext {
            name: "rust".to_string(),
            version: Some("1.90".to_string()),
            manager: Some("rustup".to_string()),
        }],
        environments: Vec::new(),
        recent_events: Vec::new(),
    };

    let bundle = WorkerContextBundle::new(
        "repo:workbenchos",
        "0123456789abcdef0123456789abcdef01234567",
        None,
        Some(&snapshot),
    )
    .unwrap();
    let rendered = String::from_utf8(bundle.to_json_bytes().unwrap()).unwrap();

    assert!(rendered.contains("WorkbenchOS"));
    assert!(rendered.contains("rustup"));
    assert!(!rendered.contains("/home/private"));
    assert!(!rendered.contains("approved_root"));
}

#[test]
fn context_binding_is_digest_bound_and_rendered_as_read_only_systemd_mount() {
    let capsule_uid = CapsuleUid::new("phase24d-task3-context").unwrap();
    let bundle = WorkerContextBundle::new(
        "repo:workbenchos",
        "0123456789abcdef0123456789abcdef01234567",
        Some("Inspect and test only.".to_string()),
        None,
    )
    .unwrap();
    let binding = WorkerContextBindingSpec {
        host_source: PathBuf::from("/var/tmp/bear/task3/context.json"),
        capsule_target: PathBuf::from(WORKER_CONTEXT_TARGET),
        context_digest: bundle.digest().unwrap(),
    };

    let plan = ContainmentCompiler::compile_with_context(
        &strict_offline_v1_profile().unwrap(),
        &full_host(),
        &spec(capsule_uid),
        Some(binding.clone()),
    )
    .unwrap();

    assert_eq!(plan.context_binding.as_ref(), Some(&binding));

    let properties = compile_systemd_properties(&plan).unwrap();
    let read_only = properties
        .iter()
        .find(|property| property.name == SystemdPropertyName::BindReadOnlyPaths)
        .unwrap();

    let SystemdPropertyValue::BindPaths(paths) = &read_only.value else {
        panic!("BindReadOnlyPaths had wrong type");
    };

    assert!(paths.contains(&SystemdBindPath {
        source: binding.host_source.to_string_lossy().to_string(),
        destination: WORKER_CONTEXT_TARGET.to_string(),
        ignore_missing: false,
        mount_flags: 0,
    }));
}

#[test]
fn changing_context_digest_changes_containment_spec_digest() {
    let capsule_uid = CapsuleUid::new("phase24d-task3-digest").unwrap();
    let spec = spec(capsule_uid);
    let first = WorkerContextBindingSpec {
        host_source: PathBuf::from("/var/tmp/bear/task3/context.json"),
        capsule_target: PathBuf::from(WORKER_CONTEXT_TARGET),
        context_digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .to_string(),
    };
    let mut second = first.clone();
    second.context_digest =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();

    let first_plan = ContainmentCompiler::compile_with_context(
        &strict_offline_v1_profile().unwrap(),
        &full_host(),
        &spec,
        Some(first),
    )
    .unwrap();
    let second_plan = ContainmentCompiler::compile_with_context(
        &strict_offline_v1_profile().unwrap(),
        &full_host(),
        &spec,
        Some(second),
    )
    .unwrap();

    assert_ne!(first_plan.spec_digest, second_plan.spec_digest);
}
