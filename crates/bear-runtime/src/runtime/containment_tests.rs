use crate::runtime::containment::{
    CapsuleUid, ContainmentError, ContainmentProfileId, ContainmentState, NetworkIsolationMode,
    ProcessBindingUid, ResourceBudget, WorkspaceAccessMode, containment_reason_code,
};
use crate::runtime::containment_profile::{
    STRICT_OFFLINE_APPARMOR_PROFILE, STRICT_OFFLINE_MIN_LANDLOCK_ABI, STRICT_OFFLINE_PROFILE_ID,
    strict_offline_v1_profile,
};

#[test]
fn containment_identifiers_reject_empty_oversized_and_unsafe_values() {
    assert_eq!(
        CapsuleUid::new("").unwrap_err(),
        ContainmentError::InvalidIdentifier
    );
    assert_eq!(
        ProcessBindingUid::new("binding with spaces").unwrap_err(),
        ContainmentError::InvalidIdentifier
    );
    assert_eq!(
        ContainmentProfileId::new("x".repeat(129)).unwrap_err(),
        ContainmentError::InvalidIdentifier
    );

    let capsule = CapsuleUid::new("bear-capsule-001").unwrap();
    assert_eq!(capsule.as_str(), "bear-capsule-001");
}

#[test]
fn strict_offline_profile_encodes_the_phase24c_acceptance_boundary() {
    let profile = strict_offline_v1_profile().unwrap();

    assert_eq!(profile.profile_id.as_str(), STRICT_OFFLINE_PROFILE_ID);
    assert_eq!(
        profile.minimum_landlock_abi,
        STRICT_OFFLINE_MIN_LANDLOCK_ABI
    );
    assert_eq!(profile.minimum_landlock_abi, 8);
    assert_eq!(profile.network_mode, NetworkIsolationMode::Offline);
    assert_eq!(
        profile.workspace_mode,
        WorkspaceAccessMode::PrivateMaterializedReadWrite
    );
    assert_eq!(profile.apparmor_profile, STRICT_OFFLINE_APPARMOR_PROFILE);

    assert!(profile.require_systemd_user_manager);
    assert!(profile.require_cgroup_v2);
    assert!(profile.require_private_home);
    assert!(profile.require_private_tmp);
    assert!(profile.require_private_runtime);
    assert!(profile.require_private_filesystem_view);
    assert!(profile.require_no_new_privs);
    assert!(profile.require_empty_capability_sets);
    assert!(profile.require_apparmor);
    assert!(profile.require_seccomp);
    assert!(profile.require_pidfd);
    assert!(profile.require_namespace_isolation);
}

#[test]
fn containment_state_machine_allows_only_reviewed_forward_transitions() {
    let mut state = ContainmentState::Planned;

    state.transition_to(ContainmentState::Compiling).unwrap();
    state.transition_to(ContainmentState::Launching).unwrap();
    state.transition_to(ContainmentState::Attesting).unwrap();
    state.transition_to(ContainmentState::Active).unwrap();
    state.transition_to(ContainmentState::Quarantined).unwrap();
    state.transition_to(ContainmentState::Terminating).unwrap();
    state.transition_to(ContainmentState::Terminated).unwrap();

    assert_eq!(
        state.transition_to(ContainmentState::Active).unwrap_err(),
        ContainmentError::InvalidStateTransition
    );
}

#[test]
fn failed_containment_never_transitions_back_to_active() {
    for mut state in [
        ContainmentState::Compiling,
        ContainmentState::Launching,
        ContainmentState::Attesting,
    ] {
        state.transition_to(ContainmentState::FailedClosed).unwrap();
        assert_eq!(
            state.transition_to(ContainmentState::Active).unwrap_err(),
            ContainmentError::InvalidStateTransition
        );
        state.transition_to(ContainmentState::Terminated).unwrap();
    }
}

#[test]
fn resource_budget_rejects_zero_inverted_and_invalid_limits() {
    assert_eq!(
        ResourceBudget::new(2, 1, 100, 100, 32).unwrap_err(),
        ContainmentError::InvalidResourceBudget
    );
    assert_eq!(
        ResourceBudget::new(1, 2, 0, 100, 32).unwrap_err(),
        ContainmentError::InvalidResourceBudget
    );
    assert_eq!(
        ResourceBudget::new(1, 2, 100, 0, 32).unwrap_err(),
        ContainmentError::InvalidResourceBudget
    );
    assert_eq!(
        ResourceBudget::new(1, 2, 100, 100, 0).unwrap_err(),
        ContainmentError::InvalidResourceBudget
    );

    assert!(ResourceBudget::new(1, 2, 100, 100, 32).is_ok());
}

#[test]
fn containment_reason_codes_are_stable_and_path_free() {
    let cases = [
        (
            ContainmentError::ContainmentFeatureMissing,
            "containment_feature_missing",
        ),
        (
            ContainmentError::CgroupBindingMismatch,
            "cgroup_binding_mismatch",
        ),
        (ContainmentError::LandlockAbiTooOld, "landlock_abi_too_old"),
        (
            ContainmentError::AppArmorProfileMismatch,
            "apparmor_profile_mismatch",
        ),
        (ContainmentError::ControlChannelLost, "control_channel_lost"),
    ];

    for (error, expected) in cases {
        let reason = containment_reason_code(error);
        assert_eq!(reason, expected);
        assert!(!reason.contains('/'));
        assert!(!reason.contains("home"));
    }
}

use crate::runtime::containment::HostContainmentCapabilities;
use crate::runtime::containment_compiler::{
    ContainmentCompiler, WorkerCapsuleSpec, WorkspaceBindingSpec,
};
use std::path::PathBuf;

fn strict_test_host(landlock_abi: u32) -> HostContainmentCapabilities {
    HostContainmentCapabilities {
        systemd_user_manager: true,
        cgroup_v2: true,
        landlock_abi: Some(landlock_abi),
        apparmor_enabled: true,
        apparmor_profile_available: true,
        seccomp_available: true,
        pidfd_available: true,
        namespace_isolation_available: true,
        no_new_privs_available: true,
        private_filesystem_view_available: true,
    }
}

fn strict_test_spec() -> WorkerCapsuleSpec {
    WorkerCapsuleSpec {
        capsule_uid: CapsuleUid::new("bear-capsule-task2").unwrap(),
        workspace: WorkspaceBindingSpec {
            source_identity: "repo:workbenchos".to_string(),
            source_revision: "0123456789abcdef".to_string(),
            materialization_identity: "materialization-001".to_string(),
            host_materialized_root: PathBuf::from("/var/tmp/bear/workspaces/materialization-001"),
        },
        executable: PathBuf::from("/workspace/target/debug/containment-fixture"),
        argv: vec!["--mode".to_string(), "allowed-read".to_string()],
        working_directory: PathBuf::from("/workspace"),
        requested_environment_keys: vec![
            "PATH".to_string(),
            "LANG".to_string(),
            "CARGO_TERM_COLOR".to_string(),
        ],
        resource_budget: ResourceBudget::new(512 * 1024 * 1024, 1024 * 1024 * 1024, 100, 100, 128)
            .unwrap(),
    }
}

#[test]
fn containment_compiler_is_deterministic_and_redacts_argv_debug() {
    let host = strict_test_host(8);
    let profile = strict_offline_v1_profile().unwrap();
    let spec = strict_test_spec();

    let first = ContainmentCompiler::compile(&profile, &host, &spec).unwrap();
    let second = ContainmentCompiler::compile(&profile, &host, &spec).unwrap();

    assert_eq!(first, second);
    assert_eq!(first.spec_digest.len(), 64);
    assert_eq!(first.unit_name, "bear-worker-bear-capsule-task2.service");
    assert!(!first.filesystem.host_home_visible);
    assert!(!first.filesystem.host_git_metadata_writable);
    assert_eq!(
        first.filesystem.capsule_workspace_target,
        PathBuf::from("/workspace")
    );

    let rendered = format!("{first:?}");
    assert!(!rendered.contains("allowed-read"));
    assert!(rendered.contains("[REDACTED]"));
}

#[test]
fn containment_compiler_requires_every_strict_host_feature() {
    let profile = strict_offline_v1_profile().unwrap();
    let spec = strict_test_spec();

    let mut cases = Vec::new();

    let mut missing = strict_test_host(8);
    missing.systemd_user_manager = false;
    cases.push((missing, ContainmentError::SystemdUnavailable));

    let mut missing = strict_test_host(8);
    missing.cgroup_v2 = false;
    cases.push((missing, ContainmentError::ContainmentFeatureMissing));

    let mut missing = strict_test_host(8);
    missing.apparmor_profile_available = false;
    cases.push((missing, ContainmentError::AppArmorProfileMissing));

    let mut missing = strict_test_host(8);
    missing.seccomp_available = false;
    cases.push((missing, ContainmentError::SeccompUnavailable));

    let mut missing = strict_test_host(8);
    missing.pidfd_available = false;
    cases.push((missing, ContainmentError::PidfdUnavailable));

    let mut missing = strict_test_host(8);
    missing.namespace_isolation_available = false;
    cases.push((missing, ContainmentError::NamespaceIsolationFailed));

    let mut missing = strict_test_host(8);
    missing.no_new_privs_available = false;
    cases.push((missing, ContainmentError::NoNewPrivilegesMissing));

    let mut missing = strict_test_host(8);
    missing.private_filesystem_view_available = false;
    cases.push((missing, ContainmentError::ContainmentFeatureMissing));

    for (host, expected) in cases {
        assert_eq!(
            ContainmentCompiler::compile(&profile, &host, &spec).unwrap_err(),
            expected
        );
    }
}

#[test]
fn containment_compiler_requires_landlock_abi_8() {
    let profile = strict_offline_v1_profile().unwrap();
    let spec = strict_test_spec();

    assert_eq!(
        ContainmentCompiler::compile(&profile, &strict_test_host(7), &spec).unwrap_err(),
        ContainmentError::LandlockAbiTooOld
    );

    assert!(ContainmentCompiler::compile(&profile, &strict_test_host(8), &spec).is_ok());
}

#[test]
fn containment_compiler_rejects_non_offline_or_host_worktree_profiles() {
    let host = strict_test_host(8);
    let spec = strict_test_spec();

    let mut connected = strict_offline_v1_profile().unwrap();
    connected.network_mode = NetworkIsolationMode::ConnectedController;
    assert_eq!(
        ContainmentCompiler::compile(&connected, &host, &spec).unwrap_err(),
        ContainmentError::InvalidCapsuleSpec
    );

    let mut host_worktree = strict_offline_v1_profile().unwrap();
    host_worktree.workspace_mode = WorkspaceAccessMode::HostWorktreeCompatibility;
    assert_eq!(
        ContainmentCompiler::compile(&host_worktree, &host, &spec).unwrap_err(),
        ContainmentError::InvalidCapsuleSpec
    );
}

#[test]
fn containment_compiler_rejects_unreviewed_environment_keys_and_duplicates() {
    let host = strict_test_host(8);
    let profile = strict_offline_v1_profile().unwrap();

    for keys in [
        vec!["PATH".to_string(), "DBUS_SESSION_BUS_ADDRESS".to_string()],
        vec!["PATH".to_string(), "PATH".to_string()],
        vec!["SSH_AUTH_SOCK".to_string()],
    ] {
        let mut spec = strict_test_spec();
        spec.requested_environment_keys = keys;
        assert_eq!(
            ContainmentCompiler::compile(&profile, &host, &spec).unwrap_err(),
            ContainmentError::EnvironmentNotAllowed
        );
    }
}

#[test]
fn containment_compiler_rejects_unsafe_capsule_and_host_paths() {
    let host = strict_test_host(8);
    let profile = strict_offline_v1_profile().unwrap();

    let mut spec = strict_test_spec();
    spec.executable = PathBuf::from("/workspace/../host-tool");
    assert_eq!(
        ContainmentCompiler::compile(&profile, &host, &spec).unwrap_err(),
        ContainmentError::InvalidCapsuleSpec
    );

    let mut spec = strict_test_spec();
    spec.working_directory = PathBuf::from("/home/test-user");
    assert_eq!(
        ContainmentCompiler::compile(&profile, &host, &spec).unwrap_err(),
        ContainmentError::InvalidCapsuleSpec
    );

    let mut spec = strict_test_spec();
    spec.workspace.host_materialized_root = PathBuf::from("../workspace");
    assert_eq!(
        ContainmentCompiler::compile(&profile, &host, &spec).unwrap_err(),
        ContainmentError::InvalidCapsuleSpec
    );
}

#[test]
fn containment_plan_digest_changes_with_authority_relevant_mutations() {
    let host = strict_test_host(8);
    let profile = strict_offline_v1_profile().unwrap();
    let original = strict_test_spec();
    let original_plan = ContainmentCompiler::compile(&profile, &host, &original).unwrap();

    let mut changed = original.clone();
    changed.workspace.source_revision = "fedcba9876543210".to_string();
    let changed_plan = ContainmentCompiler::compile(&profile, &host, &changed).unwrap();
    assert_ne!(original_plan.spec_digest, changed_plan.spec_digest);

    let mut changed = original.clone();
    changed.argv.push("--different-effect".to_string());
    let changed_plan = ContainmentCompiler::compile(&profile, &host, &changed).unwrap();
    assert_ne!(original_plan.spec_digest, changed_plan.spec_digest);

    let mut changed = original;
    changed.resource_budget.tasks_max = 64;
    let changed_plan = ContainmentCompiler::compile(&profile, &host, &changed).unwrap();
    assert_ne!(original_plan.spec_digest, changed_plan.spec_digest);
}
