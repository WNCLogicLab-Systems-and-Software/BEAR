use super::communication::{
    CommunicationEdgeKind, CommunicationEndpointClass, CommunicationPlanError,
    WorkerCommunicationPlan, communication_reason_code,
};
use super::containment::{CapsuleUid, HostContainmentCapabilities, ResourceBudget};
use super::containment_compiler::{ContainmentCompiler, WorkerCapsuleSpec, WorkspaceBindingSpec};
use super::containment_profile::strict_offline_v1_profile;
use std::path::PathBuf;

fn capsule(value: &str) -> CapsuleUid {
    CapsuleUid::new(value).unwrap()
}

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

fn strict_spec(capsule_uid: CapsuleUid) -> WorkerCapsuleSpec {
    WorkerCapsuleSpec {
        capsule_uid,
        workspace: WorkspaceBindingSpec {
            source_identity: "repo:workbenchos".to_string(),
            source_revision: "0123456789abcdef0123456789abcdef01234567".to_string(),
            materialization_identity: "materialization-task1".to_string(),
            host_materialized_root: PathBuf::from("/tmp/bear-phase24d-task1"),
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
fn strict_communication_plan_is_deterministic_and_valid() {
    let capsule_uid = capsule("phase24d-task1");
    let first = WorkerCommunicationPlan::strict_for_capsule(&capsule_uid);
    let second = WorkerCommunicationPlan::strict_for_capsule(&capsule_uid);

    assert_eq!(first, second);
    assert_eq!(first.plan_digest.len(), 64);
    assert_eq!(first.edges.len(), 6);
    assert_eq!(first.validate_strict(), Ok(()));
}

#[test]
fn strict_plan_rejects_direct_worker_to_statememory_edge() {
    let capsule_uid = capsule("phase24d-statememory-denial");
    let mut plan = WorkerCommunicationPlan::strict_for_capsule(&capsule_uid);

    let result_edge = plan
        .edges
        .iter_mut()
        .find(|edge| edge.kind == CommunicationEdgeKind::ResultProposal)
        .unwrap();
    result_edge.target = CommunicationEndpointClass::HostStateMemory;
    result_edge.target_capsule_uid = None;
    plan.plan_digest = plan.recompute_digest();

    assert_eq!(
        plan.validate_strict(),
        Err(CommunicationPlanError::EdgeNotAllowed)
    );
}

#[test]
fn strict_plan_rejects_cross_capsule_edges() {
    let capsule_uid = capsule("phase24d-worker-a");
    let foreign_capsule_uid = capsule("phase24d-worker-b");
    let mut plan = WorkerCommunicationPlan::strict_for_capsule(&capsule_uid);

    let local_process_edge = plan
        .edges
        .iter_mut()
        .find(|edge| edge.kind == CommunicationEdgeKind::CapsuleLocalProcess)
        .unwrap();
    local_process_edge.target_capsule_uid = Some(foreign_capsule_uid);
    plan.plan_digest = plan.recompute_digest();

    assert_eq!(
        plan.validate_strict(),
        Err(CommunicationPlanError::ForeignCapsuleEndpoint)
    );
}

#[test]
fn lifecycle_control_is_supervisor_only_and_directional() {
    let capsule_uid = capsule("phase24d-lifecycle");
    let mut plan = WorkerCommunicationPlan::strict_for_capsule(&capsule_uid);

    let lifecycle = plan
        .edges
        .iter_mut()
        .find(|edge| edge.kind == CommunicationEdgeKind::LifecycleControl)
        .unwrap();
    lifecycle.target = CommunicationEndpointClass::UntrustedCapsuleTree;
    lifecycle.target_capsule_uid = Some(capsule_uid);
    plan.plan_digest = plan.recompute_digest();

    assert_eq!(
        plan.validate_strict(),
        Err(CommunicationPlanError::EdgeNotAllowed)
    );
}

#[test]
fn order_mutation_changes_digest_and_is_noncanonical() {
    let capsule_uid = capsule("phase24d-order");
    let mut plan = WorkerCommunicationPlan::strict_for_capsule(&capsule_uid);
    let original_digest = plan.plan_digest.clone();

    plan.edges.swap(0, 1);
    plan.plan_digest = plan.recompute_digest();

    assert_ne!(plan.plan_digest, original_digest);
    assert_eq!(
        plan.validate_strict(),
        Err(CommunicationPlanError::NonCanonicalPlan)
    );
}

#[test]
fn duplicate_edges_fail_closed_with_stable_reason_code() {
    let capsule_uid = capsule("phase24d-duplicate");
    let mut plan = WorkerCommunicationPlan::strict_for_capsule(&capsule_uid);
    plan.edges[1] = plan.edges[0].clone();
    plan.plan_digest = plan.recompute_digest();

    let error = plan.validate_strict().unwrap_err();

    assert_eq!(error, CommunicationPlanError::DuplicateEdge);
    assert_eq!(
        communication_reason_code(error),
        "communication_duplicate_edge"
    );
}

#[test]
fn containment_compiler_mints_the_strict_plan_instead_of_accepting_worker_edges() {
    let capsule_uid = capsule("phase24d-compiler-owned");
    let expected = WorkerCommunicationPlan::strict_for_capsule(&capsule_uid);
    let spec = strict_spec(capsule_uid);

    let plan =
        ContainmentCompiler::compile(&strict_offline_v1_profile().unwrap(), &full_host(), &spec)
            .unwrap();

    assert_eq!(plan.communication_plan, expected);
    assert_eq!(plan.communication_plan.validate_strict(), Ok(()));
    assert_eq!(plan.communication_plan.capsule_uid, plan.capsule_uid);
}
