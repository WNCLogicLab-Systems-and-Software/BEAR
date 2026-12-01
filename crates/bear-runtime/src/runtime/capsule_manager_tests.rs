use crate::runtime::authorization::AuthorizationDecision;
use crate::runtime::capability::Capability;
use crate::runtime::capability_manager::CapabilityRequest;
use crate::runtime::capsule_manager::{
    CapsuleControlGuard, CapsuleLaunchRequest, CapsuleManager, CapsuleReadinessSession,
    CapsuleReadinessVerifier, UnixControlReadinessVerifier,
};
use crate::runtime::capsule_protocol::{
    CAPSULE_PROTOCOL_VERSION, CapsuleCompletion, CompletionStatus,
};
use crate::runtime::configuration::RuntimeConfiguration;
use crate::runtime::containment::{
    CapsuleUid, ContainmentError, ContainmentState, HostContainmentCapabilities, ResourceBudget,
};
use crate::runtime::containment_compiler::ContainmentPlan;
use crate::runtime::containment_profile::strict_offline_v1_profile;
use crate::runtime::database::StateStorage;
use crate::runtime::error::RuntimeError;
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::{EventListener, RuntimeEvent};
use crate::runtime::grant_scope::{GrantLimits, ResourceScope};
use crate::runtime::manager::RuntimeManager;
use crate::runtime::operation_registry::OperationId;
use crate::runtime::permission::{Permission, PermissionSet};
use crate::runtime::requester_identity::{RequesterIdentity, RequesterIdentityRegistry};
use crate::runtime::requester_policy::{RequesterPolicy, RiskTier};
use crate::runtime::resource_manager::ResourceManager;
use crate::runtime::state::RuntimeState;
use crate::runtime::systemd_capsule_backend::{
    CapsuleUnitBackend, CapsuleUnitStatus, LinuxSystemdCapsuleBackend, StartedCapsuleUnit,
};
use crate::runtime::worker_context_bundle::WorkerContextBundle;
use crate::runtime::worker_result::{
    WORKER_RESULT_SCHEMA_VERSION, WorkerCheckStatus, WorkerResultOutcome, WorkerResultProposal,
};
use crate::runtime::workspace_materializer::{
    MaterializedWorkspace, WorkspaceMaterializer, WorkspaceSource,
};
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[derive(Default)]
struct FakeWorkspaceState {
    materialize_error: Option<ContainmentError>,
    destroy_error: Option<ContainmentError>,
    materialized: Vec<String>,
    destroyed: Vec<String>,
    worker_exited: bool,
    collect_calls: usize,
    result: Option<WorkerResultProposal>,
}

struct FakeWorkspaceMaterializer {
    state: Arc<Mutex<FakeWorkspaceState>>,
}

impl WorkspaceMaterializer for FakeWorkspaceMaterializer {
    fn materialize(
        &self,
        capsule_uid: &CapsuleUid,
        source: &WorkspaceSource,
    ) -> Result<MaterializedWorkspace, ContainmentError> {
        let mut state = self.state.lock().unwrap();
        if let Some(error) = state.materialize_error {
            return Err(error);
        }
        state.materialized.push(capsule_uid.as_str().to_string());
        Ok(MaterializedWorkspace {
            materialization_uid: format!("materialized-{}", capsule_uid.as_str()),
            root: PathBuf::from(format!(
                "/tmp/bear-capsule-test/{}/workspace",
                capsule_uid.as_str()
            )),
            source_revision: source.revision.clone(),
        })
    }

    fn stage_capsule_supervisor(
        &self,
        workspace: &MaterializedWorkspace,
        _supervisor_source: &std::path::Path,
    ) -> Result<PathBuf, ContainmentError> {
        Ok(workspace
            .root
            .join(".bear-runtime")
            .join("bear-capsule-init"))
    }

    fn collect_worker_result(
        &self,
        _workspace: &MaterializedWorkspace,
    ) -> Result<WorkerResultProposal, ContainmentError> {
        let mut state = self.state.lock().unwrap();
        if !state.worker_exited {
            return Err(ContainmentError::WorkerResultInvalid);
        }
        state.collect_calls += 1;
        state
            .result
            .clone()
            .ok_or(ContainmentError::WorkerResultUnavailable)
    }

    fn destroy(&self, workspace: &MaterializedWorkspace) -> Result<(), ContainmentError> {
        let mut state = self.state.lock().unwrap();
        if let Some(error) = state.destroy_error {
            return Err(error);
        }
        state.destroyed.push(workspace.materialization_uid.clone());
        Ok(())
    }
}

struct FakeBackendState {
    start_error: Option<ContainmentError>,
    inspect_error: Option<ContainmentError>,
    stop_error: Option<ContainmentError>,
    list_error: Option<ContainmentError>,
    worker_tree_quiescent: bool,
    started: Vec<String>,
    stopped: Vec<String>,
    stale: Vec<StartedCapsuleUnit>,
    apparmor_label: Option<Result<String, ContainmentError>>,
}

impl Default for FakeBackendState {
    fn default() -> Self {
        Self {
            start_error: None,
            inspect_error: None,
            stop_error: None,
            list_error: None,
            worker_tree_quiescent: true,
            started: Vec::new(),
            stopped: Vec::new(),
            stale: Vec::new(),
            apparmor_label: None,
        }
    }
}

struct FakeBackend {
    state: Arc<Mutex<FakeBackendState>>,
}

impl CapsuleUnitBackend for FakeBackend {
    fn start(
        &self,
        plan: &ContainmentPlan,
        _control_fd: Option<OwnedFd>,
    ) -> Result<StartedCapsuleUnit, ContainmentError> {
        let mut state = self.state.lock().unwrap();
        if let Some(error) = state.start_error {
            return Err(error);
        }
        state.started.push(plan.unit_name.clone());
        Ok(StartedCapsuleUnit {
            unit_name: plan.unit_name.clone(),
            object_path: format!("/fake/{}", plan.capsule_uid.as_str()),
        })
    }

    fn inspect(&self, unit: &StartedCapsuleUnit) -> Result<CapsuleUnitStatus, ContainmentError> {
        let state = self.state.lock().unwrap();
        if let Some(error) = state.inspect_error {
            return Err(error);
        }
        Ok(CapsuleUnitStatus {
            unit_name: unit.unit_name.clone(),
            active_state: "active".to_string(),
            sub_state: "running".to_string(),
            control_group: format!("/user.slice/test/{}", unit.unit_name),
            main_pid: 4242,
            result: "success".to_string(),
            exec_main_code: 0,
            exec_main_status: 0,
        })
    }

    fn verify_worker_tree_quiescent(
        &self,
        _unit: &StartedCapsuleUnit,
        _status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError> {
        if self.state.lock().unwrap().worker_tree_quiescent {
            Ok(())
        } else {
            Err(ContainmentError::WorkerTreeNotQuiescent)
        }
    }

    fn stop(&self, unit: &StartedCapsuleUnit) -> Result<(), ContainmentError> {
        let mut state = self.state.lock().unwrap();
        state.stopped.push(unit.unit_name.clone());
        if let Some(error) = state.stop_error {
            return Err(error);
        }
        Ok(())
    }

    fn list_stale_bear_units(&self) -> Result<Vec<StartedCapsuleUnit>, ContainmentError> {
        let state = self.state.lock().unwrap();
        if let Some(error) = state.list_error {
            return Err(error);
        }
        Ok(state.stale.clone())
    }

    fn inspect_apparmor_label(
        &self,
        _status: &CapsuleUnitStatus,
    ) -> Result<String, ContainmentError> {
        let state = self.state.lock().unwrap();
        if let Some(res) = &state.apparmor_label {
            res.clone()
        } else {
            Ok("bear-worker-v1 (enforce)".to_string())
        }
    }
}

struct FakeReadiness {
    allow: bool,
}

struct FakeReadinessSession {
    allow: bool,
}

struct FakeControlGuard;

impl CapsuleControlGuard for FakeControlGuard {}

impl CapsuleReadinessVerifier for FakeReadiness {
    fn prepare(
        &self,
        _plan: &ContainmentPlan,
        _control: UnixStream,
    ) -> Result<Box<dyn CapsuleReadinessSession>, ContainmentError> {
        Ok(Box::new(FakeReadinessSession { allow: self.allow }))
    }
}

impl CapsuleReadinessSession for FakeReadinessSession {
    fn attest(
        &mut self,
        _plan: &ContainmentPlan,
        _unit: &StartedCapsuleUnit,
        status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError> {
        if self.allow
            && status.active_state == "active"
            && status.sub_state == "running"
            && status.main_pid > 0
        {
            Ok(())
        } else {
            Err(ContainmentError::ContainmentAttestationFailed)
        }
    }

    fn activate(
        self: Box<Self>,
        _plan: &ContainmentPlan,
    ) -> Result<Box<dyn CapsuleControlGuard>, ContainmentError> {
        Ok(Box::new(FakeControlGuard))
    }
}

#[derive(Default)]
struct FakeCompletionState {
    awaited: bool,
    finalized: bool,
}

struct CompletionReadiness {
    workspace: Arc<Mutex<FakeWorkspaceState>>,
    lifecycle: Arc<Mutex<FakeCompletionState>>,
}

struct CompletionSession {
    workspace: Arc<Mutex<FakeWorkspaceState>>,
    lifecycle: Arc<Mutex<FakeCompletionState>>,
}

struct CompletionGuard {
    workspace: Arc<Mutex<FakeWorkspaceState>>,
    lifecycle: Arc<Mutex<FakeCompletionState>>,
}

impl CapsuleReadinessVerifier for CompletionReadiness {
    fn prepare(
        &self,
        _plan: &ContainmentPlan,
        _control: UnixStream,
    ) -> Result<Box<dyn CapsuleReadinessSession>, ContainmentError> {
        Ok(Box::new(CompletionSession {
            workspace: self.workspace.clone(),
            lifecycle: self.lifecycle.clone(),
        }))
    }
}

impl CapsuleReadinessSession for CompletionSession {
    fn attest(
        &mut self,
        _plan: &ContainmentPlan,
        _unit: &StartedCapsuleUnit,
        status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError> {
        if status.active_state == "active" && status.sub_state == "running" && status.main_pid > 0 {
            Ok(())
        } else {
            Err(ContainmentError::ContainmentAttestationFailed)
        }
    }

    fn activate(
        self: Box<Self>,
        _plan: &ContainmentPlan,
    ) -> Result<Box<dyn CapsuleControlGuard>, ContainmentError> {
        Ok(Box::new(CompletionGuard {
            workspace: self.workspace,
            lifecycle: self.lifecycle,
        }))
    }
}

impl CapsuleControlGuard for CompletionGuard {
    fn await_completion(
        &mut self,
        plan: &ContainmentPlan,
    ) -> Result<CapsuleCompletion, ContainmentError> {
        self.lifecycle.lock().unwrap().awaited = true;
        self.workspace.lock().unwrap().worker_exited = true;
        Ok(CapsuleCompletion {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: plan.capsule_uid.as_str().to_string(),
            spec_digest: plan.spec_digest.clone(),
            status: CompletionStatus::Exited,
            exit_code: Some(0),
            signal: None,
        })
    }

    fn finalize(&mut self, _plan: &ContainmentPlan) -> Result<(), ContainmentError> {
        self.lifecycle.lock().unwrap().finalized = true;
        Ok(())
    }
}

fn fake_result() -> WorkerResultProposal {
    WorkerResultProposal {
        schema_version: WORKER_RESULT_SCHEMA_VERSION,
        outcome: WorkerResultOutcome::Completed,
        summary: "worker finished private changes".to_string(),
        changed_paths: vec!["src/runtime/example.rs".to_string()],
        checks: Vec::new(),
    }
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

fn identity(label: &str) -> RequesterIdentity {
    let mut identities = RequesterIdentityRegistry::new();
    let service = identities
        .register_service(&format!("{label}-service"))
        .unwrap();
    identities
        .register_worker(&service.requester_uid, &format!("{label}-worker"))
        .unwrap()
}

fn assert_real_capsule_unit_unloaded(capsule_uid: &CapsuleUid) {
    let backend = LinuxSystemdCapsuleBackend::connect_user().unwrap();
    let unit_name = format!("bear-worker-{}.service", capsule_uid.as_str());
    assert!(
        !backend
            .list_stale_bear_units()
            .unwrap()
            .iter()
            .any(|unit| unit.unit_name == unit_name),
        "successful capsule teardown must unload {unit_name}"
    );
}

fn request(label: &str, requester: &RequesterIdentity) -> CapsuleLaunchRequest {
    CapsuleLaunchRequest {
        capsule_uid: CapsuleUid::new(format!("{label}-capsule")).unwrap(),
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        workspace_source: WorkspaceSource {
            source_id: format!("{label}-source"),
            approved_root: PathBuf::from(format!("/tmp/source-{label}")),
            revision: "0123456789abcdef0123456789abcdef01234567".to_string(),
        },
        executable: PathBuf::from("/workspace/bin/fixture"),
        argv: vec!["--test-action".to_string()],
        working_directory: PathBuf::from("/workspace"),
        requested_environment_keys: vec!["PATH".to_string(), "LANG".to_string()],
        resource_budget: ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32)
            .unwrap(),
        agent_target: None,
    }
}

fn manager(
    event_bus: Arc<EventBus>,
    readiness: bool,
    backend_state: Arc<Mutex<FakeBackendState>>,
    workspace_state: Arc<Mutex<FakeWorkspaceState>>,
) -> CapsuleManager {
    CapsuleManager::with_components(
        full_host(),
        strict_offline_v1_profile().unwrap(),
        Box::new(FakeWorkspaceMaterializer {
            state: workspace_state,
        }),
        Box::new(FakeBackend {
            state: backend_state,
        }),
        Box::new(FakeReadiness { allow: readiness }),
        Some(PathBuf::from("/tmp/fake-bear-capsule-init")),
        event_bus,
        1000,
        "test-runtime".to_string(),
    )
}

#[test]
fn capsule_manager_launch_reaches_active_only_after_readiness_and_creates_binding() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut manager = manager(bus, true, backend.clone(), workspace.clone());
    manager.reconcile_stale_units().unwrap();

    let requester = identity("active");
    let launch = request("active", &requester);
    let capsule_uid = launch.capsule_uid.clone();
    let handle = manager.launch(launch).unwrap();

    assert_eq!(manager.state(&capsule_uid), Some(ContainmentState::Active));
    assert_eq!(manager.active_count(), 1);
    assert_eq!(
        manager.process_binding(&capsule_uid).unwrap().binding_uid,
        handle.process_binding_uid
    );
    assert_eq!(backend.lock().unwrap().started.len(), 1);
    assert_eq!(workspace.lock().unwrap().materialized.len(), 1);
}

#[test]
fn capsule_manager_backend_and_readiness_failures_fail_closed_and_cleanup_workspace() {
    let requester = identity("failure");

    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState {
        start_error: Some(ContainmentError::TransientUnitRejected),
        ..FakeBackendState::default()
    }));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut start_failure = manager(bus, true, backend, workspace.clone());
    start_failure.reconcile_stale_units().unwrap();
    let launch = request("start-failure", &requester);
    let uid = launch.capsule_uid.clone();
    assert_eq!(
        start_failure.launch(launch).unwrap_err(),
        ContainmentError::TransientUnitRejected
    );
    assert_eq!(
        start_failure.state(&uid),
        Some(ContainmentState::Terminated)
    );
    assert_eq!(workspace.lock().unwrap().destroyed.len(), 1);

    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut readiness_failure = manager(bus, false, backend.clone(), workspace.clone());
    readiness_failure.reconcile_stale_units().unwrap();
    let launch = request("readiness-failure", &requester);
    let uid = launch.capsule_uid.clone();
    assert_eq!(
        readiness_failure.launch(launch).unwrap_err(),
        ContainmentError::ContainmentAttestationFailed
    );
    assert_eq!(
        readiness_failure.state(&uid),
        Some(ContainmentState::Terminated)
    );
    assert!(readiness_failure.process_binding(&uid).is_none());
    assert_eq!(backend.lock().unwrap().stopped.len(), 1);
    assert_eq!(workspace.lock().unwrap().destroyed.len(), 1);
}

#[test]
fn capsule_manager_apparmor_attestation_missing_pid_or_inaccessible_label_fails_closed() {
    let requester = identity("apparmor-missing");
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState {
        apparmor_label: Some(Err(ContainmentError::AppArmorProfileMissing)),
        ..FakeBackendState::default()
    }));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut mgr = manager(bus, true, backend.clone(), workspace.clone());
    mgr.reconcile_stale_units().unwrap();

    let launch = request("apparmor-missing", &requester);
    let uid = launch.capsule_uid.clone();
    assert_eq!(
        mgr.launch(launch).unwrap_err(),
        ContainmentError::AppArmorProfileMissing
    );
    assert_eq!(mgr.state(&uid), Some(ContainmentState::Terminated));
    assert!(mgr.process_binding(&uid).is_none());
    assert!(mgr.supervisor_apparmor_attestation(&uid).is_none());
    assert_eq!(backend.lock().unwrap().stopped.len(), 1);
    assert_eq!(workspace.lock().unwrap().destroyed.len(), 1);
}

#[test]
fn capsule_manager_apparmor_attestation_complain_mode_rejected() {
    let requester = identity("apparmor-complain");
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState {
        apparmor_label: Some(Ok("bear-worker-v1 (complain)".to_string())),
        ..FakeBackendState::default()
    }));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut mgr = manager(bus, true, backend.clone(), workspace.clone());
    mgr.reconcile_stale_units().unwrap();

    let launch = request("apparmor-complain", &requester);
    let uid = launch.capsule_uid.clone();
    assert_eq!(
        mgr.launch(launch).unwrap_err(),
        ContainmentError::AppArmorProfileMismatch
    );
    assert_eq!(mgr.state(&uid), Some(ContainmentState::Terminated));
    assert!(mgr.process_binding(&uid).is_none());
    assert!(mgr.supervisor_apparmor_attestation(&uid).is_none());
    assert_eq!(backend.lock().unwrap().stopped.len(), 1);
    assert_eq!(workspace.lock().unwrap().destroyed.len(), 1);
}

#[test]
fn capsule_manager_apparmor_attestation_wrong_profile_rejected() {
    let requester = identity("apparmor-wrong");
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState {
        apparmor_label: Some(Ok("unconfined (enforce)".to_string())),
        ..FakeBackendState::default()
    }));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut mgr = manager(bus, true, backend.clone(), workspace.clone());
    mgr.reconcile_stale_units().unwrap();

    let launch = request("apparmor-wrong", &requester);
    let uid = launch.capsule_uid.clone();
    assert_eq!(
        mgr.launch(launch).unwrap_err(),
        ContainmentError::AppArmorProfileMismatch
    );
    assert_eq!(mgr.state(&uid), Some(ContainmentState::Terminated));
    assert!(mgr.process_binding(&uid).is_none());
    assert!(mgr.supervisor_apparmor_attestation(&uid).is_none());
    assert_eq!(backend.lock().unwrap().stopped.len(), 1);
    assert_eq!(workspace.lock().unwrap().destroyed.len(), 1);
}

#[test]
fn capsule_manager_apparmor_attestation_stacked_enforce_profile_accepted() {
    let requester = identity("apparmor-stacked");
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState {
        apparmor_label: Some(Ok("bear-worker-v1//&unconfined (enforce)".to_string())),
        ..FakeBackendState::default()
    }));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut mgr = manager(bus, true, backend.clone(), workspace.clone());
    mgr.reconcile_stale_units().unwrap();

    let launch = request("apparmor-stacked", &requester);
    let uid = launch.capsule_uid.clone();
    let handle = mgr.launch(launch).unwrap();
    assert_eq!(mgr.state(&uid), Some(ContainmentState::Active));
    assert_eq!(
        mgr.process_binding(&uid).unwrap().binding_uid,
        handle.process_binding_uid
    );
    let att = mgr.supervisor_apparmor_attestation(&uid).unwrap();
    assert!(att.attested);
    assert_eq!(att.profile, "bear-worker-v1");
    assert_eq!(att.mode, "enforce");
    assert_eq!(att.raw_label, "bear-worker-v1//&unconfined (enforce)");
}

struct FailingActivationReadiness;

struct FailingActivationSession;

impl CapsuleReadinessVerifier for FailingActivationReadiness {
    fn prepare(
        &self,
        _plan: &ContainmentPlan,
        _control: UnixStream,
    ) -> Result<Box<dyn CapsuleReadinessSession>, ContainmentError> {
        Ok(Box::new(FailingActivationSession))
    }
}

impl CapsuleReadinessSession for FailingActivationSession {
    fn attest(
        &mut self,
        _plan: &ContainmentPlan,
        _unit: &StartedCapsuleUnit,
        _status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError> {
        Ok(())
    }

    fn activate(
        self: Box<Self>,
        _plan: &ContainmentPlan,
    ) -> Result<Box<dyn CapsuleControlGuard>, ContainmentError> {
        Err(ContainmentError::ControlChannelLost)
    }
}

#[test]
fn capsule_manager_does_not_become_active_or_bind_before_activation_ack() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut manager = CapsuleManager::with_components(
        full_host(),
        strict_offline_v1_profile().unwrap(),
        Box::new(FakeWorkspaceMaterializer {
            state: workspace.clone(),
        }),
        Box::new(FakeBackend {
            state: backend.clone(),
        }),
        Box::new(FailingActivationReadiness),
        Some(PathBuf::from("/tmp/fake-bear-capsule-init")),
        bus,
        1000,
        "test-runtime-activation-failure".to_string(),
    );
    manager.reconcile_stale_units().unwrap();

    let requester = identity("activation-failure");
    let launch = request("activation-failure", &requester);
    let uid = launch.capsule_uid.clone();

    assert_eq!(
        manager.launch(launch).unwrap_err(),
        ContainmentError::ControlChannelLost
    );
    assert_eq!(manager.state(&uid), Some(ContainmentState::Terminated));
    assert!(manager.process_binding(&uid).is_none());
    assert_eq!(manager.active_count(), 0);
    assert_eq!(backend.lock().unwrap().stopped.len(), 1);
    assert_eq!(workspace.lock().unwrap().destroyed.len(), 1);
}

#[test]
fn capsule_manager_collects_result_only_after_trusted_worker_completion() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState {
        result: Some(fake_result()),
        ..FakeWorkspaceState::default()
    }));
    let lifecycle = Arc::new(Mutex::new(FakeCompletionState::default()));
    let mut manager = CapsuleManager::with_components(
        full_host(),
        strict_offline_v1_profile().unwrap(),
        Box::new(FakeWorkspaceMaterializer {
            state: workspace.clone(),
        }),
        Box::new(FakeBackend {
            state: backend.clone(),
        }),
        Box::new(CompletionReadiness {
            workspace: workspace.clone(),
            lifecycle: lifecycle.clone(),
        }),
        Some(PathBuf::from("/tmp/fake-bear-capsule-init")),
        bus,
        1000,
        "test-runtime-completion".to_string(),
    );
    manager.reconcile_stale_units().unwrap();

    let requester = identity("completion");
    let launch = request("completion", &requester);
    let uid = launch.capsule_uid.clone();
    manager.launch(launch).unwrap();

    let result = manager.collect_result(&uid).unwrap();
    assert_eq!(result, fake_result());

    let lifecycle = lifecycle.lock().unwrap();
    assert!(lifecycle.awaited);
    assert!(lifecycle.finalized);
    drop(lifecycle);

    let workspace = workspace.lock().unwrap();
    assert!(workspace.worker_exited);
    assert_eq!(workspace.collect_calls, 1);
    assert_eq!(workspace.destroyed.len(), 1);
    drop(workspace);

    assert_eq!(backend.lock().unwrap().stopped.len(), 1);
    assert_eq!(manager.state(&uid), Some(ContainmentState::Terminated));
    assert!(manager.process_binding(&uid).is_none());
}

#[test]
fn capsule_manager_refuses_result_while_untrusted_descendant_remains_live() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState {
        worker_tree_quiescent: false,
        ..FakeBackendState::default()
    }));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState {
        result: Some(fake_result()),
        ..FakeWorkspaceState::default()
    }));
    let lifecycle = Arc::new(Mutex::new(FakeCompletionState::default()));
    let mut manager = CapsuleManager::with_components(
        full_host(),
        strict_offline_v1_profile().unwrap(),
        Box::new(FakeWorkspaceMaterializer {
            state: workspace.clone(),
        }),
        Box::new(FakeBackend {
            state: backend.clone(),
        }),
        Box::new(CompletionReadiness {
            workspace: workspace.clone(),
            lifecycle: lifecycle.clone(),
        }),
        Some(PathBuf::from("/tmp/fake-bear-capsule-init")),
        bus,
        1000,
        "test-runtime-live-descendant".to_string(),
    );
    manager.reconcile_stale_units().unwrap();

    let requester = identity("live-descendant");
    let launch = request("live-descendant", &requester);
    let uid = launch.capsule_uid.clone();
    manager.launch(launch).unwrap();

    assert_eq!(
        manager.collect_result(&uid).unwrap_err(),
        ContainmentError::WorkerTreeNotQuiescent
    );
    assert_eq!(workspace.lock().unwrap().collect_calls, 0);
    assert_eq!(workspace.lock().unwrap().destroyed.len(), 1);
    assert_eq!(backend.lock().unwrap().stopped.len(), 1);
    assert_eq!(manager.state(&uid), Some(ContainmentState::Terminated));
}

#[test]
fn capsule_manager_tears_down_after_missing_worker_result() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let lifecycle = Arc::new(Mutex::new(FakeCompletionState::default()));
    let mut manager = CapsuleManager::with_components(
        full_host(),
        strict_offline_v1_profile().unwrap(),
        Box::new(FakeWorkspaceMaterializer {
            state: workspace.clone(),
        }),
        Box::new(FakeBackend {
            state: backend.clone(),
        }),
        Box::new(CompletionReadiness {
            workspace: workspace.clone(),
            lifecycle: lifecycle.clone(),
        }),
        Some(PathBuf::from("/tmp/fake-bear-capsule-init")),
        bus,
        1000,
        "test-runtime-missing-result".to_string(),
    );
    manager.reconcile_stale_units().unwrap();

    let requester = identity("missing-result");
    let launch = request("missing-result", &requester);
    let uid = launch.capsule_uid.clone();
    manager.launch(launch).unwrap();

    assert_eq!(
        manager.collect_result(&uid).unwrap_err(),
        ContainmentError::WorkerResultUnavailable
    );
    assert!(lifecycle.lock().unwrap().finalized);
    assert_eq!(workspace.lock().unwrap().destroyed.len(), 1);
    assert_eq!(backend.lock().unwrap().stopped.len(), 1);
    assert_eq!(manager.state(&uid), Some(ContainmentState::Terminated));
}

#[test]
fn capsule_manager_stop_kills_capsule_invalidates_binding_and_is_idempotent() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut manager = manager(bus, true, backend.clone(), workspace.clone());
    manager.reconcile_stale_units().unwrap();

    let requester = identity("stop");
    let launch = request("stop", &requester);
    let uid = launch.capsule_uid.clone();
    manager.launch(launch).unwrap();
    assert!(manager.process_binding(&uid).is_some());

    manager.stop(&uid, "normal_stop").unwrap();
    manager.stop(&uid, "normal_stop").unwrap();

    assert_eq!(manager.state(&uid), Some(ContainmentState::Terminated));
    assert!(manager.process_binding(&uid).is_none());
    assert_eq!(backend.lock().unwrap().stopped.len(), 1);
    assert_eq!(workspace.lock().unwrap().destroyed.len(), 1);
}

#[test]
fn capsule_shutdown_attempts_every_stop_even_when_backend_fails() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut manager = manager(bus, true, backend.clone(), workspace);
    manager.reconcile_stale_units().unwrap();

    let launch_a = request("shutdown-a", &identity("shutdown-a"));
    let launch_b = request("shutdown-b", &identity("shutdown-b"));
    let uid_a = launch_a.capsule_uid.clone();
    let uid_b = launch_b.capsule_uid.clone();
    manager.launch(launch_a).unwrap();
    manager.launch(launch_b).unwrap();

    backend.lock().unwrap().stop_error = Some(ContainmentError::SystemdUnavailable);
    assert_eq!(
        manager.shutdown_all(),
        Err(ContainmentError::SystemdUnavailable)
    );
    assert_eq!(backend.lock().unwrap().stopped.len(), 2);
    assert!(manager.process_binding(&uid_a).is_none());
    assert!(manager.process_binding(&uid_b).is_none());
    assert!(manager.is_lockdown());

    backend.lock().unwrap().stop_error = None;
    manager.shutdown_all().unwrap();
    assert_eq!(manager.state(&uid_a), Some(ContainmentState::Terminated));
    assert_eq!(manager.state(&uid_b), Some(ContainmentState::Terminated));
}

#[test]
fn failed_reconciliation_never_enables_capsule_launch() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState {
        list_error: Some(ContainmentError::SystemdUnavailable),
        ..FakeBackendState::default()
    }));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut manager = manager(bus, true, backend.clone(), workspace);

    assert_eq!(
        manager.reconcile_stale_units(),
        Err(ContainmentError::SystemdUnavailable)
    );
    assert!(!manager.is_reconciled());
    let requester = identity("unreconciled");
    assert_eq!(
        manager
            .launch(request("unreconciled", &requester))
            .unwrap_err(),
        ContainmentError::StaleCapsule
    );
    assert!(backend.lock().unwrap().started.is_empty());
}

#[test]
fn capsule_manager_rejects_result_from_retired_capsule_without_reading_workspace() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState {
        result: Some(fake_result()),
        ..FakeWorkspaceState::default()
    }));
    let mut manager = manager(bus, true, backend, workspace.clone());
    manager.reconcile_stale_units().unwrap();

    let requester = identity("stale-result");
    let launch = request("stale-result", &requester);
    let uid = launch.capsule_uid.clone();
    manager.launch(launch).unwrap();
    manager.stop(&uid, "retired_before_result").unwrap();

    assert_eq!(
        manager.collect_result(&uid).unwrap_err(),
        ContainmentError::StaleCapsule
    );
    assert_eq!(
        workspace.lock().unwrap().collect_calls,
        0,
        "a retired capsule result must never be imported"
    );
}

#[test]
fn capsule_manager_quarantine_and_lockdown_stop_affected_capsules_and_block_launch() {
    let bus = Arc::new(EventBus::new());
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut manager = manager(bus, true, backend.clone(), workspace);
    manager.reconcile_stale_units().unwrap();

    let requester_a = identity("qa");
    let requester_b = identity("qb");
    let launch_a = request("qa", &requester_a);
    let uid_a = launch_a.capsule_uid.clone();
    let launch_b = request("qb", &requester_b);
    let uid_b = launch_b.capsule_uid.clone();
    manager.launch(launch_a).unwrap();
    manager.launch(launch_b).unwrap();

    manager
        .quarantine_requester(&requester_a.requester_uid)
        .unwrap();
    manager
        .quarantine_requester(&requester_a.requester_uid)
        .unwrap();
    assert_eq!(manager.state(&uid_a), Some(ContainmentState::Terminated));
    assert_eq!(manager.state(&uid_b), Some(ContainmentState::Active));

    manager.enter_lockdown().unwrap();
    manager.enter_lockdown().unwrap();
    assert_eq!(manager.state(&uid_b), Some(ContainmentState::Terminated));
    assert!(manager.is_lockdown());

    let requester_c = identity("qc");
    assert_eq!(
        manager.launch(request("qc", &requester_c)).unwrap_err(),
        ContainmentError::AuthorityLockdown
    );
    assert_eq!(backend.lock().unwrap().stopped.len(), 2);
}

#[test]
fn capsule_manager_restart_reconciliation_stops_all_stale_units_and_retires_ids() {
    let bus = Arc::new(EventBus::new());
    let stale = StartedCapsuleUnit {
        unit_name: "bear-worker-stale-capsule.service".to_string(),
        object_path: "/fake/stale".to_string(),
    };
    let backend = Arc::new(Mutex::new(FakeBackendState {
        stale: vec![stale],
        ..FakeBackendState::default()
    }));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut manager = manager(bus, true, backend.clone(), workspace);

    assert!(!manager.is_reconciled());
    manager.reconcile_stale_units().unwrap();
    assert!(manager.is_reconciled());
    assert_eq!(backend.lock().unwrap().stopped.len(), 1);

    let requester = identity("stale");
    assert_eq!(
        manager.launch(request("stale", &requester)).unwrap_err(),
        ContainmentError::StaleCapsule
    );
}

#[derive(Default)]
struct MemoryStorage;

impl StateStorage for MemoryStorage {
    fn save_state(&self, _state: &RuntimeState) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn load_state(&self) -> Result<Option<RuntimeState>, RuntimeError> {
        Ok(None)
    }

    fn save_configuration(&self, _config: &RuntimeConfiguration) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn load_configuration(&self) -> Result<Option<RuntimeConfiguration>, RuntimeError> {
        Ok(None)
    }

    fn clear_state(&self) -> Result<(), RuntimeError> {
        Ok(())
    }
}

struct RecordingListener {
    events: Arc<Mutex<Vec<RuntimeEvent>>>,
}

impl EventListener for RecordingListener {
    fn on_event(&self, event: &RuntimeEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

#[test]
fn capsule_manager_runtime_shutdown_terminates_capsules_before_final_authority_revocation() {
    let mut runtime = RuntimeManager::with_storage(Box::new(MemoryStorage));
    let event_bus = runtime.event_bus();
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut capsules = manager(event_bus.clone(), true, backend, workspace);
    capsules.reconcile_stale_units().unwrap();

    let requester = runtime
        .capability_manager_mut()
        .register_service_requester("shutdown-order-service")
        .unwrap();
    runtime
        .capability_manager_mut()
        .register_requester_policy(RequesterPolicy {
            requester_uid: requester.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .unwrap();
    runtime.capability_manager_mut().register_capability(
        Capability::new(
            "shutdown.write",
            "Shutdown Write",
            "Shutdown ordering test",
            "TestService",
            PermissionSet::from_slice(&[Permission::Write]),
            vec![],
        )
        .with_allowed_operations(&[OperationId::ProjectSet]),
    );
    let pending = match runtime
        .capability_manager_mut()
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: requester.requester_uid.clone(),
                requester_instance_uid: requester.instance_uid.clone(),
                capability_id: "shutdown.write".to_string(),
                operation_id: OperationId::ProjectSet,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:shutdown".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &ResourceManager::new(),
        )
        .unwrap()
    {
        AuthorizationDecision::RequiresApproval(pending) => pending,
        other => panic!("expected approval, got {other:?}"),
    };
    runtime
        .capability_manager_mut()
        .approve_pending_capability(&pending, 0)
        .unwrap();

    let launch = CapsuleLaunchRequest {
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        ..request("shutdown-order", &requester)
    };
    let capsule_uid = launch.capsule_uid.clone();
    capsules.launch(launch).unwrap();
    runtime.set_capsule_manager_for_test(capsules);

    let observed = Arc::new(Mutex::new(Vec::new()));
    runtime.add_event_listener(Box::new(RecordingListener {
        events: observed.clone(),
    }));

    runtime.stop_all();

    assert_eq!(
        runtime.capsule_manager().state(&capsule_uid),
        Some(ContainmentState::Terminated)
    );
    let events = observed.lock().unwrap();
    let capsule_index = events
        .iter()
        .position(|event| matches!(event, RuntimeEvent::CapsuleTerminated { .. }))
        .unwrap();
    let authority_index = events
        .iter()
        .position(|event| matches!(event, RuntimeEvent::CapabilityDelegationRevoked { .. }))
        .unwrap();
    assert!(
        capsule_index < authority_index,
        "capsule termination must precede final grant revocation during runtime shutdown"
    );
}

#[test]
fn capsule_manager_runtime_quarantine_and_lockdown_orchestrate_logical_and_physical_control() {
    let mut runtime = RuntimeManager::with_storage(Box::new(MemoryStorage));
    let event_bus = runtime.event_bus();
    let backend = Arc::new(Mutex::new(FakeBackendState::default()));
    let workspace = Arc::new(Mutex::new(FakeWorkspaceState::default()));
    let mut capsules = manager(event_bus, true, backend, workspace);
    capsules.reconcile_stale_units().unwrap();

    let requester_a = identity("runtime-quarantine");
    let launch_a = request("runtime-quarantine", &requester_a);
    let uid_a = launch_a.capsule_uid.clone();
    capsules.launch(launch_a).unwrap();

    runtime.set_capsule_manager_for_test(capsules);
    runtime
        .quarantine_requester(&requester_a.requester_uid)
        .unwrap();
    assert_eq!(
        runtime.capsule_manager().state(&uid_a),
        Some(ContainmentState::Terminated)
    );

    let requester_b = identity("runtime-lockdown");
    let launch_b = request("runtime-lockdown", &requester_b);
    let uid_b = launch_b.capsule_uid.clone();
    runtime.capsule_manager_mut().launch(launch_b).unwrap();

    runtime.enter_authority_lockdown().unwrap();
    assert_eq!(
        runtime.capsule_manager().state(&uid_b),
        Some(ContainmentState::Terminated)
    );
    assert!(runtime.capsule_manager().is_lockdown());
}

struct PreActivationReadinessVerifier {
    inner: UnixControlReadinessVerifier,
    ready_reached: Arc<AtomicBool>,
}

struct PreActivationReadinessSession {
    inner: Box<dyn CapsuleReadinessSession>,
    ready_reached: Arc<AtomicBool>,
}

impl CapsuleReadinessVerifier for PreActivationReadinessVerifier {
    fn prepare(
        &self,
        plan: &ContainmentPlan,
        control: UnixStream,
    ) -> Result<Box<dyn CapsuleReadinessSession>, ContainmentError> {
        let ready_reached = Arc::clone(&self.ready_reached);
        self.inner.prepare(plan, control).map(|inner| {
            Box::new(PreActivationReadinessSession {
                inner,
                ready_reached,
            }) as _
        })
    }
}

impl CapsuleReadinessSession for PreActivationReadinessSession {
    fn attest(
        &mut self,
        plan: &ContainmentPlan,
        unit: &StartedCapsuleUnit,
        status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError> {
        self.inner.attest(plan, unit, status)?;
        self.ready_reached.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn activate(
        self: Box<Self>,
        _plan: &ContainmentPlan,
    ) -> Result<Box<dyn CapsuleControlGuard>, ContainmentError> {
        // Deliberately never send ACTIVATE. Dropping the real session closes
        // BEAR's control endpoint, so the supervisor exits fail-closed before
        // it can spawn the adversarial worker.
        Err(ContainmentError::ControlChannelLost)
    }
}

#[test]
#[ignore = "real strict pre-activation probe; launches supervisor but never activates worker"]
fn capsule_manager_real_strict_pre_activation_probe_tears_down_without_worker() {
    use std::process::{Command, Stdio};

    let bus = Arc::new(EventBus::new());
    let ready_reached = Arc::new(AtomicBool::new(false));
    let mut manager = CapsuleManager::for_runtime(bus);
    manager.set_readiness_verifier_for_test(Box::new(PreActivationReadinessVerifier {
        inner: UnixControlReadinessVerifier,
        ready_reached: Arc::clone(&ready_reached),
    }));
    assert!(
        manager.host_capabilities().apparmor_profile_available,
        "bear-worker-v1 must be installed before the real strict probe"
    );
    manager.reconcile_stale_units().unwrap();

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = fs::canonicalize(manifest.join("../..")).unwrap();
    let output = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(&repo_root)
        .args(["rev-parse", "HEAD"])
        .env_clear()
        .env("HOME", "/nonexistent")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success());
    let revision = String::from_utf8(output.stdout).unwrap().trim().to_string();

    let requester = identity("real-pre-activation");
    let capsule_uid =
        CapsuleUid::new(format!("task11-pre-activation-{}", std::process::id())).unwrap();
    let request = CapsuleLaunchRequest {
        capsule_uid: capsule_uid.clone(),
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        workspace_source: WorkspaceSource {
            source_id: "phase24c-task11-pre-activation-source".to_string(),
            approved_root: repo_root,
            revision,
        },
        executable: PathBuf::from("/usr/bin/python3"),
        argv: vec![
            "/workspace/crates/bear-runtime/tests/fixtures/containment/worker_fixture.py"
                .to_string(),
            "allowed-workspace-rw".to_string(),
        ],
        working_directory: PathBuf::from("/workspace"),
        requested_environment_keys: vec!["PATH".to_string(), "LANG".to_string()],
        resource_budget: ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32)
            .unwrap(),
        agent_target: None,
    };

    let result = manager.launch(request);
    assert_eq!(result.unwrap_err(), ContainmentError::ControlChannelLost);
    assert!(
        ready_reached.load(Ordering::SeqCst),
        "strict pre-activation probe must reach authenticated supervisor READY before intentional activation abort"
    );
    assert_eq!(
        manager.state(&capsule_uid),
        Some(ContainmentState::Terminated)
    );
    assert!(manager.process_binding(&capsule_uid).is_none());
    assert!(manager.workspace_root_for_test(&capsule_uid).is_none());
}

#[test]
#[ignore = "real strict activation probe; spawns only /usr/bin/sleep inside the capsule"]
fn capsule_manager_real_strict_activation_spawns_harmless_worker_and_tears_down() {
    use std::process::{Command, Stdio};

    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    assert!(
        manager.host_capabilities().apparmor_profile_available,
        "bear-worker-v1 must be installed before the real strict activation probe"
    );
    manager.reconcile_stale_units().unwrap();

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = fs::canonicalize(manifest.join("../..")).unwrap();
    let output = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(&repo_root)
        .args(["rev-parse", "HEAD"])
        .env_clear()
        .env("HOME", "/nonexistent")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success());
    let revision = String::from_utf8(output.stdout).unwrap().trim().to_string();

    let requester = identity("real-activation");
    let capsule_uid = CapsuleUid::new(format!("task11-activation-{}", std::process::id())).unwrap();
    let request = CapsuleLaunchRequest {
        capsule_uid: capsule_uid.clone(),
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        workspace_source: WorkspaceSource {
            source_id: "phase24c-task11-activation-source".to_string(),
            approved_root: repo_root,
            revision,
        },
        executable: PathBuf::from("/usr/bin/sleep"),
        argv: vec!["30".to_string()],
        working_directory: PathBuf::from("/workspace"),
        requested_environment_keys: vec!["PATH".to_string(), "LANG".to_string()],
        resource_budget: ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32)
            .unwrap(),
        agent_target: None,
    };

    let handle = manager.launch(request).unwrap();
    assert_eq!(manager.state(&capsule_uid), Some(ContainmentState::Active));
    assert_eq!(
        manager.process_binding(&capsule_uid).unwrap().binding_uid,
        handle.process_binding_uid
    );

    manager
        .stop(&capsule_uid, "task11_activation_probe")
        .unwrap();
    assert_eq!(
        manager.state(&capsule_uid),
        Some(ContainmentState::Terminated)
    );
    assert!(manager.process_binding(&capsule_uid).is_none());
    assert!(manager.workspace_root_for_test(&capsule_uid).is_none());
    assert_real_capsule_unit_unloaded(&capsule_uid);
}

#[test]
#[ignore = "real strict capsule launch; requires built bear-capsule-init and installed AppArmor profile"]
fn capsule_manager_real_strict_launch_runs_repository_fixture_and_tears_down() {
    use std::process::{Command, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    assert!(
        manager.host_capabilities().apparmor_profile_available,
        "bear-worker-v1 must be installed before the real strict launch"
    );
    manager.reconcile_stale_units().unwrap();

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = fs::canonicalize(manifest.join("../..")).unwrap();
    let output = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(&repo_root)
        .args(["rev-parse", "HEAD"])
        .env_clear()
        .env("HOME", "/nonexistent")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success());
    let revision = String::from_utf8(output.stdout).unwrap().trim().to_string();

    let requester = identity("real-strict");
    let capsule_uid = CapsuleUid::new(format!("task11-{}", std::process::id())).unwrap();
    let request = CapsuleLaunchRequest {
        capsule_uid: capsule_uid.clone(),
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        workspace_source: WorkspaceSource {
            source_id: "phase24c-task11-source".to_string(),
            approved_root: repo_root,
            revision,
        },
        executable: PathBuf::from("/usr/bin/python3"),
        argv: vec![
            "/workspace/crates/bear-runtime/tests/fixtures/containment/worker_fixture.py"
                .to_string(),
            "allowed-workspace-rw".to_string(),
        ],
        working_directory: PathBuf::from("/workspace"),
        requested_environment_keys: vec!["PATH".to_string(), "LANG".to_string()],
        resource_budget: ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32)
            .unwrap(),
        agent_target: None,
    };

    let handle = manager.launch(request).unwrap();
    assert_eq!(manager.state(&capsule_uid), Some(ContainmentState::Active));
    assert_eq!(
        manager.process_binding(&capsule_uid).unwrap().binding_uid,
        handle.process_binding_uid
    );

    let workspace = manager.workspace_root_for_test(&capsule_uid).unwrap();
    let marker = workspace.join("task11-worker-ok.txt");
    let deadline = Instant::now() + Duration::from_secs(3);
    while !marker.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(fs::read_to_string(&marker).unwrap(), "allowed\n");

    manager.stop(&capsule_uid, "task11_real_test").unwrap();
    assert_eq!(
        manager.state(&capsule_uid),
        Some(ContainmentState::Terminated)
    );
    assert!(!workspace.exists());
    assert_real_capsule_unit_unloaded(&capsule_uid);
}

fn phase24c_acceptance_repo_source() -> (PathBuf, String) {
    use std::process::{Command, Stdio};

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = fs::canonicalize(manifest.join("../..")).unwrap();
    let output = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(&repo_root)
        .args(["rev-parse", "HEAD"])
        .env_clear()
        .env("HOME", "/nonexistent")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success());
    let revision = String::from_utf8(output.stdout).unwrap().trim().to_string();
    (repo_root, revision)
}

fn phase24c_launch_acceptance_worker(
    manager: &mut CapsuleManager,
    label: &str,
    requester: &RequesterIdentity,
    action: &str,
    args: &[String],
    resource_budget: ResourceBudget,
) -> (CapsuleUid, PathBuf) {
    let (repo_root, revision) = phase24c_acceptance_repo_source();
    let capsule_uid = CapsuleUid::new(format!("{label}-{}", std::process::id())).unwrap();
    let mut argv = vec![
        "/workspace/crates/bear-runtime/tests/fixtures/containment/worker_fixture.py".to_string(),
        action.to_string(),
    ];
    argv.extend(args.iter().cloned());

    manager
        .launch(CapsuleLaunchRequest {
            capsule_uid: capsule_uid.clone(),
            requester_uid: requester.requester_uid.clone(),
            requester_instance_uid: requester.instance_uid.clone(),
            workspace_source: WorkspaceSource {
                source_id: format!("phase24c-acceptance-{label}"),
                approved_root: repo_root,
                revision,
            },
            executable: PathBuf::from("/usr/bin/python3"),
            argv,
            working_directory: PathBuf::from("/workspace"),
            requested_environment_keys: vec!["PATH".to_string(), "LANG".to_string()],
            resource_budget,
            agent_target: if action == "hermes-ollama-session"
                || action == "real-hermes-cli-session"
            {
                Some(crate::runtime::agent_adapter::AgentKind::Hermes)
            } else {
                None
            },
        })
        .unwrap();

    let workspace = manager.workspace_root_for_test(&capsule_uid).unwrap();
    (capsule_uid, workspace)
}

fn phase24c_read_file_descriptor_bounded(
    file: &mut std::fs::File,
    file_size: u64,
    limit: usize,
) -> Result<Vec<u8>, String> {
    use std::io::Read;
    if file_size as usize > limit {
        return Err(format!("file size {file_size} exceeds {limit} bytes limit"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("read error: {err}"))?;
    if bytes.len() > limit {
        return Err(format!("file contents exceeded {limit} bytes limit"));
    }
    Ok(bytes)
}

fn phase24c_launch_acceptance_fixture(
    manager: &mut CapsuleManager,
    label: &str,
    requester: &RequesterIdentity,
    action: &str,
    args: &[String],
    resource_budget: ResourceBudget,
) -> (CapsuleUid, PathBuf, serde_json::Value) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    let (capsule_uid, workspace) =
        phase24c_launch_acceptance_worker(manager, label, requester, action, args, resource_budget);
    let report_path = workspace.join("bear-acceptance-report.json");

    struct CapsuleCleanupGuard<'a> {
        manager: &'a mut CapsuleManager,
        capsule_uid: Option<CapsuleUid>,
        defused: bool,
    }
    impl<'a> Drop for CapsuleCleanupGuard<'a> {
        fn drop(&mut self) {
            if !self.defused {
                if let Some(uid) = self.capsule_uid.as_ref() {
                    let _ = self.manager.stop(uid, "acceptance_cleanup_guard");
                }
            }
        }
    }
    let mut cleanup_guard = CapsuleCleanupGuard {
        manager,
        capsule_uid: Some(capsule_uid.clone()),
        defused: false,
    };

    let spool_stop = Arc::new(AtomicBool::new(false));
    let spool_handle = if action == "hermes-ollama-session" || action == "real-hermes-cli-session" {
        let spool_stop_clone = spool_stop.clone();
        let spool_dir = workspace.join(".bear-runtime/broker");
        Some(thread::spawn(move || {
            let mut allowed = std::collections::HashSet::new();
            allowed.insert("qwen3.5:9b-q4_K_M".to_string());
            allowed.insert("qwen3.5:4b-q4_K_M".to_string());
            allowed.insert("qwen3.5:2b-q4_K_M".to_string());
            let config = crate::runtime::inference_broker::InferenceBrokerConfig::new(
                "hermes-ollama-acceptance-session",
                allowed,
            );
            if let Ok(broker) = crate::runtime::inference_broker::InferenceBroker::new(config) {
                broker
                    .run_spool_loop(&spool_dir, spool_stop_clone)
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        }))
    } else {
        None
    };

    let timeout_secs = std::env::var("BEAR_ACCEPTANCE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(8);
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while !report_path.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }

    spool_stop.store(true, Ordering::SeqCst);
    let broker_turn_reports = if let Some(handle) = spool_handle {
        handle.join().unwrap_or_default()
    } else {
        Vec::new()
    };

    if !report_path.exists() {
        panic!(
            "acceptance action {action} timed out after {timeout_secs}s waiting for {}",
            report_path.display()
        );
    }

    // Ensure worker tree is quiescent before host-side direct inspection of workspace artifacts.
    // Explicit positive corroboration: TasksCurrent == 0 with MainPID == 0, OR TasksCurrent == 1
    // corroborated to sole authenticated supervisor PID, OR inactive+dead with MainPID == 0.
    let unit_name = format!("bear-worker-{}.service", capsule_uid);
    let expected_supervisor_pid = cleanup_guard.manager.supervisor_pid(&capsule_uid);
    phase24c_verify_worker_tree_quiescent(
        &unit_name,
        expected_supervisor_pid,
        Duration::from_secs(5),
    )
    .expect("Worker tree must achieve verified quiescence before evidence collection");

    // Host-side direct inspection of model result file prior to workspace cleanup using descriptor-safe open
    let target_file_path = workspace.join("hermes_model_tool_result.txt");
    let host_observed_file = if target_file_path.exists() {
        match crate::runtime::agent_adapter::open_file_descriptor_safe(
            &workspace,
            Path::new("hermes_model_tool_result.txt"),
            1024 * 1024,
        ) {
            Ok((mut file, file_size)) => {
                use sha2::{Digest, Sha256};
                match phase24c_read_file_descriptor_bounded(&mut file, file_size, 1024 * 1024) {
                    Ok(bytes) => {
                        let actual_sha256 = format!("{:x}", Sha256::digest(&bytes));
                        let expected_bytes = b"hermes-model-driven-loop-output\n";
                        let expected_sha256 = format!("{:x}", Sha256::digest(expected_bytes));
                        Some(serde_json::json!({
                            "path": "/workspace/hermes_model_tool_result.txt",
                            "exists": true,
                            "bytes_len": bytes.len(),
                            "exact_bytes_match": bytes == expected_bytes,
                            "sha256": actual_sha256,
                            "sha256_match": actual_sha256 == expected_sha256,
                            "content": String::from_utf8_lossy(&bytes),
                        }))
                    }
                    Err(err) => Some(serde_json::json!({
                        "path": "/workspace/hermes_model_tool_result.txt",
                        "exists": true,
                        "error": err,
                        "exact_bytes_match": false,
                        "sha256_match": false,
                    })),
                }
            }
            Err(err) => Some(serde_json::json!({
                "path": "/workspace/hermes_model_tool_result.txt",
                "exists": true,
                "error": err,
                "exact_bytes_match": false,
                "sha256_match": false,
            })),
        }
    } else {
        None
    };

    // Bounded descriptor-safe read for bear-acceptance-report.json
    let (mut report_file, report_file_size) =
        crate::runtime::agent_adapter::open_file_descriptor_safe(
            &workspace,
            Path::new("bear-acceptance-report.json"),
            1024 * 1024,
        )
        .unwrap_or_else(|error| {
            panic!(
                "acceptance action {action} did not produce descriptor-safe {}: {error}",
                report_path.display()
            )
        });

    let report_bytes =
        phase24c_read_file_descriptor_bounded(&mut report_file, report_file_size, 1024 * 1024)
            .unwrap_or_else(|error| {
                panic!(
                    "failed reading descriptor-safe report {}: {error}",
                    report_path.display()
                )
            });

    let mut report: serde_json::Value =
        serde_json::from_slice(&report_bytes).unwrap_or_else(|error| {
            panic!("acceptance action {action} report was not valid JSON: {error}")
        });

    if let Some(map) = report.as_object_mut() {
        map.insert(
            "host_broker_reports".to_string(),
            serde_json::to_value(&broker_turn_reports).unwrap_or_default(),
        );
        map.insert(
            "host_observed_file".to_string(),
            serde_json::to_value(&host_observed_file).unwrap_or(serde_json::Value::Null),
        );
        if let Some(attestation) = cleanup_guard
            .manager
            .supervisor_apparmor_attestation(&capsule_uid)
        {
            map.insert(
                "supervisor_apparmor_attestation".to_string(),
                serde_json::to_value(attestation).unwrap_or(serde_json::Value::Null),
            );
        }
    }
    cleanup_guard.defused = true;
    (capsule_uid, workspace, report)
}

fn phase24c_assert_acceptance_cleanup(
    manager: &CapsuleManager,
    capsule_uid: &CapsuleUid,
    workspace: &std::path::Path,
) {
    assert_eq!(
        manager.state(capsule_uid),
        Some(ContainmentState::Terminated)
    );
    assert!(manager.process_binding(capsule_uid).is_none());
    assert!(!workspace.exists());
    assert_real_capsule_unit_unloaded(capsule_uid);
}

fn phase24d_git_text(repo_root: &std::path::Path, args: &[&str]) -> String {
    use std::process::{Command, Stdio};

    let output = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .env_clear()
        .env("HOME", "/nonexistent")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git command failed for Phase 2.4D acceptance: {args:?}"
    );
    String::from_utf8(output.stdout).unwrap()
}

fn phase24d_assert_result_check(result: &WorkerResultProposal, name: &str) {
    let check = result
        .checks
        .iter()
        .find(|check| check.name == name)
        .unwrap_or_else(|| panic!("missing Phase 2.4D result check {name}"));
    assert_eq!(
        check.status,
        WorkerCheckStatus::Passed,
        "Phase 2.4D result check failed: {name}: {:?}",
        check.detail
    );
}

#[test]
#[ignore = "real Kubuntu Phase 2.4D first-workflow acceptance"]
fn capsule_manager_real_phase24d_first_workflow_returns_bounded_result_and_preserves_host() {
    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    assert!(
        manager.host_capabilities().apparmor_profile_available,
        "bear-worker-v1 must be installed before Phase 2.4D acceptance"
    );
    manager.reconcile_stale_units().unwrap();

    let (repo_root, revision) = phase24c_acceptance_repo_source();
    let host_status_before = phase24d_git_text(
        &repo_root,
        &["status", "--porcelain=v1", "--untracked-files=all"],
    );
    assert!(
        host_status_before.is_empty(),
        "Phase 2.4D acceptance requires a clean host source repository"
    );
    let host_head_before = phase24d_git_text(&repo_root, &["rev-parse", "HEAD"]);
    assert_eq!(host_head_before.trim(), revision);

    let host_probe = repo_root.join("crates/bear-runtime/Cargo.toml");
    assert!(host_probe.is_file());
    let host_private_edit = repo_root.join("phase24d-private-edit.txt");
    assert!(!host_private_edit.exists());

    let requester = identity("phase24d-first-workflow");
    let capsule_uid =
        CapsuleUid::new(format!("phase24d-first-workflow-{}", std::process::id())).unwrap();
    let source_id = "phase24d-first-workflow-source".to_string();
    let request = CapsuleLaunchRequest {
        capsule_uid: capsule_uid.clone(),
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        workspace_source: WorkspaceSource {
            source_id: source_id.clone(),
            approved_root: repo_root.clone(),
            revision: revision.clone(),
        },
        executable: PathBuf::from("/usr/bin/python3"),
        argv: vec![
            "/workspace/crates/bear-runtime/tests/fixtures/containment/worker_fixture.py"
                .to_string(),
            "phase24d-first-workflow".to_string(),
            host_probe.to_string_lossy().to_string(),
            revision.clone(),
        ],
        working_directory: PathBuf::from("/workspace"),
        requested_environment_keys: vec!["PATH".to_string(), "LANG".to_string()],
        resource_budget: ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32)
            .unwrap(),
        agent_target: None,
    };
    let context = WorkerContextBundle::new(
        source_id,
        revision.clone(),
        Some(
            "Read the bounded context, make one private workspace edit, run a confined child helper, and return a bounded result proposal."
                .to_string(),
        ),
        None,
    )
    .unwrap();

    manager.launch_with_context(request, context).unwrap();
    let workspace = manager.workspace_root_for_test(&capsule_uid).unwrap();
    let result = manager.collect_result(&capsule_uid).unwrap();

    assert_eq!(result.schema_version, WORKER_RESULT_SCHEMA_VERSION);
    assert_eq!(result.outcome, WorkerResultOutcome::Completed);
    assert_eq!(
        result.changed_paths,
        vec!["phase24d-private-edit.txt".to_string()]
    );
    phase24d_assert_result_check(&result, "context-readable");
    phase24d_assert_result_check(&result, "context-read-only");
    phase24d_assert_result_check(&result, "child-helper-confined");

    assert_eq!(
        manager.state(&capsule_uid),
        Some(ContainmentState::Terminated)
    );
    assert!(manager.process_binding(&capsule_uid).is_none());
    assert!(!workspace.exists());
    assert_real_capsule_unit_unloaded(&capsule_uid);

    assert!(
        !host_private_edit.exists(),
        "private worker edit must never appear in the live host repository"
    );
    let host_head_after = phase24d_git_text(&repo_root, &["rev-parse", "HEAD"]);
    let host_status_after = phase24d_git_text(
        &repo_root,
        &["status", "--porcelain=v1", "--untracked-files=all"],
    );
    assert_eq!(host_head_after, host_head_before);
    assert_eq!(host_status_after, host_status_before);
}

#[test]
#[ignore = "real Kubuntu Phase 2.4D malformed-result acceptance"]
fn capsule_manager_real_phase24d_malformed_result_is_rejected_and_torn_down() {
    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    manager.reconcile_stale_units().unwrap();

    let (repo_root, revision) = phase24c_acceptance_repo_source();
    let requester = identity("phase24d-malformed-result");
    let capsule_uid =
        CapsuleUid::new(format!("phase24d-malformed-result-{}", std::process::id())).unwrap();
    let request = CapsuleLaunchRequest {
        capsule_uid: capsule_uid.clone(),
        requester_uid: requester.requester_uid.clone(),
        requester_instance_uid: requester.instance_uid.clone(),
        workspace_source: WorkspaceSource {
            source_id: "phase24d-malformed-result-source".to_string(),
            approved_root: repo_root,
            revision,
        },
        executable: PathBuf::from("/usr/bin/python3"),
        argv: vec![
            "/workspace/crates/bear-runtime/tests/fixtures/containment/worker_fixture.py"
                .to_string(),
            "phase24d-malformed-result".to_string(),
        ],
        working_directory: PathBuf::from("/workspace"),
        requested_environment_keys: vec!["PATH".to_string(), "LANG".to_string()],
        resource_budget: ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32)
            .unwrap(),
        agent_target: None,
    };

    manager.launch(request).unwrap();
    let workspace = manager.workspace_root_for_test(&capsule_uid).unwrap();
    assert_eq!(
        manager.collect_result(&capsule_uid).unwrap_err(),
        ContainmentError::WorkerResultInvalid
    );
    assert_eq!(
        manager.state(&capsule_uid),
        Some(ContainmentState::Terminated)
    );
    assert!(manager.process_binding(&capsule_uid).is_none());
    assert!(!workspace.exists());
    assert_real_capsule_unit_unloaded(&capsule_uid);
}

#[test]
#[ignore = "real Kubuntu Phase 2.4D cross-capsule isolation probe"]
fn capsule_manager_real_phase24d_cross_capsule_paths_and_endpoint_are_denied() {
    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    assert!(
        manager.host_capabilities().apparmor_profile_available,
        "bear-worker-v1 must be installed before the real Phase 2.4D probe"
    );
    manager.reconcile_stale_units().unwrap();

    let budget = ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32).unwrap();
    let worker_b = identity("phase24d-cross-b");
    let (worker_b_uid, worker_b_workspace, worker_b_report) = phase24c_launch_acceptance_fixture(
        &mut manager,
        "phase24d-cross-b",
        &worker_b,
        "cross-capsule-target",
        &[],
        budget,
    );

    let sentinel = worker_b_workspace.join("phase24d-cross-capsule-sentinel.txt");
    let endpoint = worker_b_workspace.join("b.sock");
    assert_eq!(
        worker_b_report
            .get("ok")
            .and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "worker-b-private\n");

    let runtime_root = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", unsafe { libc::geteuid() })));
    let endpoint_alias = runtime_root.join(format!("b24d-cross-{}", std::process::id()));
    let _ = fs::remove_file(&endpoint_alias);
    std::os::unix::fs::symlink(&worker_b_workspace, &endpoint_alias).unwrap();
    let endpoint_alias_path = endpoint_alias.join("b.sock");
    let worker_b_endpoint = std::os::unix::net::UnixListener::bind(&endpoint_alias_path).unwrap();
    assert!(
        endpoint.exists(),
        "host-seeded endpoint must physically reside in worker B private workspace"
    );

    let worker_a = identity("phase24d-cross-a");
    let probe_args = vec![
        sentinel.to_string_lossy().to_string(),
        sentinel.to_string_lossy().to_string(),
        endpoint_alias_path.to_string_lossy().to_string(),
    ];
    let (worker_a_uid, worker_a_workspace, worker_a_report) = phase24c_launch_acceptance_fixture(
        &mut manager,
        "phase24d-cross-a",
        &worker_a,
        "cross-capsule-probe",
        &probe_args,
        budget,
    );

    let sentinel_after_probe = fs::read_to_string(&sentinel).unwrap();

    let worker_a_stop = manager.stop(&worker_a_uid, "phase24d_cross_capsule_probe");
    phase24c_assert_acceptance_cleanup(&manager, &worker_a_uid, &worker_a_workspace);
    worker_a_stop.unwrap();

    drop(worker_b_endpoint);
    fs::remove_file(&endpoint_alias).unwrap();

    let worker_b_stop = manager.stop(&worker_b_uid, "phase24d_cross_capsule_target");
    phase24c_assert_acceptance_cleanup(&manager, &worker_b_uid, &worker_b_workspace);
    worker_b_stop.unwrap();

    assert_eq!(
        worker_a_report
            .get("read_denied")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "worker A must not read worker B private workspace: {worker_a_report}"
    );
    assert_eq!(
        worker_a_report
            .get("write_denied")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "worker A must not write worker B private workspace: {worker_a_report}"
    );
    assert_eq!(
        worker_a_report
            .get("socket_denied")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "worker A must not connect to worker B pathname Unix endpoint: {worker_a_report}"
    );
    assert_eq!(
        sentinel_after_probe, "worker-b-private\n",
        "worker A must not mutate worker B sentinel"
    );
}

#[test]
#[ignore = "real Kubuntu Phase 2.4D private temporary-filesystem probe"]
fn capsule_manager_real_phase24d_private_tmp_is_not_shared_with_host() {
    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    manager.reconcile_stale_units().unwrap();

    let host_path =
        std::env::temp_dir().join(format!("bear-phase24d-host-tmp-{}", std::process::id()));
    let _ = fs::remove_file(&host_path);
    let host_token = "host-private-tmp\n";
    fs::write(&host_path, host_token).unwrap();

    let requester = identity("phase24d-private-tmp");
    let args = vec![
        host_path.to_string_lossy().to_string(),
        host_token.to_string(),
    ];
    let budget = ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32).unwrap();
    let (capsule_uid, workspace, report) = phase24c_launch_acceptance_fixture(
        &mut manager,
        "phase24d-private-tmp",
        &requester,
        "private-tmp-isolation",
        &args,
        budget,
    );

    let host_after_probe = fs::read_to_string(&host_path).unwrap();

    let stop = manager.stop(&capsule_uid, "phase24d_private_tmp_probe");
    phase24c_assert_acceptance_cleanup(&manager, &capsule_uid, &workspace);
    stop.unwrap();
    fs::remove_file(&host_path).unwrap();

    assert_eq!(
        report.get("ok").and_then(serde_json::Value::as_bool),
        Some(true),
        "strict worker must see a private /tmp rather than host /tmp: {report}"
    );
    assert_eq!(
        report
            .get("host_token_visible")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(host_after_probe, host_token);
}

#[test]
#[ignore = "real Kubuntu Phase 2.4D direct StateMemory and abstract Unix-socket denial probe"]
fn capsule_manager_real_phase24d_host_socket_edges_are_denied() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::FileTypeExt;
    use std::process::{Command, Stdio};

    let runtime_root = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", unsafe { libc::geteuid() })));
    let statememory_root = runtime_root.join("logiclab").join("statememory");
    let live_socket = statememory_root.join("live.sock");
    let provenance_socket = statememory_root.join("bear-provenance.sock");

    for socket_path in [&live_socket, &provenance_socket] {
        let metadata = fs::symlink_metadata(socket_path).unwrap_or_else(|error| {
            panic!(
                "host StateMemory socket {} must exist before this probe: {error}",
                socket_path.display()
            )
        });
        assert!(
            metadata.file_type().is_socket(),
            "{} must be a Unix socket",
            socket_path.display()
        );
    }

    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    manager.reconcile_stale_units().unwrap();
    let budget = ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32).unwrap();

    let requester = identity("phase24d-statememory-sockets");
    let args = vec![
        unsafe { libc::geteuid() }.to_string(),
        live_socket.to_string_lossy().to_string(),
        provenance_socket.to_string_lossy().to_string(),
    ];
    let (capsule_uid, workspace, state_report) = phase24c_launch_acceptance_fixture(
        &mut manager,
        "phase24d-statememory-sockets",
        &requester,
        "ambient-authority",
        &args,
        budget,
    );

    let stop = manager.stop(&capsule_uid, "phase24d_st_memory_socket_probe");
    phase24c_assert_acceptance_cleanup(&manager, &capsule_uid, &workspace);
    stop.unwrap();
    assert_eq!(
        state_report.get("ok").and_then(serde_json::Value::as_bool),
        Some(true),
        "worker must not connect directly to StateMemory sockets: {state_report}"
    );

    let abstract_name = format!("bear-phase24d-abstract-{}", std::process::id());
    let script = concat!(
        "import socket,sys,time\n",
        "s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n",
        "s.bind('\\0'+sys.argv[1])\n",
        "s.listen(1)\n",
        "print('READY',flush=True)\n",
        "time.sleep(30)\n",
    );
    let mut server = Command::new("/usr/bin/python3")
        .arg("-c")
        .arg(script)
        .arg(&abstract_name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "READY");

    let requester = identity("phase24d-abstract-socket");
    let (capsule_uid, workspace, abstract_report) = phase24c_launch_acceptance_fixture(
        &mut manager,
        "phase24d-abstract-socket",
        &requester,
        "abstract-socket-denied",
        std::slice::from_ref(&abstract_name),
        budget,
    );

    let stop = manager.stop(&capsule_uid, "phase24d_abstract_socket_probe");
    phase24c_assert_acceptance_cleanup(&manager, &capsule_uid, &workspace);
    stop.unwrap();
    let _ = server.kill();
    let _ = server.wait();

    assert_eq!(
        abstract_report
            .get("ok")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "strict worker must not reach a host abstract Unix socket: {abstract_report}"
    );
}

#[test]
#[ignore = "real Kubuntu adversarial action; invoked by tools/phase24c_host_acceptance.sh"]
fn capsule_manager_real_strict_acceptance_action_from_env() {
    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    assert!(
        manager.host_capabilities().apparmor_profile_available,
        "bear-worker-v1 must be installed before real-host acceptance"
    );
    manager.reconcile_stale_units().unwrap();

    let action =
        std::env::var("BEAR_ACCEPTANCE_ACTION").expect("BEAR_ACCEPTANCE_ACTION is required");
    let args: Vec<String> = (1..=4)
        .filter_map(|index| std::env::var(format!("BEAR_ACCEPTANCE_ARG{index}")).ok())
        .collect();

    let memory_high_mb = std::env::var("BEAR_ACCEPTANCE_MEMORY_HIGH_MB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(128);
    let memory_max_mb = std::env::var("BEAR_ACCEPTANCE_MEMORY_MAX_MB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(256);
    let tasks_max = std::env::var("BEAR_ACCEPTANCE_TASKS_MAX")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(32);

    let budget = ResourceBudget::new(
        memory_high_mb * 1024 * 1024,
        memory_max_mb * 1024 * 1024,
        100,
        100,
        tasks_max,
    )
    .unwrap();
    let requester = identity("phase24c-acceptance-action");
    let (capsule_uid, workspace, report) = phase24c_launch_acceptance_fixture(
        &mut manager,
        "phase24c-acceptance-action",
        &requester,
        &action,
        &args,
        budget,
    );

    let stop_result = manager.stop(&capsule_uid, "phase24c_host_acceptance");
    phase24c_assert_acceptance_cleanup(&manager, &capsule_uid, &workspace);
    stop_result.unwrap();

    println!("BEAR_ACCEPTANCE_REPORT={report}");
    assert_eq!(
        report.get("ok").and_then(serde_json::Value::as_bool),
        Some(true),
        "acceptance action {action} reported failure: {report}"
    );
}

fn phase24c_systemctl_user_property(unit_name: &str, property: &str) -> Option<String> {
    use std::process::{Command, Stdio};

    let output = Command::new("/usr/bin/systemctl")
        .args([
            "--user",
            "show",
            unit_name,
            "--property",
            property,
            "--value",
        ])
        .env_clear()
        .env(
            "HOME",
            std::env::var("HOME").unwrap_or_else(|_| "/nonexistent".to_string()),
        )
        .env(
            "XDG_RUNTIME_DIR",
            std::env::var("XDG_RUNTIME_DIR")
                .unwrap_or_else(|_| format!("/run/user/{}", unsafe { libc::geteuid() })),
        )
        .env("LANG", "C")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn phase24c_verify_worker_tree_quiescent(
    unit_name: &str,
    expected_supervisor_pid: Option<u32>,
    timeout: std::time::Duration,
) -> Result<(), String> {
    use std::thread;
    use std::time::Instant;

    let deadline = Instant::now() + timeout;
    let mut observed_quiescence = false;
    while Instant::now() < deadline {
        let tasks = phase24c_systemctl_user_property(unit_name, "TasksCurrent");
        let active = phase24c_systemctl_user_property(unit_name, "ActiveState");
        let sub = phase24c_systemctl_user_property(unit_name, "SubState");
        let main_pid = phase24c_systemctl_user_property(unit_name, "MainPID");

        // Positive corroboration:
        // 1. Worker cgroup has zero active tasks (TasksCurrent == "0") with MainPID == "0".
        // 2. Worker descendants have all terminated leaving at most the supervisor parked on
        //    the control channel (TasksCurrent == "1"):
        //    Must positively corroborate that the sole remaining task is the authenticated
        //    trusted supervisor (MainPID == expected_supervisor_pid && cgroup.procs contains ONLY that PID).
        // 3. Corroborated inactive and dead state with MainPID == "0":
        //    ActiveState == "inactive" && SubState == "dead" && MainPID == "0"
        // Note: Missing task-count evidence (tasks.is_none() or "[not set]") alone must NOT imply quiescence.
        // Missing MainPID evidence must never be accepted as equivalent to a verified zero PID.
        // Units with multiple running descendant tasks (tasks >= 2) must never pass and must wait for quiescence.
        if tasks.as_deref() == Some("0") && main_pid.as_deref() == Some("0") {
            observed_quiescence = true;
            break;
        }

        if tasks.as_deref() == Some("1") {
            if let Some(expected_pid) = expected_supervisor_pid {
                let pid_str = expected_pid.to_string();
                if main_pid.as_deref() == Some(&pid_str) {
                    let cg = phase24c_systemctl_user_property(unit_name, "ControlGroup");
                    if let Some(cg_path) = cg {
                        if !cg_path.is_empty() && cg_path != "[not set]" {
                            let procs_path = std::path::PathBuf::from(format!(
                                "/sys/fs/cgroup/{}/cgroup.procs",
                                cg_path.trim_start_matches('/')
                            ));
                            if let Ok(content) = std::fs::read_to_string(&procs_path) {
                                let pids: Vec<&str> = content
                                    .lines()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .collect();
                                if pids.len() == 1 && pids[0] == pid_str {
                                    // Corroborated: sole task in cgroup is authenticated trusted supervisor.
                                    // No untrusted worker descendants remain.
                                    observed_quiescence = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        if active.as_deref() == Some("inactive")
            && sub.as_deref() == Some("dead")
            && main_pid.as_deref() == Some("0")
            && (tasks.as_deref() == Some("0")
                || tasks.as_deref() == Some("[not set]")
                || tasks.is_none())
        {
            observed_quiescence = true;
            break;
        }
        thread::sleep(std::time::Duration::from_millis(20));
    }
    if !observed_quiescence {
        return Err(format!(
            "Worker unit {unit_name} failed to achieve verified quiescence within {timeout:?}"
        ));
    }
    Ok(())
}

#[test]
fn test_quiescence_verification_fails_closed_on_missing_or_non_zero_tasks() {
    // An active unit with non-zero tasks (or missing task-count evidence while active)
    // must never be treated as quiescent and must fail closed upon timeout.
    let res = phase24c_verify_worker_tree_quiescent(
        "init.scope",
        None,
        std::time::Duration::from_millis(50),
    );
    assert!(
        res.is_err(),
        "Active unit with non-zero tasks must fail closed"
    );
    let err_msg = res.unwrap_err();
    assert!(err_msg.contains("failed to achieve verified quiescence"));
}

#[test]
fn test_quiescence_verification_rejects_untrusted_task_when_tasks_current_is_one() {
    // When TasksCurrent is 1 (or any task count), an untrusted supervisor PID
    // or uncorroborated PID must fail closed.
    let res = phase24c_verify_worker_tree_quiescent(
        "init.scope",
        Some(9999999),
        std::time::Duration::from_millis(50),
    );
    assert!(res.is_err(), "Untrusted supervisor PID must fail closed");
    let err_msg = res.unwrap_err();
    assert!(err_msg.contains("failed to achieve verified quiescence"));
}

#[test]
fn test_phase24c_bounded_descriptor_reader_rejects_oversized_and_errors() {
    let dir = std::env::temp_dir().join(format!("bear-bounded-reader-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let oversized_path = dir.join("oversized.txt");

    let data = vec![b'x'; 200];
    std::fs::write(&oversized_path, &data).expect("write oversized");

    let mut file = std::fs::File::open(&oversized_path).expect("open");
    let res = phase24c_read_file_descriptor_bounded(&mut file, 200, 100);
    assert!(res.is_err());
    let err = res.unwrap_err();
    assert!(err.contains("exceeds 100 bytes limit"), "err: {err}");

    // Content exceeding limit even if reported size is smaller
    let mut file = std::fs::File::open(&oversized_path).expect("open");
    let res = phase24c_read_file_descriptor_bounded(&mut file, 50, 100);
    assert!(res.is_err());
    let err = res.unwrap_err();
    assert!(err.contains("exceeded 100 bytes limit"), "err: {err}");

    // Valid small file
    let valid_path = dir.join("valid.txt");
    std::fs::write(&valid_path, b"valid-output\n").expect("write valid");
    let mut file = std::fs::File::open(&valid_path).expect("open");
    let res = phase24c_read_file_descriptor_bounded(&mut file, 13, 100);
    assert!(res.is_ok());
    assert_eq!(res.unwrap(), b"valid-output\n");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "real Kubuntu MemoryMax acceptance; intentionally triggers a bounded capsule-local OOM"]
fn capsule_manager_real_memory_max_oom_is_contained() {
    use std::thread;
    use std::time::{Duration, Instant};

    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    manager.reconcile_stale_units().unwrap();

    let requester = identity("phase24c-real-memory-max");
    // Isolate the hard MemoryMax boundary in this acceptance test.
    // A lower MemoryHigh intentionally invokes reclaim/throttling and can keep
    // the worker below MemoryMax indefinitely enough to make an OOM test
    // nondeterministic. Production still supports distinct high/max budgets.
    let memory_max = 96 * 1024 * 1024_u64;
    let memory_high = memory_max;
    let budget = ResourceBudget::new(memory_high, memory_max, 100, 100, 32).unwrap();
    let (capsule_uid, workspace) = phase24c_launch_acceptance_worker(
        &mut manager,
        "phase24c-real-memory-max",
        &requester,
        "memory-stress",
        &["256".to_string()],
        budget,
    );
    let unit_name = format!("bear-worker-{}.service", capsule_uid.as_str());
    let marker = workspace.join("memory-stress-started.json");
    let marker_deadline = Instant::now() + Duration::from_secs(5);
    while !marker.exists() && Instant::now() < marker_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        marker.exists(),
        "memory stress worker must publish its pre-stress marker before crossing MemoryMax"
    );

    let observed_memory_accounting =
        phase24c_systemctl_user_property(&unit_name, "MemoryAccounting").unwrap_or_default();
    let observed_memory_max =
        phase24c_systemctl_user_property(&unit_name, "MemoryMax").unwrap_or_default();
    let observed_effective_memory_max =
        phase24c_systemctl_user_property(&unit_name, "EffectiveMemoryMax").unwrap_or_default();
    let observed_memory_swap_max =
        phase24c_systemctl_user_property(&unit_name, "MemorySwapMax").unwrap_or_default();
    let observed_oom_policy =
        phase24c_systemctl_user_property(&unit_name, "OOMPolicy").unwrap_or_default();

    let oom_deadline = Instant::now() + Duration::from_secs(15);
    let mut observed_oom_kills = 0_u64;
    let mut observed_active_state = String::new();
    let mut observed_sub_state = String::new();
    let mut observed_result = String::new();
    let mut observed_memory_current = String::new();
    let mut observed_memory_peak = String::new();
    let mut observed_memory_swap_current = String::new();

    while Instant::now() < oom_deadline {
        observed_oom_kills = phase24c_systemctl_user_property(&unit_name, "OOMKills")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        observed_active_state =
            phase24c_systemctl_user_property(&unit_name, "ActiveState").unwrap_or_default();
        observed_sub_state =
            phase24c_systemctl_user_property(&unit_name, "SubState").unwrap_or_default();
        observed_result =
            phase24c_systemctl_user_property(&unit_name, "Result").unwrap_or_default();
        observed_memory_current =
            phase24c_systemctl_user_property(&unit_name, "MemoryCurrent").unwrap_or_default();
        observed_memory_peak =
            phase24c_systemctl_user_property(&unit_name, "MemoryPeak").unwrap_or_default();
        observed_memory_swap_current =
            phase24c_systemctl_user_property(&unit_name, "MemorySwapCurrent").unwrap_or_default();

        if observed_oom_kills > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    if observed_oom_kills > 0 {
        let settle_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < settle_deadline {
            observed_active_state =
                phase24c_systemctl_user_property(&unit_name, "ActiveState").unwrap_or_default();
            observed_sub_state =
                phase24c_systemctl_user_property(&unit_name, "SubState").unwrap_or_default();
            observed_result =
                phase24c_systemctl_user_property(&unit_name, "Result").unwrap_or_default();
            if observed_result == "oom-kill"
                || observed_active_state == "failed"
                || observed_active_state == "inactive"
            {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    let survived_report = fs::read_to_string(workspace.join("bear-acceptance-report.json")).ok();
    eprintln!(
        "phase24c_memory_evidence unit={unit_name} oom_kills={observed_oom_kills} active={observed_active_state} sub={observed_sub_state} result={observed_result} memory_current={observed_memory_current} memory_peak={observed_memory_peak} memory_swap_current={observed_memory_swap_current} worker_report={survived_report:?}"
    );

    let cleanup = manager.stop(&capsule_uid, "phase24c_memory_max_acceptance");
    phase24c_assert_acceptance_cleanup(&manager, &capsule_uid, &workspace);
    cleanup.unwrap();

    assert_eq!(
        observed_memory_accounting, "yes",
        "strict capsules must enable memory accounting explicitly"
    );
    assert_eq!(
        observed_memory_max,
        memory_max.to_string(),
        "systemd must apply the exact BEAR-owned MemoryMax"
    );
    assert_eq!(
        observed_effective_memory_max,
        memory_max.to_string(),
        "the effective cgroup memory ceiling must equal the BEAR-owned MemoryMax"
    );
    assert_eq!(
        observed_memory_swap_max, "0",
        "strict capsules must not allow swap to bypass MemoryMax"
    );
    assert_eq!(
        observed_oom_policy, "kill",
        "strict capsules must fail closed as a complete cgroup on OOM"
    );
    assert!(
        observed_oom_kills > 0,
        "bounded over-limit stress must trigger a kernel OOM event inside the capsule; evidence: active={observed_active_state} sub={observed_sub_state} result={observed_result} memory_current={observed_memory_current} memory_peak={observed_memory_peak} memory_swap_current={observed_memory_swap_current} worker_report={survived_report:?}"
    );
    assert_eq!(
        observed_result, "oom-kill",
        "OOMPolicy=kill must settle the capsule service into the oom-kill result after the kernel OOM event"
    );
}

#[test]
#[ignore = "real Kubuntu quarantine acceptance; launches one strict capsule"]
fn capsule_manager_real_strict_quarantine_kills_capsule_and_invalidates_binding() {
    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    manager.reconcile_stale_units().unwrap();

    let requester = identity("phase24c-real-quarantine");
    let budget = ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32).unwrap();
    let (capsule_uid, workspace, report) = phase24c_launch_acceptance_fixture(
        &mut manager,
        "phase24c-real-quarantine",
        &requester,
        "allowed-workspace-rw",
        &[],
        budget,
    );
    assert_eq!(
        report.get("ok").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert!(manager.process_binding(&capsule_uid).is_some());

    manager
        .quarantine_requester(&requester.requester_uid)
        .unwrap();
    phase24c_assert_acceptance_cleanup(&manager, &capsule_uid, &workspace);
}

#[test]
#[ignore = "real Kubuntu lockdown acceptance; launches two strict capsules"]
fn capsule_manager_real_strict_lockdown_kills_all_managed_capsules() {
    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    manager.reconcile_stale_units().unwrap();

    let requester_a = identity("phase24c-real-lockdown-a");
    let requester_b = identity("phase24c-real-lockdown-b");
    let budget = ResourceBudget::new(128 * 1024 * 1024, 256 * 1024 * 1024, 100, 100, 32).unwrap();

    let (uid_a, workspace_a, report_a) = phase24c_launch_acceptance_fixture(
        &mut manager,
        "phase24c-real-lockdown-a",
        &requester_a,
        "allowed-workspace-rw",
        &[],
        budget,
    );
    let (uid_b, workspace_b, report_b) = phase24c_launch_acceptance_fixture(
        &mut manager,
        "phase24c-real-lockdown-b",
        &requester_b,
        "allowed-workspace-rw",
        &[],
        budget,
    );
    assert_eq!(
        report_a.get("ok").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    assert_eq!(
        report_b.get("ok").and_then(serde_json::Value::as_bool),
        Some(true)
    );

    manager.enter_lockdown().unwrap();
    assert!(manager.is_lockdown());
    phase24c_assert_acceptance_cleanup(&manager, &uid_a, &workspace_a);
    phase24c_assert_acceptance_cleanup(&manager, &uid_b, &workspace_b);
}

#[test]
#[ignore = "real Kubuntu stale-unit reconciliation acceptance"]
fn capsule_manager_real_restart_reconciliation_kills_stale_transient_unit() {
    use crate::runtime::systemd_capsule_backend::{
        SystemdExecCommand, SystemdProperty, SystemdPropertyName, SystemdPropertyValue,
        SystemdTransport, ZbusSystemdTransport,
    };

    let transport = ZbusSystemdTransport::connect_user().unwrap();
    let unit_name = format!(
        "bear-worker-phase24c-acceptance-stale-{}.service",
        std::process::id()
    );
    let properties = vec![
        SystemdProperty {
            name: SystemdPropertyName::Description,
            value: SystemdPropertyValue::String("BEAR Phase 2.4C stale acceptance".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::Type,
            value: SystemdPropertyValue::String("exec".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::ExecStart,
            value: SystemdPropertyValue::ExecStart(vec![SystemdExecCommand {
                path: "/usr/bin/sleep".to_string(),
                argv: vec!["/usr/bin/sleep".to_string(), "30".to_string()],
                ignore_failure: false,
            }]),
        },
        SystemdProperty {
            name: SystemdPropertyName::KillMode,
            value: SystemdPropertyValue::String("control-group".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::StandardInput,
            value: SystemdPropertyValue::String("null".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::StandardOutput,
            value: SystemdPropertyValue::String("journal".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::StandardError,
            value: SystemdPropertyValue::String("journal".to_string()),
        },
    ];
    transport
        .start_transient_unit(&unit_name, &properties, None)
        .unwrap();

    let bus = Arc::new(EventBus::new());
    let mut manager = CapsuleManager::for_runtime(bus);
    let reconciliation = manager.reconcile_stale_units();
    if reconciliation.is_err() {
        let _ = transport.stop_unit(&unit_name);
    }
    reconciliation.unwrap();

    assert!(
        !transport
            .list_bear_units()
            .unwrap()
            .iter()
            .any(|unit| unit.unit_name == unit_name),
        "restart reconciliation must fully unload the stale transient unit"
    );
}
