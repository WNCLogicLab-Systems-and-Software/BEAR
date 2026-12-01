use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::runtime::capsule_protocol::{
    ActivationStatus, CAPSULE_PROTOCOL_VERSION, CapsuleActivation, CapsuleBootstrap,
    CapsuleCompletion, CapsuleFinalization, FinalizationCommand, FinalizationStatus,
    NamespaceIdentities, ReadinessStatus, read_activation_ack_frame, read_completion_frame,
    read_finalization_ack_frame, read_readiness_frame, write_activation_frame,
    write_bootstrap_frame, write_finalization_frame,
};
use crate::runtime::containment::{
    CapsuleUid, ContainmentError, ContainmentState, HostContainmentCapabilities, ProcessBindingUid,
    ResourceBudget, containment_reason_code,
};
use crate::runtime::containment_compiler::{
    ContainmentCompiler, ContainmentPlan, WorkerCapsuleSpec, WorkerContextBindingSpec,
    WorkspaceBindingSpec,
};
use crate::runtime::containment_probe::LinuxContainmentProbe;
use crate::runtime::containment_profile::{
    ContainmentProfile, STRICT_OFFLINE_PROFILE_ID, strict_offline_v1_profile,
};
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::RuntimeEvent;
use crate::runtime::process_binding::ProcessBinding;
use crate::runtime::requester_identity::{RequesterInstanceUid, RequesterUid};
use crate::runtime::systemd_capsule_backend::{
    CapsuleUnitBackend, CapsuleUnitStatus, LinuxSystemdCapsuleBackend, StartedCapsuleUnit,
};
use crate::runtime::worker_context_bundle::WorkerContextBundle;
use crate::runtime::worker_result::WorkerResultProposal;
use crate::runtime::workspace_materializer::{
    GitWorkspaceMaterializer, MaterializedWorkspace, WorkspaceMaterializer, WorkspaceSource,
};

const STRICT_PROFILE_VERSION: u32 = 1;
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(3);
static NEXT_RUNTIME_EPOCH: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Eq, PartialEq)]
pub struct CapsuleLaunchRequest {
    pub capsule_uid: CapsuleUid,
    pub requester_uid: RequesterUid,
    pub requester_instance_uid: RequesterInstanceUid,
    pub workspace_source: WorkspaceSource,
    pub executable: PathBuf,
    pub argv: Vec<String>,
    pub working_directory: PathBuf,
    pub requested_environment_keys: Vec<String>,
    pub resource_budget: ResourceBudget,
    pub agent_target: Option<crate::runtime::agent_adapter::AgentKind>,
}

impl CapsuleLaunchRequest {
    pub fn with_agent_target(mut self, target: crate::runtime::agent_adapter::AgentKind) -> Self {
        self.agent_target = Some(target);
        self
    }
}

impl fmt::Debug for CapsuleLaunchRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CapsuleLaunchRequest")
            .field("capsule_uid", &self.capsule_uid)
            .field("requester_uid", &self.requester_uid)
            .field("requester_instance_uid", &self.requester_instance_uid)
            .field("workspace_source", &"[REDACTED SOURCE]")
            .field("executable", &self.executable)
            .field("argv", &"[REDACTED]")
            .field("working_directory", &self.working_directory)
            .field(
                "requested_environment_keys",
                &self.requested_environment_keys,
            )
            .field("resource_budget", &self.resource_budget)
            .field("agent_target", &self.agent_target)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapsuleHandle {
    pub capsule_uid: CapsuleUid,
    pub process_binding_uid: ProcessBindingUid,
    pub profile_id: String,
    pub profile_version: u32,
}

pub trait CapsuleControlGuard: Send {
    fn await_completion(
        &mut self,
        _plan: &ContainmentPlan,
    ) -> Result<CapsuleCompletion, ContainmentError> {
        Err(ContainmentError::ControlChannelLost)
    }

    fn finalize(&mut self, _plan: &ContainmentPlan) -> Result<(), ContainmentError> {
        Err(ContainmentError::ControlChannelLost)
    }
}

pub trait CapsuleReadinessSession: Send {
    fn attest(
        &mut self,
        plan: &ContainmentPlan,
        unit: &StartedCapsuleUnit,
        status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError>;

    fn activate(
        self: Box<Self>,
        plan: &ContainmentPlan,
    ) -> Result<Box<dyn CapsuleControlGuard>, ContainmentError>;
}

pub trait CapsuleReadinessVerifier: Send + Sync {
    fn prepare(
        &self,
        plan: &ContainmentPlan,
        control: UnixStream,
    ) -> Result<Box<dyn CapsuleReadinessSession>, ContainmentError>;
}

pub(crate) struct UnixControlReadinessVerifier;

struct UnixControlReadinessSession {
    stream: Option<UnixStream>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnixControlState {
    Active,
    WorkerExited,
    Finalized,
}

struct UnixControlGuard {
    stream: UnixStream,
    state: UnixControlState,
}

impl CapsuleControlGuard for UnixControlGuard {
    fn await_completion(
        &mut self,
        plan: &ContainmentPlan,
    ) -> Result<CapsuleCompletion, ContainmentError> {
        if self.state != UnixControlState::Active {
            return Err(ContainmentError::ContainmentAttestationFailed);
        }

        let completion = read_completion_frame(&mut self.stream).map_err(|error| match error {
            crate::runtime::capsule_protocol::CapsuleProtocolError::Io => {
                ContainmentError::ControlChannelLost
            }
            _ => ContainmentError::ContainmentAttestationFailed,
        })?;

        if completion.capsule_uid != plan.capsule_uid.as_str()
            || completion.spec_digest != plan.spec_digest
        {
            return Err(ContainmentError::ContainmentAttestationFailed);
        }

        self.state = UnixControlState::WorkerExited;
        Ok(completion)
    }

    fn finalize(&mut self, plan: &ContainmentPlan) -> Result<(), ContainmentError> {
        if self.state != UnixControlState::WorkerExited {
            return Err(ContainmentError::ContainmentAttestationFailed);
        }

        self.stream
            .set_read_timeout(Some(CONTROL_IO_TIMEOUT))
            .map_err(|_| ContainmentError::ControlChannelLost)?;
        self.stream
            .set_write_timeout(Some(CONTROL_IO_TIMEOUT))
            .map_err(|_| ContainmentError::ControlChannelLost)?;

        let finalization = CapsuleFinalization {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: plan.capsule_uid.as_str().to_string(),
            spec_digest: plan.spec_digest.clone(),
            command: FinalizationCommand::Finalize,
        };
        write_finalization_frame(&mut self.stream, &finalization)
            .map_err(|_| ContainmentError::ControlChannelLost)?;

        let ack = read_finalization_ack_frame(&mut self.stream)
            .map_err(|_| ContainmentError::ControlChannelLost)?;
        if ack.capsule_uid != finalization.capsule_uid
            || ack.spec_digest != finalization.spec_digest
            || ack.status != FinalizationStatus::Finalized
        {
            return Err(ContainmentError::ContainmentAttestationFailed);
        }

        self.state = UnixControlState::Finalized;
        Ok(())
    }
}

impl CapsuleReadinessVerifier for UnixControlReadinessVerifier {
    fn prepare(
        &self,
        _plan: &ContainmentPlan,
        control: UnixStream,
    ) -> Result<Box<dyn CapsuleReadinessSession>, ContainmentError> {
        control
            .set_read_timeout(Some(CONTROL_IO_TIMEOUT))
            .map_err(|_| ContainmentError::ControlChannelLost)?;
        control
            .set_write_timeout(Some(CONTROL_IO_TIMEOUT))
            .map_err(|_| ContainmentError::ControlChannelLost)?;

        Ok(Box::new(UnixControlReadinessSession {
            stream: Some(control),
        }))
    }
}

impl CapsuleReadinessSession for UnixControlReadinessSession {
    fn attest(
        &mut self,
        plan: &ContainmentPlan,
        unit: &StartedCapsuleUnit,
        status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError> {
        if status.unit_name != unit.unit_name {
            return Err(ContainmentError::ContainmentAttestationFailed);
        }

        let stream = self
            .stream
            .as_mut()
            .ok_or(ContainmentError::ControlChannelLost)?;

        let worker_executable = plan
            .executable
            .to_str()
            .ok_or(ContainmentError::ContainmentAttestationFailed)?
            .to_string();
        let working_directory = plan
            .working_directory
            .to_str()
            .ok_or(ContainmentError::ContainmentAttestationFailed)?
            .to_string();

        let bootstrap = CapsuleBootstrap {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            profile_id: STRICT_OFFLINE_PROFILE_ID.to_string(),
            capsule_uid: plan.capsule_uid.as_str().to_string(),
            spec_digest: plan.spec_digest.clone(),
            expected_unit_name: plan.unit_name.clone(),
            expected_control_group: status.control_group.clone(),
            apparmor_profile: plan.apparmor_profile.clone(),
            minimum_landlock_abi: plan.minimum_landlock_abi,
            host_namespaces: host_namespace_identities()?,
            workspace_root: "/workspace".to_string(),
            worker_executable,
            worker_argv: plan.argv.clone(),
            working_directory,
            environment_keys: plan.environment_keys.clone(),
        };
        write_bootstrap_frame(stream, &bootstrap)
            .map_err(|_| ContainmentError::ControlChannelLost)?;

        let readiness =
            read_readiness_frame(stream).map_err(|_| ContainmentError::ControlChannelLost)?;
        if readiness.capsule_uid != bootstrap.capsule_uid
            || readiness.spec_digest != bootstrap.spec_digest
        {
            return Err(ContainmentError::ContainmentAttestationFailed);
        }

        match readiness.status {
            ReadinessStatus::Ready if readiness.reason_code.is_none() => Ok(()),
            ReadinessStatus::Failed => Err(readiness_reason_to_containment(
                readiness.reason_code.as_deref(),
            )),
            _ => Err(ContainmentError::ContainmentAttestationFailed),
        }
    }

    fn activate(
        mut self: Box<Self>,
        plan: &ContainmentPlan,
    ) -> Result<Box<dyn CapsuleControlGuard>, ContainmentError> {
        let mut stream = self
            .stream
            .take()
            .ok_or(ContainmentError::ControlChannelLost)?;
        let activation = CapsuleActivation {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: plan.capsule_uid.as_str().to_string(),
            spec_digest: plan.spec_digest.clone(),
        };
        write_activation_frame(&mut stream, &activation)
            .map_err(|_| ContainmentError::ControlChannelLost)?;

        let ack = read_activation_ack_frame(&mut stream)
            .map_err(|_| ContainmentError::ControlChannelLost)?;
        if ack.capsule_uid != activation.capsule_uid || ack.spec_digest != activation.spec_digest {
            return Err(ContainmentError::ContainmentAttestationFailed);
        }
        match ack.status {
            ActivationStatus::Activated if ack.reason_code.is_none() => {
                stream
                    .set_read_timeout(None)
                    .map_err(|_| ContainmentError::ControlChannelLost)?;
                Ok(Box::new(UnixControlGuard {
                    stream,
                    state: UnixControlState::Active,
                }))
            }
            ActivationStatus::Failed => Err(ContainmentError::ContainmentAttestationFailed),
            _ => Err(ContainmentError::ContainmentAttestationFailed),
        }
    }
}

fn host_namespace_identities() -> Result<NamespaceIdentities, ContainmentError> {
    fn identity(name: &str) -> Result<String, ContainmentError> {
        fs::read_link(format!("/proc/self/ns/{name}"))
            .map(|path| path.to_string_lossy().into_owned())
            .map_err(|_| ContainmentError::NamespaceIsolationFailed)
    }

    Ok(NamespaceIdentities {
        mnt: identity("mnt")?,
        pid: identity("pid")?,
        net: identity("net")?,
        ipc: identity("ipc")?,
        user: identity("user")?,
    })
}

fn readiness_reason_to_containment(reason: Option<&str>) -> ContainmentError {
    match reason {
        Some("cgroup_binding_mismatch") => ContainmentError::CgroupBindingMismatch,
        Some("no_new_privs_missing") => ContainmentError::NoNewPrivilegesMissing,
        Some("capability_set_not_empty") => ContainmentError::CapabilitySetNotEmpty,
        Some("apparmor_profile_mismatch") => ContainmentError::AppArmorProfileMismatch,
        Some("seccomp_unavailable") => ContainmentError::SeccompUnavailable,
        Some("namespace_isolation_failed") => ContainmentError::NamespaceIsolationFailed,
        Some("landlock_abi_too_old") => ContainmentError::LandlockAbiTooOld,
        Some("landlock_apply_failed") => ContainmentError::LandlockApplyFailed,
        Some("control_channel_lost") => ContainmentError::ControlChannelLost,
        _ => ContainmentError::ContainmentAttestationFailed,
    }
}

struct UnavailableCapsuleUnitBackend;

impl CapsuleUnitBackend for UnavailableCapsuleUnitBackend {
    fn start(
        &self,
        _plan: &ContainmentPlan,
        _control_fd: Option<std::os::fd::OwnedFd>,
    ) -> Result<StartedCapsuleUnit, ContainmentError> {
        Err(ContainmentError::SystemdUnavailable)
    }

    fn inspect(&self, _unit: &StartedCapsuleUnit) -> Result<CapsuleUnitStatus, ContainmentError> {
        Err(ContainmentError::SystemdUnavailable)
    }

    fn verify_worker_tree_quiescent(
        &self,
        _unit: &StartedCapsuleUnit,
        _status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError> {
        Err(ContainmentError::SystemdUnavailable)
    }

    fn stop(&self, _unit: &StartedCapsuleUnit) -> Result<(), ContainmentError> {
        Err(ContainmentError::SystemdUnavailable)
    }

    fn list_stale_bear_units(&self) -> Result<Vec<StartedCapsuleUnit>, ContainmentError> {
        Err(ContainmentError::SystemdUnavailable)
    }

    fn inspect_apparmor_label(
        &self,
        _status: &CapsuleUnitStatus,
    ) -> Result<String, ContainmentError> {
        Err(ContainmentError::SystemdUnavailable)
    }
}

#[cfg(test)]
pub(crate) struct IsolatedTestReadinessVerifier;

#[cfg(test)]
struct IsolatedTestReadinessSession;

#[cfg(test)]
struct IsolatedTestControlGuard;

#[cfg(test)]
impl CapsuleControlGuard for IsolatedTestControlGuard {
    fn await_completion(
        &mut self,
        plan: &ContainmentPlan,
    ) -> Result<CapsuleCompletion, ContainmentError> {
        Ok(CapsuleCompletion {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: plan.capsule_uid.as_str().to_string(),
            spec_digest: plan.spec_digest.clone(),
            status: crate::runtime::capsule_protocol::CompletionStatus::Exited,
            exit_code: Some(0),
            signal: None,
        })
    }

    fn finalize(&mut self, _plan: &ContainmentPlan) -> Result<(), ContainmentError> {
        Ok(())
    }
}

#[cfg(test)]
impl CapsuleReadinessSession for IsolatedTestReadinessSession {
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
        Ok(Box::new(IsolatedTestControlGuard))
    }
}

#[cfg(test)]
impl CapsuleReadinessVerifier for IsolatedTestReadinessVerifier {
    fn prepare(
        &self,
        _plan: &ContainmentPlan,
        _control: UnixStream,
    ) -> Result<Box<dyn CapsuleReadinessSession>, ContainmentError> {
        Ok(Box::new(IsolatedTestReadinessSession))
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct IsolatedTestCapsuleUnitBackend {
    pub launched_units: Arc<Mutex<Vec<String>>>,
    pub stopped_units: Arc<Mutex<Vec<String>>>,
}

#[cfg(test)]
impl IsolatedTestCapsuleUnitBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
impl CapsuleUnitBackend for IsolatedTestCapsuleUnitBackend {
    fn start(
        &self,
        plan: &ContainmentPlan,
        _control_fd: Option<std::os::fd::OwnedFd>,
    ) -> Result<StartedCapsuleUnit, ContainmentError> {
        let unit_name = format!("bear-worker-{}.service", plan.spec_digest);
        self.launched_units.lock().unwrap().push(unit_name.clone());
        Ok(StartedCapsuleUnit {
            unit_name,
            object_path: "/org/freedesktop/systemd1/job/test".to_string(),
        })
    }

    fn inspect(&self, unit: &StartedCapsuleUnit) -> Result<CapsuleUnitStatus, ContainmentError> {
        Ok(CapsuleUnitStatus {
            unit_name: unit.unit_name.clone(),
            active_state: "active".to_string(),
            sub_state: "running".to_string(),
            control_group: "/sys/fs/cgroup/system.slice/test".to_string(),
            main_pid: std::process::id(),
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
        Ok(())
    }

    fn stop(&self, unit: &StartedCapsuleUnit) -> Result<(), ContainmentError> {
        self.stopped_units
            .lock()
            .unwrap()
            .push(unit.unit_name.clone());
        Ok(())
    }

    fn list_stale_bear_units(&self) -> Result<Vec<StartedCapsuleUnit>, ContainmentError> {
        Ok(Vec::new())
    }

    fn inspect_apparmor_label(
        &self,
        _status: &CapsuleUnitStatus,
    ) -> Result<String, ContainmentError> {
        Ok("bear-worker-v1 (enforce)".to_string())
    }

    fn is_isolated_test(&self) -> bool {
        true
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SupervisorAppArmorAttestation {
    pub attested: bool,
    pub profile: String,
    pub mode: String,
    pub pid: u32,
    pub raw_label: String,
}

struct CapsuleRecord {
    requester_uid: RequesterUid,
    requester_instance_uid: RequesterInstanceUid,
    state: ContainmentState,
    workspace: Option<MaterializedWorkspace>,
    plan: Option<ContainmentPlan>,
    unit: Option<StartedCapsuleUnit>,
    supervisor_pid: Option<u32>,
    process_binding: Option<ProcessBinding>,
    control_guard: Option<Box<dyn CapsuleControlGuard>>,
    apparmor_attestation: Option<SupervisorAppArmorAttestation>,
}

impl fmt::Debug for CapsuleRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CapsuleRecord")
            .field("requester_uid", &self.requester_uid)
            .field("requester_instance_uid", &self.requester_instance_uid)
            .field("state", &self.state)
            .field(
                "workspace",
                &self
                    .workspace
                    .as_ref()
                    .map(|workspace| &workspace.materialization_uid),
            )
            .field("plan", &self.plan.as_ref().map(|plan| &plan.spec_digest))
            .field("unit", &self.unit.as_ref().map(|unit| &unit.unit_name))
            .field(
                "process_binding",
                &self
                    .process_binding
                    .as_ref()
                    .map(|binding| &binding.binding_uid),
            )
            .finish()
    }
}

pub struct CapsuleManager {
    host_capabilities: HostContainmentCapabilities,
    profile: ContainmentProfile,
    workspace_materializer: Box<dyn WorkspaceMaterializer>,
    unit_backend: Box<dyn CapsuleUnitBackend>,
    readiness_verifier: Box<dyn CapsuleReadinessVerifier>,
    capsule_init_source: Option<PathBuf>,
    event_bus: Arc<EventBus>,
    records: HashMap<CapsuleUid, CapsuleRecord>,
    retired_capsules: HashSet<CapsuleUid>,
    runtime_epoch_uid: String,
    expected_peer_uid: u32,
    next_binding_uid: u64,
    reconciled: bool,
    lockdown: bool,
    attempted_launches: u64,
}

impl CapsuleManager {
    pub fn for_runtime(event_bus: Arc<EventBus>) -> Self {
        let host_capabilities = LinuxContainmentProbe::new().probe();
        let unit_backend: Box<dyn CapsuleUnitBackend> =
            match LinuxSystemdCapsuleBackend::connect_user() {
                Ok(backend) => Box::new(backend),
                Err(_) => Box::new(UnavailableCapsuleUnitBackend),
            };

        Self::with_components(
            host_capabilities,
            strict_offline_v1_profile()
                .expect("the repository-owned strict containment profile must be valid"),
            Box::new(GitWorkspaceMaterializer::default()),
            unit_backend,
            Box::new(UnixControlReadinessVerifier),
            find_capsule_init_source(),
            event_bus,
            current_effective_uid(),
            new_runtime_epoch_uid(),
        )
    }

    /// Construct a test-only CapsuleManager using an isolated in-memory unit backend.
    /// Never connects to or interacts with the host systemd bus.
    #[cfg(test)]
    pub fn for_test(event_bus: Arc<EventBus>) -> Self {
        Self::for_test_with_backend(
            event_bus,
            Box::new(IsolatedTestCapsuleUnitBackend::default()),
        )
    }

    /// Construct a test-only CapsuleManager with an injected unit backend.
    #[cfg(test)]
    pub fn for_test_with_backend(
        event_bus: Arc<EventBus>,
        backend: Box<dyn CapsuleUnitBackend>,
    ) -> Self {
        let host_capabilities = HostContainmentCapabilities {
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
        };

        Self::with_components(
            host_capabilities,
            strict_offline_v1_profile()
                .expect("the repository-owned strict containment profile must be valid"),
            Box::new(GitWorkspaceMaterializer::default()),
            backend,
            Box::new(IsolatedTestReadinessVerifier),
            find_capsule_init_source(),
            event_bus,
            current_effective_uid(),
            new_runtime_epoch_uid(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_components(
        host_capabilities: HostContainmentCapabilities,
        profile: ContainmentProfile,
        workspace_materializer: Box<dyn WorkspaceMaterializer>,
        unit_backend: Box<dyn CapsuleUnitBackend>,
        readiness_verifier: Box<dyn CapsuleReadinessVerifier>,
        capsule_init_source: Option<PathBuf>,
        event_bus: Arc<EventBus>,
        expected_peer_uid: u32,
        runtime_epoch_uid: String,
    ) -> Self {
        Self {
            host_capabilities,
            profile,
            workspace_materializer,
            unit_backend,
            readiness_verifier,
            capsule_init_source,
            event_bus,
            records: HashMap::new(),
            retired_capsules: HashSet::new(),
            runtime_epoch_uid,
            expected_peer_uid,
            next_binding_uid: 1,
            reconciled: false,
            lockdown: false,
            attempted_launches: 0,
        }
    }

    pub fn attempted_launches(&self) -> u64 {
        self.attempted_launches
    }

    pub fn host_capabilities(&self) -> &HostContainmentCapabilities {
        &self.host_capabilities
    }

    pub fn is_reconciled(&self) -> bool {
        self.reconciled
    }

    pub fn is_lockdown(&self) -> bool {
        self.lockdown
    }

    pub fn runtime_epoch_uid(&self) -> &str {
        &self.runtime_epoch_uid
    }

    pub fn is_isolated_test(&self) -> bool {
        self.unit_backend.is_isolated_test()
    }

    pub fn state(&self, capsule_uid: &CapsuleUid) -> Option<ContainmentState> {
        self.records.get(capsule_uid).map(|record| record.state)
    }

    pub fn process_binding(&self, capsule_uid: &CapsuleUid) -> Option<&ProcessBinding> {
        self.records
            .get(capsule_uid)
            .and_then(|record| record.process_binding.as_ref())
    }

    pub fn supervisor_apparmor_attestation(
        &self,
        capsule_uid: &CapsuleUid,
    ) -> Option<&SupervisorAppArmorAttestation> {
        self.records
            .get(capsule_uid)
            .and_then(|record| record.apparmor_attestation.as_ref())
    }

    pub fn supervisor_pid(&self, capsule_uid: &CapsuleUid) -> Option<u32> {
        self.records
            .get(capsule_uid)
            .and_then(|record| record.supervisor_pid)
    }

    #[cfg(test)]
    pub(crate) fn workspace_root_for_test(&self, capsule_uid: &CapsuleUid) -> Option<PathBuf> {
        self.records
            .get(capsule_uid)
            .and_then(|record| record.workspace.as_ref())
            .map(|workspace| workspace.root.clone())
    }

    #[cfg(test)]
    pub(crate) fn set_readiness_verifier_for_test(
        &mut self,
        readiness_verifier: Box<dyn CapsuleReadinessVerifier>,
    ) {
        self.readiness_verifier = readiness_verifier;
    }

    #[cfg(test)]
    pub fn set_capsule_init_source_for_test(&mut self, source: PathBuf) {
        self.capsule_init_source = Some(source);
    }

    pub fn active_count(&self) -> usize {
        self.records
            .values()
            .filter(|record| record.state == ContainmentState::Active)
            .count()
    }

    pub fn reconcile_stale_units(&mut self) -> Result<(), ContainmentError> {
        if self.reconciled {
            return Ok(());
        }

        let stale = match self.unit_backend.list_stale_bear_units() {
            Ok(units) => units,
            Err(error) => {
                self.event_bus
                    .publish(&RuntimeEvent::ContainmentControlUnavailable {
                        control: "systemd".to_string(),
                        reason_code: containment_reason_code(error).to_string(),
                    });
                return Err(error);
            }
        };

        for unit in stale {
            if let Err(error) = self.unit_backend.stop(&unit) {
                self.event_bus
                    .publish(&RuntimeEvent::ContainmentControlUnavailable {
                        control: "systemd".to_string(),
                        reason_code: containment_reason_code(error).to_string(),
                    });
                return Err(error);
            }

            if let Some(capsule_uid) = capsule_uid_from_unit_name(&unit.unit_name) {
                self.retired_capsules.insert(capsule_uid);
            }
            self.event_bus
                .publish(&RuntimeEvent::StaleCapsuleReconciled {
                    unit_name: unit.unit_name,
                    reason_code: containment_reason_code(ContainmentError::StaleCapsule)
                        .to_string(),
                });
        }

        self.reconciled = true;
        Ok(())
    }

    pub fn launch(
        &mut self,
        request: CapsuleLaunchRequest,
    ) -> Result<CapsuleHandle, ContainmentError> {
        self.launch_internal(request, None)
    }

    pub fn launch_with_context(
        &mut self,
        request: CapsuleLaunchRequest,
        context: WorkerContextBundle,
    ) -> Result<CapsuleHandle, ContainmentError> {
        context
            .validate_for(
                &request.workspace_source.source_id,
                &request.workspace_source.revision,
            )
            .map_err(|_| ContainmentError::WorkerContextInvalid)?;
        self.launch_internal(request, Some(context))
    }

    fn launch_internal(
        &mut self,
        request: CapsuleLaunchRequest,
        context: Option<WorkerContextBundle>,
    ) -> Result<CapsuleHandle, ContainmentError> {
        self.attempted_launches = self.attempted_launches.saturating_add(1);
        let capsule_uid = request.capsule_uid.clone();
        let requester_uid = request.requester_uid.clone();

        if self.lockdown {
            self.publish_launch_rejected(
                &capsule_uid,
                &requester_uid,
                ContainmentError::AuthorityLockdown,
            );
            return Err(ContainmentError::AuthorityLockdown);
        }
        if !self.reconciled {
            self.publish_launch_rejected(
                &capsule_uid,
                &requester_uid,
                ContainmentError::StaleCapsule,
            );
            return Err(ContainmentError::StaleCapsule);
        }
        if self.records.contains_key(&capsule_uid) || self.retired_capsules.contains(&capsule_uid) {
            self.publish_launch_rejected(
                &capsule_uid,
                &requester_uid,
                ContainmentError::StaleCapsule,
            );
            return Err(ContainmentError::StaleCapsule);
        }

        self.event_bus
            .publish(&RuntimeEvent::CapsuleLaunchRequested {
                capsule_uid: capsule_uid.as_str().to_string(),
                requester_uid: requester_uid.as_str().to_string(),
                profile_id: self.profile.profile_id.as_str().to_string(),
                profile_version: STRICT_PROFILE_VERSION,
            });

        self.records.insert(
            capsule_uid.clone(),
            CapsuleRecord {
                requester_uid: request.requester_uid.clone(),
                requester_instance_uid: request.requester_instance_uid.clone(),
                state: ContainmentState::Planned,
                workspace: None,
                plan: None,
                unit: None,
                supervisor_pid: None,
                process_binding: None,
                control_guard: None,
                apparmor_attestation: None,
            },
        );
        self.transition(&capsule_uid, ContainmentState::Compiling)?;

        let workspace = match self
            .workspace_materializer
            .materialize(&capsule_uid, &request.workspace_source)
        {
            Ok(workspace) => workspace,
            Err(error) => return self.fail_launch(&capsule_uid, error),
        };
        self.records
            .get_mut(&capsule_uid)
            .expect("capsule record inserted above")
            .workspace = Some(workspace.clone());

        let capsule_init_source = match self.capsule_init_source.as_ref() {
            Some(source) => source,
            None => {
                return self.fail_launch(&capsule_uid, ContainmentError::ContainmentFeatureMissing);
            }
        };
        if let Err(error) = self
            .workspace_materializer
            .stage_capsule_supervisor(&workspace, capsule_init_source)
        {
            return self.fail_launch(&capsule_uid, error);
        }

        if let Some(target) = request.agent_target {
            match target {
                crate::runtime::agent_adapter::AgentKind::Hermes => {
                    if crate::runtime::agent_adapter::HermesAgentAdapter::stage_hermes_runtime(
                        &workspace.root,
                    )
                    .is_err()
                    {
                        return self.fail_launch(
                            &capsule_uid,
                            ContainmentError::WorkspaceMaterializationFailed,
                        );
                    }
                }
                crate::runtime::agent_adapter::AgentKind::Ollama => {
                    let spool_dir = workspace.root.join(".bear-runtime/broker");
                    if fs::create_dir_all(spool_dir.join("requests")).is_err()
                        || fs::create_dir_all(spool_dir.join("responses")).is_err()
                    {
                        return self.fail_launch(
                            &capsule_uid,
                            ContainmentError::WorkspaceMaterializationFailed,
                        );
                    }
                }
                crate::runtime::agent_adapter::AgentKind::ClaudeCode
                | crate::runtime::agent_adapter::AgentKind::Codex => {
                    return self
                        .fail_launch(&capsule_uid, ContainmentError::ContainmentFeatureMissing);
                }
            }
        }

        if request
            .argv
            .iter()
            .any(|arg| arg.contains("worker_fixture.py"))
        {
            let target_fixture = workspace
                .root
                .join("crates/bear-runtime/tests/fixtures/containment/worker_fixture.py");
            if !target_fixture.is_file() {
                return self.fail_launch(
                    &capsule_uid,
                    ContainmentError::WorkspaceMaterializationFailed,
                );
            }
        }

        let context_binding = if let Some(context) = context.as_ref() {
            match self
                .workspace_materializer
                .stage_worker_context(&workspace, context)
            {
                Ok(staged) => Some(WorkerContextBindingSpec {
                    host_source: staged.host_source,
                    capsule_target: staged.capsule_target,
                    context_digest: staged.context_digest,
                }),
                Err(error) => return self.fail_launch(&capsule_uid, error),
            }
        } else {
            None
        };

        let spec = WorkerCapsuleSpec {
            capsule_uid: capsule_uid.clone(),
            workspace: WorkspaceBindingSpec {
                source_identity: request.workspace_source.source_id.clone(),
                source_revision: workspace.source_revision.clone(),
                materialization_identity: workspace.materialization_uid.clone(),
                host_materialized_root: workspace.root.clone(),
            },
            executable: request.executable,
            argv: request.argv,
            working_directory: request.working_directory,
            requested_environment_keys: request.requested_environment_keys,
            resource_budget: request.resource_budget,
        };

        let plan = match ContainmentCompiler::compile_with_context(
            &self.profile,
            &self.host_capabilities,
            &spec,
            context_binding,
        ) {
            Ok(plan) => plan,
            Err(error) => return self.fail_launch(&capsule_uid, error),
        };
        self.records
            .get_mut(&capsule_uid)
            .expect("capsule record inserted above")
            .plan = Some(plan.clone());

        let (host_control, service_control) = match UnixStream::pair() {
            Ok(pair) => pair,
            Err(_) => return self.fail_launch(&capsule_uid, ContainmentError::ControlChannelLost),
        };
        let mut readiness_session = match self.readiness_verifier.prepare(&plan, host_control) {
            Ok(session) => session,
            Err(error) => return self.fail_launch(&capsule_uid, error),
        };

        self.transition(&capsule_uid, ContainmentState::Launching)?;
        let unit = match self.unit_backend.start(&plan, Some(service_control.into())) {
            Ok(unit) => unit,
            Err(error) => return self.fail_launch(&capsule_uid, error),
        };
        self.records
            .get_mut(&capsule_uid)
            .expect("capsule record inserted above")
            .unit = Some(unit.clone());

        self.event_bus.publish(&RuntimeEvent::CapsuleStarted {
            capsule_uid: capsule_uid.as_str().to_string(),
            unit_name: unit.unit_name.clone(),
            profile_id: self.profile.profile_id.as_str().to_string(),
            profile_version: STRICT_PROFILE_VERSION,
        });

        self.transition(&capsule_uid, ContainmentState::Attesting)?;
        let status = match self.unit_backend.inspect(&unit) {
            Ok(status) => status,
            Err(error) => return self.fail_launch(&capsule_uid, error),
        };

        if status.unit_name != unit.unit_name
            || status.control_group.is_empty()
            || status.main_pid == 0
        {
            return self.fail_launch(&capsule_uid, ContainmentError::ContainmentAttestationFailed);
        }

        if let Err(error) = readiness_session.attest(&plan, &unit, &status) {
            return self.fail_launch(&capsule_uid, error);
        }

        let status = match self.unit_backend.inspect(&unit) {
            Ok(s) => s,
            Err(e) => return self.fail_launch(&capsule_uid, e),
        };

        let mut apparmor_attestation = None;
        if !plan.apparmor_profile.is_empty() {
            let raw_attr = match self.unit_backend.inspect_apparmor_label(&status) {
                Ok(raw) => raw,
                Err(error) => return self.fail_launch(&capsule_uid, error),
            };
            let trimmed = raw_attr.trim();
            if !verify_apparmor_label(trimmed, &plan.apparmor_profile) {
                return self.fail_launch(&capsule_uid, ContainmentError::AppArmorProfileMismatch);
            }
            let mode = if trimmed.ends_with("(enforce)")
                || (!trimmed.contains('(') && trimmed == plan.apparmor_profile)
            {
                "enforce".to_string()
            } else if trimmed.ends_with("(complain)") {
                "complain".to_string()
            } else {
                "unknown".to_string()
            };
            if mode != "enforce" {
                return self.fail_launch(&capsule_uid, ContainmentError::AppArmorProfileMismatch);
            }
            apparmor_attestation = Some(SupervisorAppArmorAttestation {
                attested: true,
                profile: plan.apparmor_profile.clone(),
                mode,
                pid: status.main_pid,
                raw_label: trimmed.to_string(),
            });
        }

        let control_guard = match readiness_session.activate(&plan) {
            Ok(guard) => guard,
            Err(error) => return self.fail_launch(&capsule_uid, error),
        };

        let binding_uid = match ProcessBindingUid::new(format!(
            "binding-{}-{}",
            self.runtime_epoch_uid, self.next_binding_uid
        )) {
            Ok(binding_uid) => binding_uid,
            Err(error) => return self.fail_launch(&capsule_uid, error),
        };
        self.next_binding_uid = self.next_binding_uid.saturating_add(1);
        let mut binding = match ProcessBinding::new(
            binding_uid.clone(),
            capsule_uid.clone(),
            request.requester_uid.clone(),
            request.requester_instance_uid,
            self.runtime_epoch_uid.clone(),
            self.expected_peer_uid,
            status.control_group.clone(),
        ) {
            Ok(binding) => binding,
            Err(error) => return self.fail_launch(&capsule_uid, error),
        };
        if let Err(error) =
            binding.bind_communication_plan(&plan.communication_plan, &plan.spec_digest)
        {
            return self.fail_launch(&capsule_uid, error);
        }

        {
            let record = self
                .records
                .get_mut(&capsule_uid)
                .expect("capsule record inserted above");
            record.process_binding = Some(binding);
            record.control_guard = Some(control_guard);
            record.apparmor_attestation = apparmor_attestation;
            record.supervisor_pid = Some(status.main_pid);
        }
        self.transition(&capsule_uid, ContainmentState::Active)?;

        self.event_bus.publish(&RuntimeEvent::ProcessBound {
            binding_uid: binding_uid.as_str().to_string(),
            capsule_uid: capsule_uid.as_str().to_string(),
            requester_uid: requester_uid.as_str().to_string(),
        });
        self.event_bus.publish(&RuntimeEvent::CapsuleReady {
            capsule_uid: capsule_uid.as_str().to_string(),
            process_binding_uid: binding_uid.as_str().to_string(),
            requester_uid: requester_uid.as_str().to_string(),
            profile_id: self.profile.profile_id.as_str().to_string(),
            profile_version: STRICT_PROFILE_VERSION,
        });

        Ok(CapsuleHandle {
            capsule_uid,
            process_binding_uid: binding_uid,
            profile_id: STRICT_OFFLINE_PROFILE_ID.to_string(),
            profile_version: STRICT_PROFILE_VERSION,
        })
    }

    pub fn collect_result(
        &mut self,
        capsule_uid: &CapsuleUid,
    ) -> Result<WorkerResultProposal, ContainmentError> {
        if self.retired_capsules.contains(capsule_uid) {
            return Err(ContainmentError::StaleCapsule);
        }

        let (state, plan, workspace) = {
            let record = self
                .records
                .get(capsule_uid)
                .ok_or(ContainmentError::StaleCapsule)?;
            (
                record.state,
                record
                    .plan
                    .clone()
                    .ok_or(ContainmentError::InvalidCapsuleSpec)?,
                record
                    .workspace
                    .clone()
                    .ok_or(ContainmentError::WorkspaceIdentityMismatch)?,
            )
        };
        if state != ContainmentState::Active {
            return Err(ContainmentError::CapsuleNotActive);
        }

        let mut control_guard = self
            .records
            .get_mut(capsule_uid)
            .and_then(|record| record.control_guard.take())
            .ok_or(ContainmentError::ControlChannelLost)?;

        if let Err(error) = control_guard.await_completion(&plan) {
            if let Some(record) = self.records.get_mut(capsule_uid) {
                record.control_guard = Some(control_guard);
            }
            let stop_result = self.stop(capsule_uid, "worker_completion_failed");
            return match stop_result {
                Ok(()) => Err(error),
                Err(stop_error) => Err(stop_error),
            };
        }

        if let Some(record) = self.records.get_mut(capsule_uid) {
            record.process_binding.take();
        }

        let unit = self
            .records
            .get(capsule_uid)
            .and_then(|record| record.unit.clone())
            .ok_or(ContainmentError::ContainmentAttestationFailed)?;
        let status = match self.unit_backend.inspect(&unit) {
            Ok(status) => status,
            Err(error) => {
                if let Some(record) = self.records.get_mut(capsule_uid) {
                    record.control_guard = Some(control_guard);
                }
                let stop_result = self.stop(capsule_uid, "worker_quiescence_check_failed");
                return match stop_result {
                    Ok(()) => Err(error),
                    Err(stop_error) => Err(stop_error),
                };
            }
        };
        if let Err(error) = self
            .unit_backend
            .verify_worker_tree_quiescent(&unit, &status)
        {
            if let Some(record) = self.records.get_mut(capsule_uid) {
                record.control_guard = Some(control_guard);
            }
            let stop_result = self.stop(capsule_uid, "worker_tree_not_quiescent");
            return match stop_result {
                Ok(()) => Err(error),
                Err(stop_error) => Err(stop_error),
            };
        }

        let result = self
            .workspace_materializer
            .collect_worker_result(&workspace);
        let finalization = control_guard.finalize(&plan);

        if let Some(record) = self.records.get_mut(capsule_uid) {
            record.control_guard = Some(control_guard);
        }

        let stop_result = self.stop(capsule_uid, "worker_completed");

        if let Err(error) = finalization {
            return Err(error);
        }
        if let Err(error) = stop_result {
            return Err(error);
        }

        result
    }

    pub fn stop(
        &mut self,
        capsule_uid: &CapsuleUid,
        reason_code: &str,
    ) -> Result<(), ContainmentError> {
        if self.retired_capsules.contains(capsule_uid) {
            return Ok(());
        }

        let state = self
            .records
            .get(capsule_uid)
            .map(|record| record.state)
            .ok_or(ContainmentError::StaleCapsule)?;

        match state {
            ContainmentState::Terminated => return Ok(()),
            ContainmentState::Active | ContainmentState::Quarantined => {
                self.transition(capsule_uid, ContainmentState::Terminating)?;
            }
            ContainmentState::Terminating => {}
            _ => return Err(ContainmentError::CapsuleNotActive),
        }

        {
            let record = self
                .records
                .get_mut(capsule_uid)
                .expect("capsule record exists");
            record.process_binding.take();
        }

        self.event_bus
            .publish(&RuntimeEvent::CapsuleTerminationRequested {
                capsule_uid: capsule_uid.as_str().to_string(),
                reason_code: reason_code.to_string(),
            });

        let (unit, workspace) = {
            let record = self
                .records
                .get(capsule_uid)
                .expect("capsule record exists");
            (record.unit.clone(), record.workspace.clone())
        };

        if let Some(unit) = unit {
            if let Err(error) = self.unit_backend.stop(&unit) {
                // If systemd cannot complete the requested stop, close the
                // authenticated control relationship as a fail-closed
                // fallback so the supervisor cannot keep a worker alive.
                if let Some(record) = self.records.get_mut(capsule_uid) {
                    record.control_guard.take();
                }
                return Err(error);
            }
        }

        // Keep the authenticated control relationship alive until systemd
        // has completed the intentional unit stop. Dropping it earlier is
        // indistinguishable from an unexpected controller failure to the
        // capsule supervisor and turns a normal stop into a failed unit.
        if let Some(record) = self.records.get_mut(capsule_uid) {
            record.control_guard.take();
        }

        if let Some(workspace) = workspace {
            self.workspace_materializer.destroy(&workspace)?;
        }

        if let Some(record) = self.records.get_mut(capsule_uid) {
            record.unit = None;
            record.workspace = None;
            record.control_guard = None;
        }
        self.transition(capsule_uid, ContainmentState::Terminated)?;
        self.retired_capsules.insert(capsule_uid.clone());
        self.event_bus.publish(&RuntimeEvent::CapsuleTerminated {
            capsule_uid: capsule_uid.as_str().to_string(),
            reason_code: reason_code.to_string(),
        });
        Ok(())
    }

    pub fn quarantine_requester(
        &mut self,
        requester_uid: &RequesterUid,
    ) -> Result<(), ContainmentError> {
        let affected: Vec<CapsuleUid> = self
            .records
            .iter()
            .filter_map(|(capsule_uid, record)| {
                (record.requester_uid == *requester_uid
                    && matches!(
                        record.state,
                        ContainmentState::Active | ContainmentState::Quarantined
                    ))
                .then(|| capsule_uid.clone())
            })
            .collect();

        for capsule_uid in affected {
            if self.state(&capsule_uid) == Some(ContainmentState::Active) {
                self.transition(&capsule_uid, ContainmentState::Quarantined)?;
                self.event_bus.publish(&RuntimeEvent::CapsuleQuarantined {
                    capsule_uid: capsule_uid.as_str().to_string(),
                    requester_uid: requester_uid.as_str().to_string(),
                    reason_code: containment_reason_code(ContainmentError::RequesterQuarantined)
                        .to_string(),
                });
            }
            self.stop(&capsule_uid, "requester_quarantined")?;
        }
        Ok(())
    }

    pub fn enter_lockdown(&mut self) -> Result<(), ContainmentError> {
        self.lockdown = true;
        let capsules: Vec<CapsuleUid> = self
            .records
            .iter()
            .filter_map(|(capsule_uid, record)| {
                matches!(
                    record.state,
                    ContainmentState::Active
                        | ContainmentState::Quarantined
                        | ContainmentState::Terminating
                )
                .then(|| capsule_uid.clone())
            })
            .collect();

        for capsule_uid in capsules {
            self.stop(&capsule_uid, "authority_lockdown")?;
        }
        Ok(())
    }

    pub fn shutdown_all(&mut self) -> Result<(), ContainmentError> {
        self.lockdown = true;
        let capsules: Vec<CapsuleUid> = self
            .records
            .iter()
            .filter_map(|(capsule_uid, record)| {
                matches!(
                    record.state,
                    ContainmentState::Active
                        | ContainmentState::Quarantined
                        | ContainmentState::Terminating
                )
                .then(|| capsule_uid.clone())
            })
            .collect();

        let mut first_error = None;
        for capsule_uid in capsules {
            if let Err(error) = self.stop(&capsule_uid, "runtime_shutdown") {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn transition(
        &mut self,
        capsule_uid: &CapsuleUid,
        next: ContainmentState,
    ) -> Result<(), ContainmentError> {
        self.records
            .get_mut(capsule_uid)
            .ok_or(ContainmentError::StaleCapsule)?
            .state
            .transition_to(next)
    }

    fn fail_launch(
        &mut self,
        capsule_uid: &CapsuleUid,
        error: ContainmentError,
    ) -> Result<CapsuleHandle, ContainmentError> {
        let requester_uid = self
            .records
            .get(capsule_uid)
            .map(|record| record.requester_uid.clone())
            .ok_or(error)?;

        self.publish_launch_rejected(capsule_uid, &requester_uid, error);

        if let Some(record) = self.records.get_mut(capsule_uid) {
            record.process_binding.take();
            record.control_guard.take();
            if record
                .state
                .can_transition_to(ContainmentState::FailedClosed)
            {
                record.state.transition_to(ContainmentState::FailedClosed)?;
            }
        }

        let (unit, workspace) = {
            let record = self.records.get(capsule_uid).ok_or(error)?;
            (record.unit.clone(), record.workspace.clone())
        };

        let mut cleanup_error = None;
        if let Some(unit) = unit {
            if let Err(stop_error) = self.unit_backend.stop(&unit) {
                cleanup_error = Some(stop_error);
            }
        }
        if let Some(workspace) = workspace {
            if let Err(destroy_error) = self.workspace_materializer.destroy(&workspace) {
                cleanup_error.get_or_insert(destroy_error);
            }
        }

        if let Some(cleanup_error) = cleanup_error {
            self.event_bus
                .publish(&RuntimeEvent::ContainmentControlUnavailable {
                    control: "capsule_cleanup".to_string(),
                    reason_code: containment_reason_code(cleanup_error).to_string(),
                });
            return Err(cleanup_error);
        }

        if let Some(record) = self.records.get_mut(capsule_uid) {
            record.unit = None;
            record.workspace = None;
        }
        self.transition(capsule_uid, ContainmentState::Terminated)?;
        self.retired_capsules.insert(capsule_uid.clone());
        self.event_bus.publish(&RuntimeEvent::CapsuleTerminated {
            capsule_uid: capsule_uid.as_str().to_string(),
            reason_code: containment_reason_code(error).to_string(),
        });

        Err(error)
    }

    fn publish_launch_rejected(
        &self,
        capsule_uid: &CapsuleUid,
        requester_uid: &RequesterUid,
        error: ContainmentError,
    ) {
        self.event_bus
            .publish(&RuntimeEvent::CapsuleLaunchRejected {
                capsule_uid: capsule_uid.as_str().to_string(),
                requester_uid: requester_uid.as_str().to_string(),
                profile_id: self.profile.profile_id.as_str().to_string(),
                profile_version: STRICT_PROFILE_VERSION,
                reason_code: containment_reason_code(error).to_string(),
            });
    }
}

pub(crate) fn find_capsule_init_from(current: &std::path::Path) -> Option<PathBuf> {
    let parent = current.parent()?;
    let mut candidates: Vec<PathBuf> = vec![
        parent.join("bear-capsule-init"),
        parent.join("bear_capsule_init"),
    ];
    if let Some(grandparent) = parent.parent() {
        candidates.push(grandparent.join("bear-capsule-init"));
        candidates.push(grandparent.join("bear_capsule_init"));
    }

    for candidate in candidates {
        let canonical = match fs::canonicalize(&candidate) {
            Ok(path) => path,
            Err(_) => continue,
        };
        let metadata = match fs::metadata(&canonical) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
            return Some(canonical);
        }
    }

    None
}

pub(crate) fn find_capsule_init_source() -> Option<PathBuf> {
    let current = std::env::current_exe().ok()?;
    find_capsule_init_from(&current)
}

fn capsule_uid_from_unit_name(unit_name: &str) -> Option<CapsuleUid> {
    let value = unit_name
        .strip_prefix("bear-worker-")?
        .strip_suffix(".service")?;
    CapsuleUid::new(value).ok()
}

fn new_runtime_epoch_uid() -> String {
    let sequence = NEXT_RUNTIME_EPOCH.fetch_add(1, Ordering::Relaxed);
    format!("runtime-{}-{sequence}", std::process::id())
}

#[cfg(target_os = "linux")]
fn current_effective_uid() -> u32 {
    // SAFETY: geteuid has no arguments and no memory safety preconditions.
    unsafe { libc::geteuid() }
}

#[cfg(not(target_os = "linux"))]
fn current_effective_uid() -> u32 {
    0
}

pub(crate) fn verify_apparmor_label(attr: &str, expected_profile: &str) -> bool {
    let trimmed = attr.trim();
    if trimmed.is_empty() {
        return false;
    }
    let (profile_part, mode_part) = if let Some((profile, mode)) = trimmed.rsplit_once(' ') {
        if mode.starts_with('(') && mode.ends_with(')') {
            (profile, Some(mode))
        } else {
            (trimmed, None)
        }
    } else {
        (trimmed, None)
    };

    if let Some(mode) = mode_part {
        if mode != "(enforce)" {
            return false;
        }
    }

    // Exact profile match directly or as an exact member of a stacked label (//&)
    profile_part
        .split("//&")
        .any(|p| p.trim() == expected_profile)
}
