use crate::runtime::communication::WorkerCommunicationPlan;
use crate::runtime::containment::{
    CapsuleUid, ContainmentError, HostContainmentCapabilities, NetworkIsolationMode,
    ResourceBudget, WorkspaceAccessMode,
};
use crate::runtime::containment_profile::ContainmentProfile;
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Component, Path, PathBuf};

const MAX_ARG_COUNT: usize = 128;
const MAX_ARG_BYTES: usize = 4096;
const MAX_ENVIRONMENT_KEYS: usize = 32;
const MAX_IDENTITY_BYTES: usize = 256;
const PLAN_DOMAIN: &[u8] = b"BEAR-CONTAINMENT-PLAN-V1";
const STRICT_SECCOMP_PROFILE_ID: &str = "bear-worker-seccomp-v1";

const ALLOWED_ENVIRONMENT_KEYS: &[&str] = &[
    "CARGO_TERM_COLOR",
    "LANG",
    "LC_ALL",
    "PATH",
    "RUST_BACKTRACE",
    "TERM",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceBindingSpec {
    pub source_identity: String,
    pub source_revision: String,
    pub materialization_identity: String,
    pub host_materialized_root: PathBuf,
}

#[derive(Clone, Eq, PartialEq)]
pub struct WorkerCapsuleSpec {
    pub capsule_uid: CapsuleUid,
    pub workspace: WorkspaceBindingSpec,
    pub executable: PathBuf,
    pub argv: Vec<String>,
    pub working_directory: PathBuf,
    pub requested_environment_keys: Vec<String>,
    pub resource_budget: ResourceBudget,
}

impl fmt::Debug for WorkerCapsuleSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkerCapsuleSpec")
            .field("capsule_uid", &self.capsule_uid)
            .field("workspace", &self.workspace)
            .field("executable", &self.executable)
            .field("argv", &"[REDACTED]")
            .field("working_directory", &self.working_directory)
            .field(
                "requested_environment_keys",
                &self.requested_environment_keys,
            )
            .field("resource_budget", &self.resource_budget)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkerContextBindingSpec {
    pub host_source: PathBuf,
    pub capsule_target: PathBuf,
    pub context_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamespacePlan {
    pub isolate_mount: bool,
    pub isolate_pid: bool,
    pub isolate_network: bool,
    pub isolate_ipc: bool,
    pub restrict_worker_namespace_creation: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilesystemPlan {
    pub capsule_workspace_target: PathBuf,
    pub host_workspace_source: PathBuf,
    pub private_home: bool,
    pub private_tmp: bool,
    pub private_runtime: bool,
    pub private_filesystem_view: bool,
    pub host_home_visible: bool,
    pub host_git_metadata_writable: bool,
}

#[derive(Clone, Eq, PartialEq)]
pub struct ContainmentPlan {
    pub unit_name: String,
    pub capsule_uid: CapsuleUid,
    pub network_mode: NetworkIsolationMode,
    pub workspace_mode: WorkspaceAccessMode,
    pub workspace_source_identity: String,
    pub workspace_source_revision: String,
    pub workspace_materialization_identity: String,
    pub filesystem: FilesystemPlan,
    pub executable: PathBuf,
    pub argv: Vec<String>,
    pub working_directory: PathBuf,
    pub environment_keys: Vec<String>,
    pub resource_budget: ResourceBudget,
    pub apparmor_profile: String,
    pub minimum_landlock_abi: u32,
    pub seccomp_profile_id: String,
    pub require_no_new_privs: bool,
    pub require_empty_capability_sets: bool,
    pub namespaces: NamespacePlan,
    pub communication_plan: WorkerCommunicationPlan,
    pub context_binding: Option<WorkerContextBindingSpec>,
    pub spec_digest: String,
}

impl fmt::Debug for ContainmentPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ContainmentPlan")
            .field("unit_name", &self.unit_name)
            .field("capsule_uid", &self.capsule_uid)
            .field("network_mode", &self.network_mode)
            .field("workspace_mode", &self.workspace_mode)
            .field("workspace_source_identity", &self.workspace_source_identity)
            .field("workspace_source_revision", &self.workspace_source_revision)
            .field(
                "workspace_materialization_identity",
                &self.workspace_materialization_identity,
            )
            .field("filesystem", &self.filesystem)
            .field("executable", &self.executable)
            .field("argv", &"[REDACTED]")
            .field("working_directory", &self.working_directory)
            .field("environment_keys", &self.environment_keys)
            .field("resource_budget", &self.resource_budget)
            .field("apparmor_profile", &self.apparmor_profile)
            .field("minimum_landlock_abi", &self.minimum_landlock_abi)
            .field("seccomp_profile_id", &self.seccomp_profile_id)
            .field("require_no_new_privs", &self.require_no_new_privs)
            .field(
                "require_empty_capability_sets",
                &self.require_empty_capability_sets,
            )
            .field("namespaces", &self.namespaces)
            .field("communication_plan", &self.communication_plan)
            .field(
                "context_binding",
                &self
                    .context_binding
                    .as_ref()
                    .map(|binding| (&binding.capsule_target, &binding.context_digest)),
            )
            .field("spec_digest", &self.spec_digest)
            .finish()
    }
}

pub struct ContainmentCompiler;

impl ContainmentCompiler {
    pub fn compile(
        profile: &ContainmentProfile,
        host: &HostContainmentCapabilities,
        spec: &WorkerCapsuleSpec,
    ) -> Result<ContainmentPlan, ContainmentError> {
        Self::compile_with_context(profile, host, spec, None)
    }

    pub fn compile_with_context(
        profile: &ContainmentProfile,
        host: &HostContainmentCapabilities,
        spec: &WorkerCapsuleSpec,
        context_binding: Option<WorkerContextBindingSpec>,
    ) -> Result<ContainmentPlan, ContainmentError> {
        validate_host(profile, host)?;
        validate_spec(profile, spec)?;
        if let Some(binding) = context_binding.as_ref() {
            validate_context_binding(spec, binding)?;
        }

        let mut environment_keys = spec.requested_environment_keys.clone();
        environment_keys.sort();

        let unit_name = format!("bear-worker-{}.service", spec.capsule_uid.as_str());
        let namespaces = NamespacePlan {
            isolate_mount: true,
            isolate_pid: true,
            isolate_network: true,
            isolate_ipc: true,
            restrict_worker_namespace_creation: true,
        };
        let communication_plan = WorkerCommunicationPlan::strict_for_capsule(&spec.capsule_uid);
        communication_plan
            .validate_strict()
            .map_err(|_| ContainmentError::InvalidCapsuleSpec)?;

        let filesystem = FilesystemPlan {
            capsule_workspace_target: PathBuf::from("/workspace"),
            host_workspace_source: spec.workspace.host_materialized_root.clone(),
            private_home: profile.require_private_home,
            private_tmp: profile.require_private_tmp,
            private_runtime: profile.require_private_runtime,
            private_filesystem_view: profile.require_private_filesystem_view,
            host_home_visible: false,
            host_git_metadata_writable: false,
        };

        let mut plan = ContainmentPlan {
            unit_name,
            capsule_uid: spec.capsule_uid.clone(),
            network_mode: profile.network_mode,
            workspace_mode: profile.workspace_mode,
            workspace_source_identity: spec.workspace.source_identity.clone(),
            workspace_source_revision: spec.workspace.source_revision.clone(),
            workspace_materialization_identity: spec.workspace.materialization_identity.clone(),
            filesystem,
            executable: spec.executable.clone(),
            argv: spec.argv.clone(),
            working_directory: spec.working_directory.clone(),
            environment_keys,
            resource_budget: spec.resource_budget,
            apparmor_profile: profile.apparmor_profile.to_string(),
            minimum_landlock_abi: profile.minimum_landlock_abi,
            seccomp_profile_id: STRICT_SECCOMP_PROFILE_ID.to_string(),
            require_no_new_privs: profile.require_no_new_privs,
            require_empty_capability_sets: profile.require_empty_capability_sets,
            namespaces,
            communication_plan,
            context_binding,
            spec_digest: String::new(),
        };

        plan.spec_digest = digest_plan(&plan)?;
        Ok(plan)
    }
}

fn validate_host(
    profile: &ContainmentProfile,
    host: &HostContainmentCapabilities,
) -> Result<(), ContainmentError> {
    if profile.require_systemd_user_manager && !host.systemd_user_manager {
        return Err(ContainmentError::SystemdUnavailable);
    }
    if profile.require_cgroup_v2 && !host.cgroup_v2 {
        return Err(ContainmentError::ContainmentFeatureMissing);
    }

    let landlock_abi = host
        .landlock_abi
        .ok_or(ContainmentError::LandlockUnavailable)?;
    if landlock_abi < profile.minimum_landlock_abi {
        return Err(ContainmentError::LandlockAbiTooOld);
    }

    if profile.require_apparmor && !host.apparmor_enabled {
        return Err(ContainmentError::AppArmorProfileMissing);
    }
    if profile.require_apparmor && !host.apparmor_profile_available {
        return Err(ContainmentError::AppArmorProfileMissing);
    }
    if profile.require_seccomp && !host.seccomp_available {
        return Err(ContainmentError::SeccompUnavailable);
    }
    if profile.require_pidfd && !host.pidfd_available {
        return Err(ContainmentError::PidfdUnavailable);
    }
    if profile.require_namespace_isolation && !host.namespace_isolation_available {
        return Err(ContainmentError::NamespaceIsolationFailed);
    }
    if profile.require_no_new_privs && !host.no_new_privs_available {
        return Err(ContainmentError::NoNewPrivilegesMissing);
    }
    if profile.require_private_filesystem_view && !host.private_filesystem_view_available {
        return Err(ContainmentError::ContainmentFeatureMissing);
    }

    Ok(())
}

fn validate_spec(
    profile: &ContainmentProfile,
    spec: &WorkerCapsuleSpec,
) -> Result<(), ContainmentError> {
    if profile.network_mode != NetworkIsolationMode::Offline
        || profile.workspace_mode != WorkspaceAccessMode::PrivateMaterializedReadWrite
    {
        return Err(ContainmentError::InvalidCapsuleSpec);
    }

    validate_identity(&spec.workspace.source_identity)?;
    validate_identity(&spec.workspace.source_revision)?;
    validate_identity(&spec.workspace.materialization_identity)?;
    validate_host_workspace_root(&spec.workspace.host_materialized_root)?;
    validate_capsule_path(&spec.executable)?;
    validate_capsule_path(&spec.working_directory)?;

    if !is_workspace_or_runtime_executable(&spec.executable)
        || !is_workspace_path(&spec.working_directory)
    {
        return Err(ContainmentError::InvalidCapsuleSpec);
    }

    if spec.argv.len() > MAX_ARG_COUNT
        || spec
            .argv
            .iter()
            .any(|arg| arg.len() > MAX_ARG_BYTES || arg.as_bytes().contains(&0))
    {
        return Err(ContainmentError::InvalidCapsuleSpec);
    }

    if spec.requested_environment_keys.len() > MAX_ENVIRONMENT_KEYS {
        return Err(ContainmentError::EnvironmentNotAllowed);
    }

    let mut seen = std::collections::BTreeSet::new();
    for key in &spec.requested_environment_keys {
        if !ALLOWED_ENVIRONMENT_KEYS.contains(&key.as_str()) || !seen.insert(key) {
            return Err(ContainmentError::EnvironmentNotAllowed);
        }
    }

    Ok(())
}

fn validate_context_binding(
    spec: &WorkerCapsuleSpec,
    binding: &WorkerContextBindingSpec,
) -> Result<(), ContainmentError> {
    if !binding.host_source.is_absolute()
        || contains_unsafe_components(&binding.host_source)
        || binding
            .host_source
            .starts_with(&spec.workspace.host_materialized_root)
        || binding.capsule_target != Path::new("/workspace/.bear-context.json")
        || binding.context_digest.len() != 64
        || !binding
            .context_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ContainmentError::WorkerContextInvalid);
    }
    Ok(())
}

fn validate_identity(value: &str) -> Result<(), ContainmentError> {
    if value.is_empty()
        || value.len() > MAX_IDENTITY_BYTES
        || value.as_bytes().contains(&0)
        || value.chars().any(char::is_control)
    {
        return Err(ContainmentError::InvalidCapsuleSpec);
    }

    Ok(())
}

fn validate_host_workspace_root(path: &Path) -> Result<(), ContainmentError> {
    if !path.is_absolute() || contains_unsafe_components(path) || path == Path::new("/") {
        return Err(ContainmentError::InvalidCapsuleSpec);
    }

    Ok(())
}

fn validate_capsule_path(path: &Path) -> Result<(), ContainmentError> {
    if !path.is_absolute() || contains_unsafe_components(path) {
        return Err(ContainmentError::InvalidCapsuleSpec);
    }

    if path.to_str().is_none() {
        return Err(ContainmentError::InvalidCapsuleSpec);
    }

    Ok(())
}

fn contains_unsafe_components(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::CurDir | Component::Prefix(_)
        )
    })
}

fn is_workspace_path(path: &Path) -> bool {
    path == Path::new("/workspace") || path.starts_with("/workspace/")
}

fn is_workspace_or_runtime_executable(path: &Path) -> bool {
    is_workspace_path(path)
        || path.starts_with("/usr/")
        || path.starts_with("/bin/")
        || path.starts_with("/lib/")
        || path.starts_with("/lib64/")
}

fn digest_plan(plan: &ContainmentPlan) -> Result<String, ContainmentError> {
    let mut bytes = Vec::new();
    push_field(&mut bytes, PLAN_DOMAIN)?;
    push_field(&mut bytes, plan.unit_name.as_bytes())?;
    push_field(&mut bytes, plan.capsule_uid.as_str().as_bytes())?;
    push_field(&mut bytes, b"offline")?;
    push_field(&mut bytes, b"private-materialized-rw")?;
    push_field(&mut bytes, plan.workspace_source_identity.as_bytes())?;
    push_field(&mut bytes, plan.workspace_source_revision.as_bytes())?;
    push_field(
        &mut bytes,
        plan.workspace_materialization_identity.as_bytes(),
    )?;
    push_path(&mut bytes, &plan.filesystem.host_workspace_source)?;
    push_path(&mut bytes, &plan.executable)?;
    push_path(&mut bytes, &plan.working_directory)?;

    push_u64(&mut bytes, plan.argv.len() as u64);
    for arg in &plan.argv {
        push_field(&mut bytes, arg.as_bytes())?;
    }

    push_u64(&mut bytes, plan.environment_keys.len() as u64);
    for key in &plan.environment_keys {
        push_field(&mut bytes, key.as_bytes())?;
    }

    push_u64(&mut bytes, plan.resource_budget.memory_high_bytes);
    push_u64(&mut bytes, plan.resource_budget.memory_max_bytes);
    push_u64(&mut bytes, u64::from(plan.resource_budget.cpu_weight));
    push_u64(
        &mut bytes,
        u64::from(plan.resource_budget.cpu_quota_percent),
    );
    push_u64(&mut bytes, u64::from(plan.resource_budget.tasks_max));
    push_field(&mut bytes, plan.apparmor_profile.as_bytes())?;
    push_u64(&mut bytes, u64::from(plan.minimum_landlock_abi));
    push_field(&mut bytes, plan.seccomp_profile_id.as_bytes())?;
    push_field(&mut bytes, plan.communication_plan.plan_digest.as_bytes())?;
    match plan.context_binding.as_ref() {
        Some(binding) => {
            push_field(&mut bytes, b"context-present")?;
            push_path(&mut bytes, &binding.host_source)?;
            push_path(&mut bytes, &binding.capsule_target)?;
            push_field(&mut bytes, binding.context_digest.as_bytes())?;
        }
        None => push_field(&mut bytes, b"context-absent")?,
    }

    let digest = Sha256::digest(bytes);
    Ok(to_lower_hex(&digest))
}

fn push_path(output: &mut Vec<u8>, path: &Path) -> Result<(), ContainmentError> {
    let value = path.to_str().ok_or(ContainmentError::InvalidCapsuleSpec)?;
    push_field(output, value.as_bytes())
}

fn push_field(output: &mut Vec<u8>, value: &[u8]) -> Result<(), ContainmentError> {
    let length = u32::try_from(value.len()).map_err(|_| ContainmentError::InvalidCapsuleSpec)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

fn push_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);

    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}
