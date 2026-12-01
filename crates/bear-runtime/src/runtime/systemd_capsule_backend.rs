use crate::runtime::containment::{ContainmentError, NetworkIsolationMode, WorkspaceAccessMode};
use crate::runtime::containment_compiler::ContainmentPlan;
use crate::runtime::containment_profile::STRICT_OFFLINE_SECCOMP_DENY_GROUPS;
use std::fmt;
use std::fs;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{
    DynamicType, Fd as ZbusFd, OwnedFd as ZbusOwnedFd, OwnedObjectPath, OwnedValue, Value,
};

const SYSTEMD_SERVICE: &str = "org.freedesktop.systemd1";
const SYSTEMD_MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER_INTERFACE: &str = "org.freedesktop.systemd1.Manager";
const SYSTEMD_UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";
const SYSTEMD_SERVICE_INTERFACE: &str = "org.freedesktop.systemd1.Service";
const BEAR_UNIT_PREFIX: &str = "bear-worker-";
const MS_REC: u64 = 0x4000;
const CPU_QUOTA_PERIOD_USEC: u64 = 1_000_000;
const STOP_SETTLE_TIMEOUT: Duration = Duration::from_secs(5);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(20);
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub(crate) const CAPSULE_SUPERVISOR_TARGET: &str = "/workspace/.bear-runtime/bear-capsule-init";

type SystemdUnitRecord = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SystemdPropertyName {
    AmbientCapabilities,
    AppArmorProfile,
    BindPaths,
    BindReadOnlyPaths,
    CapabilityBoundingSet,
    CPUQuotaPerSecUSec,
    CPUWeight,
    Delegate,
    Description,
    Environment,
    ExecStart,
    KillMode,
    KillSignal,
    LimitCORE,
    LockPersonality,
    MemoryAccounting,
    MemoryHigh,
    MemoryMax,
    MemorySwapMax,
    MountAPIVFS,
    NoNewPrivileges,
    OOMPolicy,
    PrivateDevices,
    PrivateIPC,
    PrivateMounts,
    PrivateNetwork,
    PrivatePIDs,
    PrivateTmp,
    PrivateUsers,
    ProcSubset,
    ProtectClock,
    ProtectControlGroups,
    ProtectHome,
    ProtectKernelLogs,
    ProtectKernelModules,
    ProtectKernelTunables,
    ProtectProc,
    ProtectSystem,
    ReadOnlyPaths,
    RemainAfterExit,
    RestrictNamespaces,
    RestrictRealtime,
    RestrictSUIDSGID,
    SetLoginEnvironment,
    StandardError,
    StandardInput,
    StandardInputFileDescriptor,
    StandardOutput,
    SystemCallErrorNumber,
    SystemCallFilter,
    TasksMax,
    Type,
    UnsetEnvironment,
    WorkingDirectory,
}

impl SystemdPropertyName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AmbientCapabilities => "AmbientCapabilities",
            Self::AppArmorProfile => "AppArmorProfile",
            Self::BindPaths => "BindPaths",
            Self::BindReadOnlyPaths => "BindReadOnlyPaths",
            Self::CapabilityBoundingSet => "CapabilityBoundingSet",
            Self::CPUQuotaPerSecUSec => "CPUQuotaPerSecUSec",
            Self::CPUWeight => "CPUWeight",
            Self::Delegate => "Delegate",
            Self::Description => "Description",
            Self::Environment => "Environment",
            Self::ExecStart => "ExecStart",
            Self::KillMode => "KillMode",
            Self::KillSignal => "KillSignal",
            Self::LimitCORE => "LimitCORE",
            Self::LockPersonality => "LockPersonality",
            Self::MemoryAccounting => "MemoryAccounting",
            Self::MemoryHigh => "MemoryHigh",
            Self::MemoryMax => "MemoryMax",
            Self::MemorySwapMax => "MemorySwapMax",
            Self::MountAPIVFS => "MountAPIVFS",
            Self::NoNewPrivileges => "NoNewPrivileges",
            Self::OOMPolicy => "OOMPolicy",
            Self::PrivateDevices => "PrivateDevices",
            Self::PrivateIPC => "PrivateIPC",
            Self::PrivateMounts => "PrivateMounts",
            Self::PrivateNetwork => "PrivateNetwork",
            Self::PrivatePIDs => "PrivatePIDs",
            Self::PrivateTmp => "PrivateTmp",
            Self::PrivateUsers => "PrivateUsers",
            Self::ProcSubset => "ProcSubset",
            Self::ProtectClock => "ProtectClock",
            Self::ProtectControlGroups => "ProtectControlGroups",
            Self::ProtectHome => "ProtectHome",
            Self::ProtectKernelLogs => "ProtectKernelLogs",
            Self::ProtectKernelModules => "ProtectKernelModules",
            Self::ProtectKernelTunables => "ProtectKernelTunables",
            Self::ProtectProc => "ProtectProc",
            Self::ProtectSystem => "ProtectSystem",
            Self::ReadOnlyPaths => "ReadOnlyPaths",
            Self::RemainAfterExit => "RemainAfterExit",
            Self::RestrictNamespaces => "RestrictNamespaces",
            Self::RestrictRealtime => "RestrictRealtime",
            Self::RestrictSUIDSGID => "RestrictSUIDSGID",
            Self::SetLoginEnvironment => "SetLoginEnvironment",
            Self::StandardError => "StandardError",
            Self::StandardInput => "StandardInput",
            Self::StandardInputFileDescriptor => "StandardInputFileDescriptor",
            Self::StandardOutput => "StandardOutput",
            Self::SystemCallErrorNumber => "SystemCallErrorNumber",
            Self::SystemCallFilter => "SystemCallFilter",
            Self::TasksMax => "TasksMax",
            Self::Type => "Type",
            Self::UnsetEnvironment => "UnsetEnvironment",
            Self::WorkingDirectory => "WorkingDirectory",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdExecCommand {
    pub path: String,
    pub argv: Vec<String>,
    pub ignore_failure: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdBindPath {
    pub source: String,
    pub destination: String,
    pub ignore_missing: bool,
    pub mount_flags: u64,
}

#[derive(Clone, Eq, PartialEq)]
pub enum SystemdPropertyValue {
    Bool(bool),
    I32(i32),
    U32(u32),
    U64(u64),
    String(String),
    StringList(Vec<String>),
    ExecStart(Vec<SystemdExecCommand>),
    BindPaths(Vec<SystemdBindPath>),
    BoolString(bool, String),
    BoolStringList(bool, Vec<String>),
}

impl fmt::Debug for SystemdPropertyValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExecStart(commands) => {
                let paths: Vec<_> = commands
                    .iter()
                    .map(|command| command.path.as_str())
                    .collect();
                formatter
                    .debug_struct("ExecStart")
                    .field("paths", &paths)
                    .field("argv", &"[REDACTED]")
                    .finish()
            }
            Self::Bool(value) => formatter.debug_tuple("Bool").field(value).finish(),
            Self::I32(value) => formatter.debug_tuple("I32").field(value).finish(),
            Self::U32(value) => formatter.debug_tuple("U32").field(value).finish(),
            Self::U64(value) => formatter.debug_tuple("U64").field(value).finish(),
            Self::String(value) => formatter.debug_tuple("String").field(value).finish(),
            Self::StringList(values) => formatter.debug_tuple("StringList").field(values).finish(),
            Self::BindPaths(values) => formatter.debug_tuple("BindPaths").field(values).finish(),
            Self::BoolString(flag, value) => formatter
                .debug_tuple("BoolString")
                .field(flag)
                .field(value)
                .finish(),
            Self::BoolStringList(flag, values) => formatter
                .debug_tuple("BoolStringList")
                .field(flag)
                .field(values)
                .finish(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdProperty {
    pub name: SystemdPropertyName,
    pub value: SystemdPropertyValue,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartedCapsuleUnit {
    pub unit_name: String,
    pub object_path: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapsuleUnitStatus {
    pub unit_name: String,
    pub active_state: String,
    pub sub_state: String,
    pub control_group: String,
    pub main_pid: u32,
    pub result: String,
    pub exec_main_code: i32,
    pub exec_main_status: i32,
}

pub trait CapsuleUnitBackend: Send + Sync {
    fn start(
        &self,
        plan: &ContainmentPlan,
        control_fd: Option<OwnedFd>,
    ) -> Result<StartedCapsuleUnit, ContainmentError>;
    fn inspect(&self, unit: &StartedCapsuleUnit) -> Result<CapsuleUnitStatus, ContainmentError>;
    fn verify_worker_tree_quiescent(
        &self,
        unit: &StartedCapsuleUnit,
        status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError>;
    fn stop(&self, unit: &StartedCapsuleUnit) -> Result<(), ContainmentError>;
    fn list_stale_bear_units(&self) -> Result<Vec<StartedCapsuleUnit>, ContainmentError>;
    fn inspect_apparmor_label(
        &self,
        status: &CapsuleUnitStatus,
    ) -> Result<String, ContainmentError>;
    fn is_isolated_test(&self) -> bool {
        false
    }
}

pub(crate) trait SystemdTransport: Send + Sync {
    fn start_transient_unit(
        &self,
        unit_name: &str,
        properties: &[SystemdProperty],
        control_fd: Option<OwnedFd>,
    ) -> Result<String, ContainmentError>;
    fn inspect_unit(
        &self,
        unit_name: &str,
        object_path: &str,
    ) -> Result<CapsuleUnitStatus, ContainmentError>;
    fn stop_unit(&self, unit_name: &str) -> Result<(), ContainmentError>;
    fn list_bear_units(&self) -> Result<Vec<StartedCapsuleUnit>, ContainmentError>;
}

pub struct LinuxSystemdCapsuleBackend {
    transport: Arc<dyn SystemdTransport>,
}

impl LinuxSystemdCapsuleBackend {
    pub fn connect_user() -> Result<Self, ContainmentError> {
        Ok(Self {
            transport: Arc::new(ZbusSystemdTransport::connect_user()?),
        })
    }

    pub(crate) fn with_transport(transport: Arc<dyn SystemdTransport>) -> Self {
        Self { transport }
    }
}

impl CapsuleUnitBackend for LinuxSystemdCapsuleBackend {
    fn start(
        &self,
        plan: &ContainmentPlan,
        control_fd: Option<OwnedFd>,
    ) -> Result<StartedCapsuleUnit, ContainmentError> {
        let control_fd = control_fd.ok_or(ContainmentError::ControlChannelLost)?;
        let properties = compile_systemd_properties(plan)?;
        let object_path =
            self.transport
                .start_transient_unit(&plan.unit_name, &properties, Some(control_fd))?;
        Ok(StartedCapsuleUnit {
            unit_name: plan.unit_name.clone(),
            object_path,
        })
    }

    fn inspect(&self, unit: &StartedCapsuleUnit) -> Result<CapsuleUnitStatus, ContainmentError> {
        validate_bear_unit(unit)?;
        let status = self
            .transport
            .inspect_unit(&unit.unit_name, &unit.object_path)?;
        let expected_suffix = format!("/{}", unit.unit_name);
        if status.control_group.is_empty() || !status.control_group.ends_with(&expected_suffix) {
            return Err(ContainmentError::CgroupBindingMismatch);
        }
        Ok(status)
    }

    fn verify_worker_tree_quiescent(
        &self,
        unit: &StartedCapsuleUnit,
        status: &CapsuleUnitStatus,
    ) -> Result<(), ContainmentError> {
        validate_bear_unit(unit)?;
        if status.unit_name != unit.unit_name || status.main_pid == 0 {
            return Err(ContainmentError::ContainmentAttestationFailed);
        }

        let cgroup = Path::new(&status.control_group);
        if !cgroup.is_absolute()
            || cgroup
                .components()
                .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
        {
            return Err(ContainmentError::CgroupBindingMismatch);
        }

        let relative = cgroup
            .strip_prefix("/")
            .map_err(|_| ContainmentError::CgroupBindingMismatch)?;
        let procs_path: PathBuf = Path::new(CGROUP_ROOT).join(relative).join("cgroup.procs");
        let contents =
            fs::read_to_string(procs_path).map_err(|_| ContainmentError::CgroupBindingMismatch)?;

        let mut observed = Vec::new();
        for line in contents.lines() {
            let pid = line
                .trim()
                .parse::<u32>()
                .map_err(|_| ContainmentError::ContainmentAttestationFailed)?;
            observed.push(pid);
        }

        if observed.len() != 1 || observed[0] != status.main_pid {
            return Err(ContainmentError::WorkerTreeNotQuiescent);
        }

        Ok(())
    }

    fn stop(&self, unit: &StartedCapsuleUnit) -> Result<(), ContainmentError> {
        validate_bear_unit(unit)?;
        self.transport.stop_unit(&unit.unit_name)
    }

    fn list_stale_bear_units(&self) -> Result<Vec<StartedCapsuleUnit>, ContainmentError> {
        let units = self.transport.list_bear_units()?;
        units
            .into_iter()
            .map(|unit| {
                validate_bear_unit(&unit)?;
                Ok(unit)
            })
            .collect()
    }

    fn inspect_apparmor_label(
        &self,
        status: &CapsuleUnitStatus,
    ) -> Result<String, ContainmentError> {
        if status.main_pid == 0 {
            return Err(ContainmentError::AppArmorProfileMissing);
        }
        let proc_attr_path = format!("/proc/{}/attr/current", status.main_pid);
        fs::read_to_string(&proc_attr_path).map_err(|_| ContainmentError::AppArmorProfileMissing)
    }
}

pub(crate) fn compile_systemd_properties(
    plan: &ContainmentPlan,
) -> Result<Vec<SystemdProperty>, ContainmentError> {
    if plan.network_mode != NetworkIsolationMode::Offline
        || plan.workspace_mode != WorkspaceAccessMode::PrivateMaterializedReadWrite
        || !plan.unit_name.starts_with(BEAR_UNIT_PREFIX)
        || !plan.unit_name.ends_with(".service")
        || !plan.require_no_new_privs
        || !plan.require_empty_capability_sets
    {
        return Err(ContainmentError::TransientUnitRejected);
    }

    let working_directory = path_string(&plan.working_directory)?;
    let workspace_source = path_string(&plan.filesystem.host_workspace_source)?;
    let supervisor_source = path_string(
        &plan
            .filesystem
            .host_workspace_source
            .join(".bear-runtime/bear-capsule-init"),
    )?;
    let executable = CAPSULE_SUPERVISOR_TARGET.to_string();
    let argv = vec![executable.clone(), "--control-stdin".to_string()];

    let environment = fixed_environment(&plan.environment_keys)?;
    let mut bind_read_only_paths = vec![SystemdBindPath {
        source: supervisor_source,
        destination: CAPSULE_SUPERVISOR_TARGET.to_string(),
        ignore_missing: false,
        mount_flags: 0,
    }];
    if let Some(context) = plan.context_binding.as_ref() {
        bind_read_only_paths.push(SystemdBindPath {
            source: path_string(&context.host_source)?,
            destination: path_string(&context.capsule_target)?,
            ignore_missing: false,
            mount_flags: 0,
        });
    }

    let cpu_quota_usec = u64::from(plan.resource_budget.cpu_quota_percent)
        .checked_mul(CPU_QUOTA_PERIOD_USEC / 100)
        .ok_or(ContainmentError::InvalidResourceBudget)?;

    let properties = vec![
        property(
            SystemdPropertyName::Description,
            SystemdPropertyValue::String(format!("BEAR worker capsule {}", plan.capsule_uid)),
        ),
        property(
            SystemdPropertyName::Type,
            SystemdPropertyValue::String("exec".to_string()),
        ),
        property(
            SystemdPropertyName::ExecStart,
            SystemdPropertyValue::ExecStart(vec![SystemdExecCommand {
                path: executable,
                argv,
                ignore_failure: false,
            }]),
        ),
        property(
            SystemdPropertyName::KillMode,
            SystemdPropertyValue::String("control-group".to_string()),
        ),
        property(
            // bear-capsule-init becomes PID 1 inside the private PID namespace.
            // A normal SIGTERM stop can kill descendants while leaving that
            // namespace init alive waiting for Phase 2.4D finalization, which
            // deadlocks StopUnit. Host-owned intentional teardown therefore
            // uses SIGKILL for the entire cgroup; graceful completed workers
            // finalize before this stop path is reached.
            SystemdPropertyName::KillSignal,
            SystemdPropertyValue::I32(libc::SIGKILL),
        ),
        property(SystemdPropertyName::LimitCORE, SystemdPropertyValue::U64(0)),
        property(
            SystemdPropertyName::Delegate,
            SystemdPropertyValue::Bool(false),
        ),
        property(
            SystemdPropertyName::NoNewPrivileges,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::OOMPolicy,
            SystemdPropertyValue::String("kill".to_string()),
        ),
        property(
            SystemdPropertyName::CapabilityBoundingSet,
            SystemdPropertyValue::U64(0),
        ),
        property(
            SystemdPropertyName::AmbientCapabilities,
            SystemdPropertyValue::U64(0),
        ),
        property(
            SystemdPropertyName::PrivateTmp,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::PrivateNetwork,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::PrivateDevices,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::PrivateIPC,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::PrivateMounts,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::PrivateUsers,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::PrivatePIDs,
            SystemdPropertyValue::String("yes".to_string()),
        ),
        property(
            SystemdPropertyName::ProtectSystem,
            SystemdPropertyValue::String("strict".to_string()),
        ),
        property(
            SystemdPropertyName::ProtectHome,
            SystemdPropertyValue::String("yes".to_string()),
        ),
        property(
            SystemdPropertyName::ProtectKernelTunables,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::ProtectKernelModules,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::ProtectKernelLogs,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::ProtectControlGroups,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::ProtectClock,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::MountAPIVFS,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::ProtectProc,
            SystemdPropertyValue::String("invisible".to_string()),
        ),
        property(
            SystemdPropertyName::ProcSubset,
            SystemdPropertyValue::String("pid".to_string()),
        ),
        property(
            // systemd's D-Bus RestrictNamespaces bitmask names namespace
            // types that remain accessible. A zero mask therefore denies
            // clone/unshare/setns access to every namespace type.
            SystemdPropertyName::RestrictNamespaces,
            SystemdPropertyValue::U64(0),
        ),
        property(
            SystemdPropertyName::RestrictSUIDSGID,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::RestrictRealtime,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::LockPersonality,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::BindPaths,
            SystemdPropertyValue::BindPaths(vec![SystemdBindPath {
                source: workspace_source,
                destination: "/workspace".to_string(),
                ignore_missing: false,
                mount_flags: MS_REC,
            }]),
        ),
        property(
            SystemdPropertyName::BindReadOnlyPaths,
            SystemdPropertyValue::BindPaths(bind_read_only_paths),
        ),
        property(
            SystemdPropertyName::ReadOnlyPaths,
            SystemdPropertyValue::StringList(vec![
                "/usr".to_string(),
                "/etc".to_string(),
                "/bin".to_string(),
                "/lib".to_string(),
                "/lib64".to_string(),
            ]),
        ),
        property(
            SystemdPropertyName::WorkingDirectory,
            SystemdPropertyValue::String(working_directory),
        ),
        property(
            SystemdPropertyName::SetLoginEnvironment,
            SystemdPropertyValue::Bool(false),
        ),
        property(
            SystemdPropertyName::Environment,
            SystemdPropertyValue::StringList(environment),
        ),
        property(
            SystemdPropertyName::UnsetEnvironment,
            SystemdPropertyValue::StringList(vec![
                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                "WAYLAND_DISPLAY".to_string(),
                "DISPLAY".to_string(),
                "SSH_AUTH_SOCK".to_string(),
                "GPG_AGENT_INFO".to_string(),
                "XAUTHORITY".to_string(),
                "SESSION_MANAGER".to_string(),
                "KDE_FULL_SESSION".to_string(),
                "KDE_SESSION_VERSION".to_string(),
                "DESKTOP_SESSION".to_string(),
                "XDG_CURRENT_DESKTOP".to_string(),
            ]),
        ),
        property(
            SystemdPropertyName::StandardOutput,
            SystemdPropertyValue::String("journal".to_string()),
        ),
        property(
            SystemdPropertyName::StandardError,
            SystemdPropertyValue::String("journal".to_string()),
        ),
        property(
            SystemdPropertyName::MemoryAccounting,
            SystemdPropertyValue::Bool(true),
        ),
        property(
            SystemdPropertyName::MemoryHigh,
            SystemdPropertyValue::U64(plan.resource_budget.memory_high_bytes),
        ),
        property(
            SystemdPropertyName::MemoryMax,
            SystemdPropertyValue::U64(plan.resource_budget.memory_max_bytes),
        ),
        property(
            // strict-offline.v1 uses MemoryMax as a hard total capsule
            // budget. Leaving swap unlimited would let a worker evade the
            // resident-memory cap by paging anonymously allocated memory out.
            SystemdPropertyName::MemorySwapMax,
            SystemdPropertyValue::U64(0),
        ),
        property(
            SystemdPropertyName::TasksMax,
            SystemdPropertyValue::U64(u64::from(plan.resource_budget.tasks_max)),
        ),
        property(
            SystemdPropertyName::CPUWeight,
            SystemdPropertyValue::U64(u64::from(plan.resource_budget.cpu_weight)),
        ),
        property(
            SystemdPropertyName::CPUQuotaPerSecUSec,
            SystemdPropertyValue::U64(cpu_quota_usec),
        ),
        property(
            SystemdPropertyName::AppArmorProfile,
            SystemdPropertyValue::BoolString(false, plan.apparmor_profile.clone()),
        ),
        property(
            SystemdPropertyName::SystemCallErrorNumber,
            SystemdPropertyValue::I32(libc::EPERM),
        ),
        property(
            SystemdPropertyName::SystemCallFilter,
            SystemdPropertyValue::BoolStringList(
                false,
                STRICT_OFFLINE_SECCOMP_DENY_GROUPS
                    .iter()
                    .map(|group| (*group).to_string())
                    .collect(),
            ),
        ),
    ];

    let mut names = std::collections::BTreeSet::new();
    if properties
        .iter()
        .any(|property| !names.insert(property.name))
    {
        return Err(ContainmentError::TransientUnitRejected);
    }

    Ok(properties)
}

fn property(name: SystemdPropertyName, value: SystemdPropertyValue) -> SystemdProperty {
    SystemdProperty { name, value }
}

fn fixed_environment(keys: &[String]) -> Result<Vec<String>, ContainmentError> {
    let mut result = vec![
        "HOME=/workspace/.bear-home".to_string(),
        "TMPDIR=/tmp".to_string(),
        "XDG_RUNTIME_DIR=/run/bear-worker".to_string(),
    ];

    for key in keys {
        let value = match key.as_str() {
            "PATH" => "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG" | "LC_ALL" => "C.UTF-8",
            "CARGO_TERM_COLOR" => "never",
            "RUST_BACKTRACE" => "1",
            "TERM" => "dumb",
            _ => return Err(ContainmentError::EnvironmentNotAllowed),
        };
        result.push(format!("{key}={value}"));
    }

    result.sort();
    result.dedup();
    Ok(result)
}

fn path_string(path: &Path) -> Result<String, ContainmentError> {
    path.to_str()
        .map(str::to_string)
        .ok_or(ContainmentError::TransientUnitRejected)
}

fn validate_bear_unit(unit: &StartedCapsuleUnit) -> Result<(), ContainmentError> {
    if !unit.unit_name.starts_with(BEAR_UNIT_PREFIX)
        || !unit.unit_name.ends_with(".service")
        || !unit
            .object_path
            .starts_with("/org/freedesktop/systemd1/unit/")
    {
        return Err(ContainmentError::TransientUnitRejected);
    }
    Ok(())
}

pub(crate) struct ZbusSystemdTransport {
    connection: Connection,
}

impl ZbusSystemdTransport {
    pub(crate) fn connect_user() -> Result<Self, ContainmentError> {
        Connection::session()
            .map(|connection| Self { connection })
            .map_err(|_| ContainmentError::SystemdUnavailable)
    }

    fn manager(&self) -> Result<Proxy<'_>, ContainmentError> {
        Proxy::new(
            &self.connection,
            SYSTEMD_SERVICE,
            SYSTEMD_MANAGER_PATH,
            SYSTEMD_MANAGER_INTERFACE,
        )
        .map_err(|_| ContainmentError::SystemdUnavailable)
    }

    fn list_units_matching(
        manager: &Proxy<'_>,
        unit_name: &str,
    ) -> Result<Vec<SystemdUnitRecord>, ContainmentError> {
        let states: Vec<String> = Vec::new();
        let patterns = vec![unit_name.to_string()];
        manager
            .call("ListUnitsByPatterns", &(states, patterns))
            .map_err(|_| ContainmentError::SystemdUnavailable)
    }

    fn wait_for_stop_settle(
        manager: &Proxy<'_>,
        unit_name: &str,
    ) -> Result<bool, ContainmentError> {
        let deadline = Instant::now() + STOP_SETTLE_TIMEOUT;
        loop {
            let units = Self::list_units_matching(manager, unit_name)?;
            let Some(unit) = units.iter().find(|unit| unit.0 == unit_name) else {
                return Ok(false);
            };

            if unit.7 == 0 && matches!(unit.3.as_str(), "inactive" | "failed") {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Err(ContainmentError::ContainmentAttestationFailed);
            }
            thread::sleep(STOP_POLL_INTERVAL);
        }
    }

    fn wait_for_unit_unload(manager: &Proxy<'_>, unit_name: &str) -> Result<(), ContainmentError> {
        let deadline = Instant::now() + STOP_SETTLE_TIMEOUT;
        loop {
            if !Self::list_units_matching(manager, unit_name)?
                .iter()
                .any(|unit| unit.0 == unit_name)
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ContainmentError::ContainmentAttestationFailed);
            }
            thread::sleep(STOP_POLL_INTERVAL);
        }
    }

    fn convert_properties(
        properties: &[SystemdProperty],
    ) -> Result<Vec<(String, OwnedValue)>, ContainmentError> {
        properties
            .iter()
            .map(|property| {
                Ok((
                    property.name.as_str().to_string(),
                    dbus_value(&property.value)?,
                ))
            })
            .collect()
    }
}

impl SystemdTransport for ZbusSystemdTransport {
    fn start_transient_unit(
        &self,
        unit_name: &str,
        properties: &[SystemdProperty],
        control_fd: Option<OwnedFd>,
    ) -> Result<String, ContainmentError> {
        if !unit_name.starts_with(BEAR_UNIT_PREFIX) || !unit_name.ends_with(".service") {
            return Err(ContainmentError::TransientUnitRejected);
        }

        let mut properties = Self::convert_properties(properties)?;
        if let Some(control_fd) = control_fd {
            let fd = ZbusFd::from(ZbusOwnedFd::from(control_fd));
            let fd_value =
                OwnedValue::try_from(fd).map_err(|_| ContainmentError::TransientUnitRejected)?;
            properties.push((
                SystemdPropertyName::StandardInputFileDescriptor
                    .as_str()
                    .to_string(),
                fd_value,
            ));
        }
        let aux: Vec<(String, Vec<(String, OwnedValue)>)> = Vec::new();
        let manager = self.manager()?;
        let _: OwnedObjectPath = manager
            .call("StartTransientUnit", &(unit_name, "fail", properties, aux))
            .map_err(|_| ContainmentError::TransientUnitRejected)?;
        let unit_path: OwnedObjectPath = manager
            .call("GetUnit", &(unit_name,))
            .map_err(|_| ContainmentError::TransientUnitRejected)?;
        Ok(unit_path.to_string())
    }

    fn inspect_unit(
        &self,
        unit_name: &str,
        object_path: &str,
    ) -> Result<CapsuleUnitStatus, ContainmentError> {
        let unit_proxy = Proxy::new(
            &self.connection,
            SYSTEMD_SERVICE,
            object_path,
            SYSTEMD_UNIT_INTERFACE,
        )
        .map_err(|_| ContainmentError::SystemdUnavailable)?;
        let service_proxy = Proxy::new(
            &self.connection,
            SYSTEMD_SERVICE,
            object_path,
            SYSTEMD_SERVICE_INTERFACE,
        )
        .map_err(|_| ContainmentError::SystemdUnavailable)?;

        let active_state: String = unit_proxy
            .get_property("ActiveState")
            .map_err(|_| ContainmentError::ContainmentAttestationFailed)?;
        let sub_state: String = unit_proxy
            .get_property("SubState")
            .map_err(|_| ContainmentError::ContainmentAttestationFailed)?;
        let control_group: String = service_proxy
            .get_property("ControlGroup")
            .map_err(|_| ContainmentError::ContainmentAttestationFailed)?;
        let main_pid: u32 = service_proxy
            .get_property("MainPID")
            .map_err(|_| ContainmentError::ContainmentAttestationFailed)?;
        let result: String = service_proxy
            .get_property("Result")
            .map_err(|_| ContainmentError::ContainmentAttestationFailed)?;
        let exec_main_code: i32 = service_proxy
            .get_property("ExecMainCode")
            .map_err(|_| ContainmentError::ContainmentAttestationFailed)?;
        let exec_main_status: i32 = service_proxy
            .get_property("ExecMainStatus")
            .map_err(|_| ContainmentError::ContainmentAttestationFailed)?;

        Ok(CapsuleUnitStatus {
            unit_name: unit_name.to_string(),
            active_state,
            sub_state,
            control_group,
            main_pid,
            result,
            exec_main_code,
            exec_main_status,
        })
    }

    fn stop_unit(&self, unit_name: &str) -> Result<(), ContainmentError> {
        let manager = self.manager()?;
        let _: OwnedObjectPath = manager
            .call("StopUnit", &(unit_name, "replace"))
            .map_err(|_| ContainmentError::TransientUnitRejected)?;

        // StopUnit queues an asynchronous systemd job. Wait until that exact
        // unit has no queued job and reaches a terminal state before clearing
        // any failed result. Otherwise ResetFailedUnit can race the stop and
        // leave a transient bear-worker unit retained as failed.
        let still_loaded = Self::wait_for_stop_settle(&manager, unit_name)?;
        if !still_loaded {
            return Ok(());
        }

        let _: () = manager
            .call("ResetFailedUnit", &(unit_name,))
            .map_err(|_| ContainmentError::TransientUnitRejected)?;
        Self::wait_for_unit_unload(&manager, unit_name)
    }

    fn list_bear_units(&self) -> Result<Vec<StartedCapsuleUnit>, ContainmentError> {
        let manager = self.manager()?;
        let states: Vec<String> = Vec::new();
        let patterns = vec!["bear-worker-*.service".to_string()];
        let units: Vec<SystemdUnitRecord> = manager
            .call("ListUnitsByPatterns", &(states, patterns))
            .map_err(|_| ContainmentError::SystemdUnavailable)?;

        Ok(units
            .into_iter()
            .filter_map(|unit| {
                let unit_name = unit.0;
                if !unit_name.starts_with(BEAR_UNIT_PREFIX) || !unit_name.ends_with(".service") {
                    return None;
                }
                Some(StartedCapsuleUnit {
                    unit_name,
                    object_path: unit.6.to_string(),
                })
            })
            .collect())
    }
}

fn dbus_value(value: &SystemdPropertyValue) -> Result<OwnedValue, ContainmentError> {
    match value {
        SystemdPropertyValue::Bool(value) => owned_value(*value),
        SystemdPropertyValue::I32(value) => owned_value(*value),
        SystemdPropertyValue::U32(value) => owned_value(*value),
        SystemdPropertyValue::U64(value) => owned_value(*value),
        SystemdPropertyValue::String(value) => owned_value(value.clone()),
        SystemdPropertyValue::StringList(values) => owned_value(values.clone()),
        SystemdPropertyValue::ExecStart(commands) => owned_value(
            commands
                .iter()
                .map(|command| {
                    (
                        command.path.clone(),
                        command.argv.clone(),
                        command.ignore_failure,
                    )
                })
                .collect::<Vec<_>>(),
        ),
        SystemdPropertyValue::BindPaths(paths) => owned_value(
            paths
                .iter()
                .map(|path| {
                    (
                        path.source.clone(),
                        path.destination.clone(),
                        path.ignore_missing,
                        path.mount_flags,
                    )
                })
                .collect::<Vec<_>>(),
        ),
        SystemdPropertyValue::BoolString(flag, value) => owned_value((*flag, value.clone())),
        SystemdPropertyValue::BoolStringList(flag, values) => owned_value((*flag, values.clone())),
    }
}

fn owned_value<T>(value: T) -> Result<OwnedValue, ContainmentError>
where
    T: DynamicType + Into<Value<'static>>,
{
    Value::new(value)
        .try_into_owned()
        .map_err(|_| ContainmentError::TransientUnitRejected)
}
