use crate::runtime::containment::HostContainmentCapabilities;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const CGROUP_CONTROLLERS: &str = "/sys/fs/cgroup/cgroup.controllers";
const APPARMOR_ENABLED: &str = "/sys/module/apparmor/parameters/enabled";
const APPARMOR_PROFILES: &str = "/sys/kernel/security/apparmor/profiles";
const APPARMOR_INSTALLED_PROFILE: &str = "/etc/apparmor.d/bear-worker-v1";
const STRICT_WORKSPACE_MOUNTPOINT: &str = "/workspace";
const STRICT_APPARMOR_PROFILE: &str = "bear-worker-v1";
const STRICT_APPARMOR_SOURCE: &str = include_str!("../../../../security/apparmor/bear-worker-v1");
const SECCOMP_ACTIONS: &str = "/proc/sys/kernel/seccomp/actions_avail";
const SELF_STATUS: &str = "/proc/self/status";
const MAX_USER_NAMESPACES: &str = "/proc/sys/user/max_user_namespaces";
const UNPRIVILEGED_USERNS_CLONE: &str = "/proc/sys/kernel/unprivileged_userns_clone";

const NAMESPACE_PATHS: &[&str] = &[
    "/proc/self/ns/mnt",
    "/proc/self/ns/pid",
    "/proc/self/ns/net",
    "/proc/self/ns/ipc",
    "/proc/self/ns/user",
];

pub trait ContainmentProbeSource: Send + Sync {
    fn read_to_string(&self, path: &Path) -> Option<String>;
    fn path_exists(&self, path: &Path) -> bool;
    fn landlock_abi(&self) -> Option<u32>;
    fn pidfd_available(&self) -> bool;
    fn apparmor_profile_available(&self, profile: &str) -> bool;
    fn workspace_mountpoint_available(&self) -> bool;
}

#[derive(Clone, Debug, Default)]
pub struct LinuxContainmentProbeSource;

impl ContainmentProbeSource for LinuxContainmentProbeSource {
    fn read_to_string(&self, path: &Path) -> Option<String> {
        fs::read_to_string(path).ok()
    }

    fn path_exists(&self, path: &Path) -> bool {
        fs::metadata(path).is_ok()
    }

    fn landlock_abi(&self) -> Option<u32> {
        query_landlock_abi()
    }

    fn pidfd_available(&self) -> bool {
        query_pidfd_available()
    }

    fn apparmor_profile_available(&self, profile: &str) -> bool {
        if let Ok(profiles) = fs::read_to_string(APPARMOR_PROFILES) {
            return apparmor_profile_is_enforced(&profiles, profile);
        }

        false
    }

    fn workspace_mountpoint_available(&self) -> bool {
        trusted_workspace_mountpoint()
    }
}

pub struct LinuxContainmentProbe {
    source: Box<dyn ContainmentProbeSource>,
}

impl Default for LinuxContainmentProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxContainmentProbe {
    pub fn new() -> Self {
        Self::with_source(Box::new(LinuxContainmentProbeSource))
    }

    pub fn with_source(source: Box<dyn ContainmentProbeSource>) -> Self {
        Self { source }
    }

    pub fn probe(&self) -> HostContainmentCapabilities {
        let self_status = self
            .source
            .read_to_string(Path::new(SELF_STATUS))
            .unwrap_or_default();

        let effective_uid = parse_effective_uid(&self_status);
        let systemd_user_manager = effective_uid
            .map(systemd_user_manager_path)
            .is_some_and(|path| self.source.path_exists(&path));

        let namespace_paths_present = NAMESPACE_PATHS
            .iter()
            .all(|path| self.source.path_exists(Path::new(path)));
        let max_user_namespaces = self
            .source
            .read_to_string(Path::new(MAX_USER_NAMESPACES))
            .and_then(|value| parse_u64(&value))
            .unwrap_or(0);
        let unprivileged_userns_allowed = match self
            .source
            .read_to_string(Path::new(UNPRIVILEGED_USERNS_CLONE))
        {
            Some(value) => parse_u64(&value).is_some_and(|value| value != 0),
            None => true, // Non-Debian kernels omit this sysctl; max_user_namespaces > 0 governs
        };
        let namespace_isolation_available =
            namespace_paths_present && max_user_namespaces > 0 && unprivileged_userns_allowed;

        let apparmor_enabled = self
            .source
            .read_to_string(Path::new(APPARMOR_ENABLED))
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("Y"));
        let apparmor_profile_available = apparmor_enabled
            && self
                .source
                .apparmor_profile_available(STRICT_APPARMOR_PROFILE);

        let seccomp_available = self
            .source
            .read_to_string(Path::new(SECCOMP_ACTIONS))
            .is_some_and(|value| seccomp_actions_are_sufficient(&value));

        let no_new_privs_available = parse_proc_status_field(&self_status, "NoNewPrivs").is_some();

        HostContainmentCapabilities {
            systemd_user_manager,
            cgroup_v2: self.source.path_exists(Path::new(CGROUP_CONTROLLERS)),
            landlock_abi: self.source.landlock_abi(),
            apparmor_enabled,
            apparmor_profile_available,
            seccomp_available,
            pidfd_available: self.source.pidfd_available(),
            namespace_isolation_available,
            no_new_privs_available,
            private_filesystem_view_available: systemd_user_manager
                && namespace_isolation_available
                && self.source.workspace_mountpoint_available(),
        }
    }

    pub fn render_host_compatibility_report(&self) -> String {
        self.render_host_compatibility_report_with_statememory(None)
    }

    pub fn render_host_compatibility_report_with_statememory(
        &self,
        sm_service: Option<&crate::runtime::statememory_service::StateMemoryRuntimeService>,
    ) -> String {
        let caps = self.probe();
        let mut out = String::new();
        out.push_str("===================================================================\n");
        out.push_str("          B.E.A.R. HOST COMPATIBILITY & CONTAINMENT DIAGNOSTIC      \n");
        out.push_str("===================================================================\n");
        out.push_str(&format!(
            "  Target Architecture:        {}\n",
            std::env::consts::ARCH
        ));
        out.push_str(&format!(
            "  Target OS:                  {}\n",
            std::env::consts::OS
        ));
        out.push_str("-------------------------------------------------------------------\n");
        out.push_str("  CONTAINMENT COMPONENT          STATUS         EVIDENCE\n");
        out.push_str("-------------------------------------------------------------------\n");

        let systemd_status = if caps.systemd_user_manager {
            "Available"
        } else {
            "Blocked"
        };
        out.push_str(&format!(
            "  systemd user manager           {:14} /run/user/<uid>/systemd/private\n",
            systemd_status
        ));

        let cgroup_status = if caps.cgroup_v2 {
            "Available"
        } else {
            "Blocked"
        };
        out.push_str(&format!(
            "  cgroup v2 controllers          {:14} /sys/fs/cgroup/cgroup.controllers\n",
            cgroup_status
        ));

        let (landlock_status, landlock_ev) = match caps.landlock_abi {
            Some(abi) if abi >= 8 => (
                "Available",
                format!("Landlock ABI {abi} (meets strict v8 requirement)"),
            ),
            Some(abi) => (
                "Unsupported",
                format!("Landlock ABI {abi} (strict requires ABI 8)"),
            ),
            None => ("Blocked", "Landlock LSM syscall unavailable".to_string()),
        };
        out.push_str(&format!(
            "  Landlock filesystem sandbox    {:14} {}\n",
            landlock_status, landlock_ev
        ));

        let profiles_opt = self.source.read_to_string(Path::new(APPARMOR_PROFILES));
        let installed_file_present = trusted_installed_apparmor_profile(STRICT_APPARMOR_PROFILE);

        let (apparmor_status, apparmor_ev) = if !caps.apparmor_enabled {
            (
                "Unsupported",
                "AppArmor LSM disabled or absent in kernel".to_string(),
            )
        } else if let Some(ref profiles) = profiles_opt {
            if apparmor_profile_is_enforced(profiles, STRICT_APPARMOR_PROFILE) {
                (
                    "Available",
                    "bear-worker-v1 profile loaded (enforce)".to_string(),
                )
            } else if apparmor_profile_is_complain(profiles, STRICT_APPARMOR_PROFILE) {
                ("Blocked", "bear-worker-v1 profile loaded in complain mode (strict isolation requires enforce)".to_string())
            } else if installed_file_present {
                ("Unverified", "bear-worker-v1 profile installed in /etc/apparmor.d/ but not loaded in kernel profiles".to_string())
            } else {
                (
                    "Blocked",
                    "AppArmor enabled; bear-worker-v1 missing/not loaded in kernel".to_string(),
                )
            }
        } else if installed_file_present {
            ("Unverified", "bear-worker-v1 profile installed in /etc/apparmor.d/ (kernel profile status unreadable)".to_string())
        } else {
            (
                "Blocked",
                "AppArmor enabled; bear-worker-v1 missing from kernel".to_string(),
            )
        };
        out.push_str(&format!(
            "  AppArmor profile confinement   {:14} {}\n",
            apparmor_status, apparmor_ev
        ));

        let seccomp_status = if caps.seccomp_available {
            "Available"
        } else {
            "Blocked"
        };
        out.push_str(&format!(
            "  Seccomp system call filter     {:14} actions: allow, errno, kill\n",
            seccomp_status
        ));

        let pidfd_status = if caps.pidfd_available {
            "Available"
        } else {
            "Blocked"
        };
        out.push_str(&format!(
            "  pidfd process pinning          {:14} SYS_pidfd_open supported\n",
            pidfd_status
        ));

        let ns_status = if caps.namespace_isolation_available {
            "Available"
        } else {
            "Blocked"
        };
        out.push_str(&format!(
            "  Unprivileged user namespaces   {:14} mnt, pid, net, ipc, user\n",
            ns_status
        ));

        let no_new_privs_status = if caps.no_new_privs_available {
            "Available"
        } else {
            "Blocked"
        };
        out.push_str(&format!(
            "  NoNewPrivileges enforcement    {:14} prctl / proc status bit\n",
            no_new_privs_status
        ));

        let ws_status = if caps.private_filesystem_view_available {
            "Available"
        } else {
            "Blocked"
        };
        let ws_ev = if caps.private_filesystem_view_available {
            "root-owned empty /workspace mountpoint present"
        } else {
            "/workspace mountpoint missing or non-root owned"
        };
        out.push_str(&format!(
            "  Private workspace view         {:14} {}\n",
            ws_status, ws_ev
        ));

        let (sm_status, sm_ev) = if let Some(service) = sm_service {
            let detailed = service.detailed_connection_state_typed();
            let has_snapshot = service.current_snapshot().is_some();
            (
                detailed.as_str(),
                match detailed {
                    crate::runtime::statememory_service::DetailedConnectionState::ConnectedAndCurrent
                    | crate::runtime::statememory_service::DetailedConnectionState::ConnectedButStale
                    | crate::runtime::statememory_service::DetailedConnectionState::MixedCollectorFreshness
                    | crate::runtime::statememory_service::DetailedConnectionState::ConnectedNoEvidence => {
                        "live stream connected; non-authoritative observational evidence"
                    }
                    crate::runtime::statememory_service::DetailedConnectionState::DisconnectedWithCachedEvidence => {
                        "validated cached snapshot evidence available; live stream disconnected"
                    }
                    crate::runtime::statememory_service::DetailedConnectionState::MalformedOrIncompatible => {
                        "incompatible or malformed protocol evidence safely isolated"
                    }
                    crate::runtime::statememory_service::DetailedConnectionState::Unavailable => {
                        if has_snapshot {
                            "coprocessor disconnected; historical snapshot retained"
                        } else {
                            "coprocessor disconnected; independent operation"
                        }
                    }
                    crate::runtime::statememory_service::DetailedConnectionState::NotConfigured => {
                        "StateMemory service not configured; independent operation"
                    }
                },
            )
        } else {
            (
                "Not Evaluated",
                "StateMemory assessment requires configured runtime service (independent operation)",
            )
        };
        out.push_str(&format!(
            "  StateMemory coprocessor        {:14} {}\n",
            sm_status, sm_ev
        ));

        out.push_str("-------------------------------------------------------------------\n");
        let overall = if caps.systemd_user_manager
            && caps.cgroup_v2
            && caps.landlock_abi.is_some_and(|abi| abi >= 8)
            && caps.apparmor_enabled
            && caps.apparmor_profile_available
            && caps.seccomp_available
            && caps.pidfd_available
            && caps.namespace_isolation_available
            && caps.no_new_privs_available
            && caps.private_filesystem_view_available
        {
            "PREREQUISITES_AVAILABLE (Live host containment unverified)"
        } else if caps.systemd_user_manager && caps.cgroup_v2 {
            "DEGRADED (General runtime active; worker containment gated)"
        } else {
            "BLOCKED (Missing core systemd/cgroup runtime requirements)"
        };
        out.push_str(&format!("  OVERALL STATUS: {}\n", overall));
        out.push_str("===================================================================\n");
        out
    }

    pub fn diagnostic_summary(&self) -> String {
        let capabilities = self.probe();
        let mut facts = BTreeMap::new();
        facts.insert(
            "apparmor_enabled",
            capabilities.apparmor_enabled.to_string(),
        );
        facts.insert(
            "apparmor_profile_available",
            capabilities.apparmor_profile_available.to_string(),
        );
        facts.insert("cgroup_v2", capabilities.cgroup_v2.to_string());
        facts.insert(
            "landlock_abi",
            capabilities
                .landlock_abi
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unavailable".to_string()),
        );
        facts.insert(
            "namespace_isolation_available",
            capabilities.namespace_isolation_available.to_string(),
        );
        facts.insert(
            "no_new_privs_available",
            capabilities.no_new_privs_available.to_string(),
        );
        facts.insert("pidfd_available", capabilities.pidfd_available.to_string());
        facts.insert(
            "private_filesystem_view_available",
            capabilities.private_filesystem_view_available.to_string(),
        );
        facts.insert(
            "seccomp_available",
            capabilities.seccomp_available.to_string(),
        );
        facts.insert(
            "systemd_user_manager",
            capabilities.systemd_user_manager.to_string(),
        );

        facts
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn parse_effective_uid(status: &str) -> Option<u32> {
    let value = parse_proc_status_field(status, "Uid")?;
    let mut fields = value.split_whitespace();
    let _real = fields.next()?;
    fields.next()?.parse().ok()
}

fn parse_proc_status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status.lines().find_map(|line| {
        let (candidate, value) = line.split_once(':')?;
        (candidate.trim() == key).then_some(value.trim())
    })
}

fn systemd_user_manager_path(effective_uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/user/{effective_uid}/systemd/private"))
}

fn parse_u64(value: &str) -> Option<u64> {
    value.trim().parse().ok()
}

pub(crate) fn apparmor_profile_is_enforced(profiles: &str, expected_profile: &str) -> bool {
    profiles.lines().any(|line| {
        let trimmed = line.trim();
        if let Some(remainder) = trimmed.strip_prefix(expected_profile) {
            let mode = remainder.trim();
            mode == "(enforce)"
        } else {
            false
        }
    })
}

pub(crate) fn apparmor_profile_is_complain(profiles: &str, expected_profile: &str) -> bool {
    profiles.lines().any(|line| {
        let trimmed = line.trim();
        if let Some(remainder) = trimmed.strip_prefix(expected_profile) {
            let mode = remainder.trim();
            mode == "(complain)"
        } else {
            false
        }
    })
}

fn apparmor_profile_is_loaded(profiles: &str, expected_profile: &str) -> bool {
    profiles.lines().any(|line| {
        line.strip_prefix(expected_profile)
            .is_some_and(|remainder| remainder.is_empty() || remainder.starts_with(' '))
    })
}

fn trusted_installed_apparmor_profile(profile: &str) -> bool {
    if profile != STRICT_APPARMOR_PROFILE {
        return false;
    }

    let metadata = match fs::symlink_metadata(APPARMOR_INSTALLED_PROFILE) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0 {
            return false;
        }
    }

    fs::read_to_string(APPARMOR_INSTALLED_PROFILE)
        .is_ok_and(|contents| contents == STRICT_APPARMOR_SOURCE)
}

fn trusted_workspace_mountpoint() -> bool {
    let metadata = match fs::symlink_metadata(STRICT_WORKSPACE_MOUNTPOINT) {
        Ok(metadata) => metadata,
        Err(_) => return false,
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if metadata.uid() != 0 || metadata.permissions().mode() & 0o022 != 0 {
            return false;
        }
    }

    fs::read_dir(STRICT_WORKSPACE_MOUNTPOINT)
        .ok()
        .is_some_and(|mut entries| entries.next().is_none())
}

fn seccomp_actions_are_sufficient(actions: &str) -> bool {
    let actions: std::collections::BTreeSet<_> = actions.split_whitespace().collect();
    actions.contains("allow")
        && actions.contains("errno")
        && (actions.contains("kill_process") || actions.contains("kill_thread"))
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86"
    )
))]
pub(crate) fn query_landlock_abi() -> Option<u32> {
    use std::ffi::c_void;
    use std::os::raw::c_long;

    const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
    const LANDLOCK_CREATE_RULESET_VERSION: c_long = 1;

    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }

    // Linux documents ABI discovery as landlock_create_ruleset(NULL, 0, VERSION).
    // This call is read-only: it creates no ruleset and changes no process state.
    let result = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<c_void>(),
            0_usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };

    u32::try_from(result).ok().filter(|value| *value > 0)
}

#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86"
    )
)))]
pub(crate) fn query_landlock_abi() -> Option<u32> {
    None
}

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86"
    )
))]
fn query_pidfd_available() -> bool {
    use std::os::raw::{c_int, c_long};

    const SYS_PIDFD_OPEN: c_long = 434;

    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
        fn close(fd: c_int) -> c_int;
    }

    // pidfd_open on our own live PID is a side-effect-free feature probe. Close the
    // returned descriptor immediately so probing cannot leak process handles.
    let result = unsafe { syscall(SYS_PIDFD_OPEN, std::process::id() as c_int, 0_u32) };
    if result < 0 {
        return false;
    }

    let fd = result as c_int;
    let _ = unsafe { close(fd) };
    true
}

#[cfg(not(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86"
    )
)))]
fn query_pidfd_available() -> bool {
    false
}
