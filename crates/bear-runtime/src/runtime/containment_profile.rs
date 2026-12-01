use crate::runtime::containment::{
    ContainmentError, ContainmentProfileId, NetworkIsolationMode, WorkspaceAccessMode,
};

pub const STRICT_OFFLINE_PROFILE_ID: &str = "bear.worker.strict-offline.v1";
pub const STRICT_OFFLINE_APPARMOR_PROFILE: &str = "bear-worker-v1";
pub const STRICT_OFFLINE_MIN_LANDLOCK_ABI: u32 = 8;
pub const STRICT_OFFLINE_SECCOMP_DENY_GROUPS: &[&str] = &[
    "@clock",
    "@cpu-emulation",
    "@debug",
    "@module",
    "@mount",
    "@obsolete",
    "@privileged",
    "@raw-io",
    "@reboot",
    "@swap",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainmentProfile {
    pub profile_id: ContainmentProfileId,
    pub minimum_landlock_abi: u32,
    pub network_mode: NetworkIsolationMode,
    pub workspace_mode: WorkspaceAccessMode,
    pub apparmor_profile: &'static str,
    pub require_systemd_user_manager: bool,
    pub require_cgroup_v2: bool,
    pub require_private_home: bool,
    pub require_private_tmp: bool,
    pub require_private_runtime: bool,
    pub require_private_filesystem_view: bool,
    pub require_no_new_privs: bool,
    pub require_empty_capability_sets: bool,
    pub require_apparmor: bool,
    pub require_seccomp: bool,
    pub require_pidfd: bool,
    pub require_namespace_isolation: bool,
}

pub fn strict_offline_v1_profile() -> Result<ContainmentProfile, ContainmentError> {
    Ok(ContainmentProfile {
        profile_id: ContainmentProfileId::new(STRICT_OFFLINE_PROFILE_ID)?,
        minimum_landlock_abi: STRICT_OFFLINE_MIN_LANDLOCK_ABI,
        network_mode: NetworkIsolationMode::Offline,
        workspace_mode: WorkspaceAccessMode::PrivateMaterializedReadWrite,
        apparmor_profile: STRICT_OFFLINE_APPARMOR_PROFILE,
        require_systemd_user_manager: true,
        require_cgroup_v2: true,
        require_private_home: true,
        require_private_tmp: true,
        require_private_runtime: true,
        require_private_filesystem_view: true,
        require_no_new_privs: true,
        require_empty_capability_sets: true,
        require_apparmor: true,
        require_seccomp: true,
        require_pidfd: true,
        require_namespace_isolation: true,
    })
}
