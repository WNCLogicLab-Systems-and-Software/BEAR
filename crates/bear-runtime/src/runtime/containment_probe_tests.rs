use crate::runtime::containment_probe::{ContainmentProbeSource, LinuxContainmentProbe};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Default)]
struct FakeContainmentProbeSource {
    files: BTreeMap<String, String>,
    paths: BTreeSet<String>,
    landlock_abi: Option<u32>,
    pidfd_available: bool,
    apparmor_profile_installed: bool,
    workspace_mountpoint_available: bool,
}

impl FakeContainmentProbeSource {
    fn supported() -> Self {
        let mut source = Self {
            landlock_abi: Some(8),
            pidfd_available: true,
            workspace_mountpoint_available: true,
            ..Self::default()
        };

        source.files.insert(
            "/proc/self/status".to_string(),
            "Name:\ttest\nUid:\t1000\t1000\t1000\t1000\nNoNewPrivs:\t0\nSeccomp:\t0\n".to_string(),
        );
        source.files.insert(
            "/proc/sys/user/max_user_namespaces".to_string(),
            "4096\n".to_string(),
        );
        source.files.insert(
            "/proc/sys/kernel/unprivileged_userns_clone".to_string(),
            "1\n".to_string(),
        );
        source.files.insert(
            "/sys/module/apparmor/parameters/enabled".to_string(),
            "Y\n".to_string(),
        );
        source.files.insert(
            "/sys/kernel/security/apparmor/profiles".to_string(),
            "bear-worker-v1 (enforce)\nother-profile (enforce)\n".to_string(),
        );
        source.files.insert(
            "/proc/sys/kernel/seccomp/actions_avail".to_string(),
            "kill_process kill_thread trap errno user_notif trace log allow\n".to_string(),
        );

        for path in [
            "/sys/fs/cgroup/cgroup.controllers",
            "/proc/self/ns/mnt",
            "/proc/self/ns/pid",
            "/proc/self/ns/net",
            "/proc/self/ns/ipc",
            "/proc/self/ns/user",
            "/run/user/1000/systemd/private",
        ] {
            source.paths.insert(path.to_string());
        }

        source
    }
}

impl ContainmentProbeSource for FakeContainmentProbeSource {
    fn read_to_string(&self, path: &Path) -> Option<String> {
        self.files.get(path.to_str()?).cloned()
    }

    fn path_exists(&self, path: &Path) -> bool {
        path.to_str().is_some_and(|path| self.paths.contains(path))
    }

    fn landlock_abi(&self) -> Option<u32> {
        self.landlock_abi
    }

    fn pidfd_available(&self) -> bool {
        self.pidfd_available
    }

    fn apparmor_profile_available(&self, profile: &str) -> bool {
        self.files
            .get("/sys/kernel/security/apparmor/profiles")
            .is_some_and(|profiles| {
                profiles.lines().any(|line| {
                    line.strip_prefix(profile)
                        .is_some_and(|remainder| remainder.is_empty() || remainder.starts_with(' '))
                })
            })
            || self.apparmor_profile_installed
    }

    fn workspace_mountpoint_available(&self) -> bool {
        self.workspace_mountpoint_available
    }
}

#[test]
fn containment_probe_reports_complete_supported_host_evidence() {
    let probe =
        LinuxContainmentProbe::with_source(Box::new(FakeContainmentProbeSource::supported()));
    let capabilities = probe.probe();

    assert!(capabilities.systemd_user_manager);
    assert!(capabilities.cgroup_v2);
    assert_eq!(capabilities.landlock_abi, Some(8));
    assert!(capabilities.apparmor_enabled);
    assert!(capabilities.apparmor_profile_available);
    assert!(capabilities.seccomp_available);
    assert!(capabilities.pidfd_available);
    assert!(capabilities.namespace_isolation_available);
    assert!(capabilities.no_new_privs_available);
    assert!(capabilities.private_filesystem_view_available);
}

#[test]
fn containment_probe_never_promotes_missing_or_malformed_evidence() {
    let probe = LinuxContainmentProbe::with_source(Box::new(FakeContainmentProbeSource::default()));
    let capabilities = probe.probe();

    assert!(!capabilities.systemd_user_manager);
    assert!(!capabilities.cgroup_v2);
    assert_eq!(capabilities.landlock_abi, None);
    assert!(!capabilities.apparmor_enabled);
    assert!(!capabilities.apparmor_profile_available);
    assert!(!capabilities.seccomp_available);
    assert!(!capabilities.pidfd_available);
    assert!(!capabilities.namespace_isolation_available);
    assert!(!capabilities.no_new_privs_available);
    assert!(!capabilities.private_filesystem_view_available);
}

#[test]
fn containment_probe_distinguishes_apparmor_enabled_from_profile_loaded() {
    let mut source = FakeContainmentProbeSource::supported();
    source.files.insert(
        "/sys/kernel/security/apparmor/profiles".to_string(),
        "another-profile (enforce)\n".to_string(),
    );

    let capabilities = LinuxContainmentProbe::with_source(Box::new(source)).probe();

    assert!(capabilities.apparmor_enabled);
    assert!(!capabilities.apparmor_profile_available);
}

#[test]
fn containment_probe_accepts_trusted_installed_apparmor_profile_when_profile_list_is_hidden() {
    let mut source = FakeContainmentProbeSource::supported();
    source
        .files
        .remove("/sys/kernel/security/apparmor/profiles");
    source.apparmor_profile_installed = true;

    let capabilities = LinuxContainmentProbe::with_source(Box::new(source)).probe();

    assert!(capabilities.apparmor_enabled);
    assert!(capabilities.apparmor_profile_available);
}

#[test]
fn containment_probe_fails_closed_when_profile_list_is_hidden_and_trusted_install_is_missing() {
    let mut source = FakeContainmentProbeSource::supported();
    source
        .files
        .remove("/sys/kernel/security/apparmor/profiles");
    source.apparmor_profile_installed = false;

    let capabilities = LinuxContainmentProbe::with_source(Box::new(source)).probe();

    assert!(capabilities.apparmor_enabled);
    assert!(!capabilities.apparmor_profile_available);
}

#[test]
fn containment_probe_rejects_disabled_or_malformed_user_namespace_evidence() {
    for value in ["0\n", "not-a-number\n"] {
        let mut source = FakeContainmentProbeSource::supported();
        source.files.insert(
            "/proc/sys/kernel/unprivileged_userns_clone".to_string(),
            value.to_string(),
        );

        let capabilities = LinuxContainmentProbe::with_source(Box::new(source)).probe();

        assert!(!capabilities.namespace_isolation_available);
        assert!(!capabilities.private_filesystem_view_available);
    }

    let mut source = FakeContainmentProbeSource::supported();
    source.files.insert(
        "/proc/sys/user/max_user_namespaces".to_string(),
        "0\n".to_string(),
    );
    let capabilities = LinuxContainmentProbe::with_source(Box::new(source)).probe();
    assert!(!capabilities.namespace_isolation_available);
}

#[test]
fn containment_probe_requires_trusted_workspace_mountpoint_for_private_filesystem_view() {
    let mut source = FakeContainmentProbeSource::supported();
    source.workspace_mountpoint_available = false;

    let capabilities = LinuxContainmentProbe::with_source(Box::new(source)).probe();

    assert!(!capabilities.private_filesystem_view_available);
}

#[test]
fn containment_probe_requires_sufficient_seccomp_actions() {
    let mut source = FakeContainmentProbeSource::supported();
    source.files.insert(
        "/proc/sys/kernel/seccomp/actions_avail".to_string(),
        "allow errno\n".to_string(),
    );

    let capabilities = LinuxContainmentProbe::with_source(Box::new(source)).probe();

    assert!(!capabilities.seccomp_available);
}

#[test]
fn containment_probe_uses_effective_uid_for_user_systemd_manager() {
    let mut source = FakeContainmentProbeSource::supported();
    source.files.insert(
        "/proc/self/status".to_string(),
        "Uid:\t1000\t4242\t1000\t1000\nNoNewPrivs:\t0\n".to_string(),
    );
    source.paths.remove("/run/user/1000/systemd/private");
    source
        .paths
        .insert("/run/user/4242/systemd/private".to_string());

    let capabilities = LinuxContainmentProbe::with_source(Box::new(source)).probe();

    assert!(capabilities.systemd_user_manager);
}

#[test]
fn containment_probe_diagnostic_summary_contains_only_safe_feature_facts() {
    let probe =
        LinuxContainmentProbe::with_source(Box::new(FakeContainmentProbeSource::supported()));
    let summary = probe.diagnostic_summary();

    assert!(summary.contains("landlock_abi=8"));
    assert!(summary.contains("systemd_user_manager=true"));
    assert!(!summary.contains("/home/"));
    assert!(!summary.contains("Uid:"));
    assert!(!summary.contains("bear-worker-v1 (enforce)"));
}

#[test]
#[ignore = "read-only primary-host diagnostic; run explicitly during Phase 2.4C verification"]
fn containment_probe_reports_primary_host_without_mutating_it() {
    let summary = LinuxContainmentProbe::new().diagnostic_summary();
    println!("{summary}");
}
