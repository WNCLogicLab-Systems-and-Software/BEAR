use crate::capsule_protocol::{
    CapsuleActivationAck, CapsuleBootstrap, CapsuleCompletion, CapsuleFinalizationAck,
    CapsuleProtocolError, CapsuleReadiness, NamespaceIdentities, STRICT_APPARMOR_PROFILE,
    STRICT_MIN_LANDLOCK_ABI, read_activation_frame, read_finalization_frame,
    write_activation_ack_frame, write_completion_frame, write_finalization_ack_frame,
    write_readiness_frame,
};
use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, RestrictSelfAttr, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus, make_bitflags,
};
use std::fs;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

const RUNTIME_READ_ONLY_PATHS: &[&str] = &["/usr", "/etc", "/bin", "/lib", "/lib64"];
const RUNTIME_READ_WRITE_DEVICE_PATHS: &[&str] = &["/dev/null", "/dev/zero"];
const RUNTIME_READ_ONLY_DEVICE_PATHS: &[&str] = &["/dev/random", "/dev/urandom"];
const CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapsuleLinuxError {
    InvalidBootstrap,
    CgroupMismatch,
    NoNewPrivilegesMissing,
    CapabilitySetNotEmpty,
    AppArmorMismatch,
    SeccompMissing,
    NamespaceIsolationMissing,
    RuntimeStructureFailed,
    LandlockAbiTooOld,
    LandlockApplyFailed,
    ReadinessWriteFailed,
    WorkerLaunchFailed,
    WorkerWaitFailed,
    ControlChannelLost,
    ControlProtocolViolation,
}

pub const fn capsule_linux_reason(error: CapsuleLinuxError) -> &'static str {
    match error {
        CapsuleLinuxError::InvalidBootstrap => "capsule_bootstrap_invalid",
        CapsuleLinuxError::CgroupMismatch => "cgroup_binding_mismatch",
        CapsuleLinuxError::NoNewPrivilegesMissing => "no_new_privs_missing",
        CapsuleLinuxError::CapabilitySetNotEmpty => "capability_set_not_empty",
        CapsuleLinuxError::AppArmorMismatch => "apparmor_profile_mismatch",
        CapsuleLinuxError::SeccompMissing => "seccomp_unavailable",
        CapsuleLinuxError::NamespaceIsolationMissing => "namespace_isolation_failed",
        CapsuleLinuxError::RuntimeStructureFailed => "capsule_runtime_structure_failed",
        CapsuleLinuxError::LandlockAbiTooOld => "landlock_abi_too_old",
        CapsuleLinuxError::LandlockApplyFailed => "landlock_apply_failed",
        CapsuleLinuxError::ReadinessWriteFailed => "capsule_readiness_write_failed",
        CapsuleLinuxError::WorkerLaunchFailed => "capsule_worker_launch_failed",
        CapsuleLinuxError::WorkerWaitFailed => "capsule_worker_wait_failed",
        CapsuleLinuxError::ControlChannelLost => "control_channel_lost",
        CapsuleLinuxError::ControlProtocolViolation => "control_protocol_violation",
    }
}

pub fn validate_minimum_landlock_abi(reported_abi: u32) -> Result<(), CapsuleLinuxError> {
    if reported_abi < STRICT_MIN_LANDLOCK_ABI {
        return Err(CapsuleLinuxError::LandlockAbiTooOld);
    }
    Ok(())
}

pub fn prepare_private_runtime(workspace_root: &Path) -> Result<(), CapsuleLinuxError> {
    if workspace_root != Path::new("/workspace") {
        return Err(CapsuleLinuxError::InvalidBootstrap);
    }

    for path in [
        workspace_root.join(".bear-home"),
        workspace_root.join(".bear-runtime"),
    ] {
        fs::create_dir_all(&path).map_err(|_| CapsuleLinuxError::RuntimeStructureFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .map_err(|_| CapsuleLinuxError::RuntimeStructureFailed)?;
        }
    }
    Ok(())
}

pub fn verify_strict_outer_state(bootstrap: &CapsuleBootstrap) -> Result<(), CapsuleLinuxError> {
    bootstrap
        .validate()
        .map_err(|_| CapsuleLinuxError::InvalidBootstrap)?;

    let cgroup =
        fs::read_to_string("/proc/self/cgroup").map_err(|_| CapsuleLinuxError::CgroupMismatch)?;
    let observed_cgroup = cgroup.lines().find_map(|line| {
        let mut parts = line.splitn(3, ':');
        let hierarchy = parts.next()?;
        let controllers = parts.next()?;
        let path = parts.next()?;
        (hierarchy == "0" && controllers.is_empty()).then_some(path)
    });
    if observed_cgroup != Some(bootstrap.expected_control_group.as_str()) {
        return Err(CapsuleLinuxError::CgroupMismatch);
    }

    let status =
        fs::read_to_string("/proc/self/status").map_err(|_| CapsuleLinuxError::InvalidBootstrap)?;
    if proc_status_value(&status, "NoNewPrivs") != Some("1") {
        return Err(CapsuleLinuxError::NoNewPrivilegesMissing);
    }
    for key in ["CapEff", "CapAmb"] {
        let value =
            proc_status_value(&status, key).ok_or(CapsuleLinuxError::CapabilitySetNotEmpty)?;
        if !value.bytes().all(|byte| byte == b'0') {
            return Err(CapsuleLinuxError::CapabilitySetNotEmpty);
        }
    }
    verify_seccomp_filter_mode(&status)?;

    let apparmor = fs::read_to_string("/proc/self/attr/current")
        .map_err(|_| CapsuleLinuxError::AppArmorMismatch)?;
    verify_apparmor_enforcement(&apparmor, STRICT_APPARMOR_PROFILE)?;

    let NamespaceIdentities {
        mnt,
        pid,
        net,
        ipc,
        user,
    } = &bootstrap.host_namespaces;
    for (namespace, host_identity) in [
        ("mnt", mnt),
        ("pid", pid),
        ("net", net),
        ("ipc", ipc),
        ("user", user),
    ] {
        let own = fs::read_link(format!("/proc/self/ns/{namespace}"))
            .map_err(|_| CapsuleLinuxError::NamespaceIsolationMissing)?;
        if own.to_string_lossy() == host_identity.as_str() {
            return Err(CapsuleLinuxError::NamespaceIsolationMissing);
        }
    }

    Ok(())
}

pub fn apply_strict_landlock(workspace_root: &Path) -> Result<(), CapsuleLinuxError> {
    if workspace_root != Path::new("/workspace") && !workspace_root.is_absolute() {
        return Err(CapsuleLinuxError::InvalidBootstrap);
    }

    let abi = ABI::V8;
    let access_all = AccessFs::from_all(abi);
    let access_read = AccessFs::from_read(abi);

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(access_all)
        .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?
        .create()
        .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?
        .set_compatibility(CompatLevel::HardRequirement)
        .all_threads(true)
        .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?
        .no_new_privs(true);

    ruleset = ruleset
        .add_rule(PathBeneath::new(
            PathFd::new(workspace_root).map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?,
            access_all,
        ))
        .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?;

    for runtime_path in RUNTIME_READ_ONLY_PATHS {
        let path = Path::new(runtime_path);
        if !path.exists() {
            continue;
        }
        ruleset = ruleset
            .add_rule(PathBeneath::new(
                PathFd::new(path).map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?,
                access_read,
            ))
            .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?;
    }

    let device_read_write = make_bitflags!(AccessFs::{ReadFile | WriteFile});
    for device_path in RUNTIME_READ_WRITE_DEVICE_PATHS {
        let path = Path::new(device_path);
        if !path.exists() {
            continue;
        }
        ruleset = ruleset
            .add_rule(PathBeneath::new(
                PathFd::new(path).map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?,
                device_read_write,
            ))
            .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?;
    }

    let device_read_only = make_bitflags!(AccessFs::{ReadFile});
    for device_path in RUNTIME_READ_ONLY_DEVICE_PATHS {
        let path = Path::new(device_path);
        if !path.exists() {
            continue;
        }
        ruleset = ruleset
            .add_rule(PathBeneath::new(
                PathFd::new(path).map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?,
                device_read_only,
            ))
            .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?;
    }

    let status = ruleset
        .restrict_self()
        .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?;

    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs || !status.all_threads
    {
        return Err(CapsuleLinuxError::LandlockApplyFailed);
    }

    Ok(())
}

pub fn run_supervisor(mut control: UnixStream) -> Result<ExitStatus, CapsuleLinuxError> {
    let bootstrap = crate::capsule_protocol::read_bootstrap_frame(&mut control)
        .map_err(|_| CapsuleLinuxError::InvalidBootstrap)?;

    if let Err(error) = prepare_and_attest(&bootstrap) {
        let _ = write_readiness_frame(
            &mut control,
            &CapsuleReadiness::failed(&bootstrap, capsule_linux_reason(error)),
        );
        return Err(error);
    }

    write_readiness_frame(&mut control, &CapsuleReadiness::ready(&bootstrap))
        .map_err(|_| CapsuleLinuxError::ReadinessWriteFailed)?;

    read_activation_frame(&mut control, &bootstrap)
        .map_err(|_| CapsuleLinuxError::ControlProtocolViolation)?;

    set_close_on_exec(control.as_raw_fd())?;

    let mut child = match spawn_worker(&bootstrap) {
        Ok(child) => child,
        Err(error) => {
            let _ = write_activation_ack_frame(
                &mut control,
                &CapsuleActivationAck::failed(&bootstrap, capsule_linux_reason(error)),
            );
            return Err(error);
        }
    };

    write_activation_ack_frame(&mut control, &CapsuleActivationAck::activated(&bootstrap))
        .map_err(|_| CapsuleLinuxError::ControlProtocolViolation)?;

    control
        .set_nonblocking(true)
        .map_err(|_| CapsuleLinuxError::ControlProtocolViolation)?;

    let status = supervise_child(&mut child, &mut control)?;

    control
        .set_nonblocking(false)
        .map_err(|_| CapsuleLinuxError::ControlProtocolViolation)?;

    let completion = if let Some(code) = status.code() {
        CapsuleCompletion::exited(&bootstrap, code)
    } else if let Some(signal) = status.signal() {
        CapsuleCompletion::signaled(&bootstrap, signal)
    } else {
        return Err(CapsuleLinuxError::WorkerWaitFailed);
    };
    write_completion_frame(&mut control, &completion, &bootstrap)
        .map_err(|_| CapsuleLinuxError::ControlChannelLost)?;

    match read_finalization_frame(&mut control, &bootstrap) {
        Ok(_) => {}
        Err(CapsuleProtocolError::Io) => return Err(CapsuleLinuxError::ControlChannelLost),
        Err(_) => return Err(CapsuleLinuxError::ControlProtocolViolation),
    }

    write_finalization_ack_frame(&mut control, &CapsuleFinalizationAck::finalized(&bootstrap))
        .map_err(|_| CapsuleLinuxError::ControlChannelLost)?;

    Ok(status)
}

fn prepare_and_attest(bootstrap: &CapsuleBootstrap) -> Result<(), CapsuleLinuxError> {
    bootstrap
        .validate()
        .map_err(|_| CapsuleLinuxError::InvalidBootstrap)?;
    validate_minimum_landlock_abi(bootstrap.minimum_landlock_abi)?;
    verify_strict_outer_state(bootstrap)?;
    prepare_private_runtime(Path::new(&bootstrap.workspace_root))?;
    apply_strict_landlock(Path::new(&bootstrap.workspace_root))
}

fn spawn_worker(bootstrap: &CapsuleBootstrap) -> Result<Child, CapsuleLinuxError> {
    let environment = fixed_worker_environment(&bootstrap.environment_keys)?;

    let mut command = Command::new(&bootstrap.worker_executable);
    command
        .args(&bootstrap.worker_argv)
        .current_dir(&bootstrap.working_directory)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    for (key, value) in environment {
        command.env(key, value);
    }

    command
        .spawn()
        .map_err(|_| CapsuleLinuxError::WorkerLaunchFailed)
}

fn supervise_child(
    child: &mut Child,
    control: &mut UnixStream,
) -> Result<ExitStatus, CapsuleLinuxError> {
    let mut probe = [0_u8; 1];
    loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|_| CapsuleLinuxError::WorkerWaitFailed)?
        {
            return Ok(status);
        }

        match control.read(&mut probe) {
            Ok(0) => {
                terminate_child(child);
                return Err(CapsuleLinuxError::ControlChannelLost);
            }
            Ok(_) => {
                terminate_child(child);
                return Err(CapsuleLinuxError::ControlProtocolViolation);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {
                terminate_child(child);
                return Err(CapsuleLinuxError::ControlChannelLost);
            }
        }

        thread::sleep(CONTROL_POLL_INTERVAL);
    }
}

fn terminate_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn fixed_worker_environment(
    keys: &[String],
) -> Result<Vec<(&'static str, &'static str)>, CapsuleLinuxError> {
    let mut environment = vec![
        ("HOME", "/workspace/.bear-home"),
        ("TMPDIR", "/tmp"),
        ("XDG_RUNTIME_DIR", "/workspace/.bear-runtime"),
    ];

    for key in keys {
        let pair = match key.as_str() {
            "PATH" => (
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            ),
            "LANG" => ("LANG", "C.UTF-8"),
            "LC_ALL" => ("LC_ALL", "C.UTF-8"),
            "CARGO_TERM_COLOR" => ("CARGO_TERM_COLOR", "never"),
            "RUST_BACKTRACE" => ("RUST_BACKTRACE", "1"),
            "TERM" => ("TERM", "dumb"),
            _ => return Err(CapsuleLinuxError::InvalidBootstrap),
        };
        if !environment.iter().any(|(existing, _)| *existing == pair.0) {
            environment.push(pair);
        }
    }

    Ok(environment)
}

pub fn verify_seccomp_filter_mode(status: &str) -> Result<(), CapsuleLinuxError> {
    let seccomp = proc_status_value(status, "Seccomp")
        .and_then(|value| value.parse::<u32>().ok())
        .unwrap_or(0);
    // Linux /proc/PID/status Seccomp field values:
    // 0: SECCOMP_MODE_DISABLED
    // 1: SECCOMP_MODE_STRICT
    // 2: SECCOMP_MODE_FILTER
    // BEAR capsules require active seccomp BPF filter mode (2).
    if seccomp != 2 {
        return Err(CapsuleLinuxError::SeccompMissing);
    }
    Ok(())
}

pub fn verify_apparmor_enforcement(
    attr: &str,
    expected_profile: &str,
) -> Result<(), CapsuleLinuxError> {
    let trimmed = attr.trim();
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
            return Err(CapsuleLinuxError::AppArmorMismatch);
        }
    }

    // Exact profile match directly or as an exact member of a stacked label (//&)
    let has_profile = profile_part
        .split("//&")
        .any(|p| p.trim() == expected_profile);

    if !has_profile {
        return Err(CapsuleLinuxError::AppArmorMismatch);
    }
    Ok(())
}

fn proc_status_value<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status.lines().find_map(|line| {
        let (candidate, value) = line.split_once(':')?;
        (candidate.trim() == key).then_some(value.trim())
    })
}

fn set_close_on_exec(fd: RawFd) -> Result<(), CapsuleLinuxError> {
    const F_GETFD: i32 = 1;
    const F_SETFD: i32 = 2;
    const FD_CLOEXEC: i32 = 1;

    unsafe extern "C" {
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }

    // SAFETY: fcntl is called with a live UnixStream descriptor and commands
    // that read/write only the descriptor flags. No pointer arguments exist.
    let flags = unsafe { fcntl(fd, F_GETFD) };
    if flags < 0 {
        return Err(CapsuleLinuxError::ControlProtocolViolation);
    }
    // SAFETY: same invariant as above; OR-ing FD_CLOEXEC preserves other flags.
    if unsafe { fcntl(fd, F_SETFD, flags | FD_CLOEXEC) } < 0 {
        return Err(CapsuleLinuxError::ControlProtocolViolation);
    }
    Ok(())
}

pub fn control_stream_from_fd(fd: RawFd) -> Result<UnixStream, CapsuleLinuxError> {
    if fd < 3 {
        return Err(CapsuleLinuxError::InvalidBootstrap);
    }
    // SAFETY: the caller transfers ownership of an explicitly supplied control
    // descriptor. The returned UnixStream is the sole owner in this process.
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

fn duplicate_control_fd_above_stdio(fd: RawFd) -> Result<UnixStream, CapsuleLinuxError> {
    if fd < 0 {
        return Err(CapsuleLinuxError::InvalidBootstrap);
    }

    // SAFETY: fcntl duplicates a live descriptor and returns a new descriptor
    // owned by this process. F_DUPFD_CLOEXEC guarantees the duplicate is >= 3
    // and cannot leak across worker exec.
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicated < 3 {
        return Err(CapsuleLinuxError::ControlProtocolViolation);
    }

    // SAFETY: the successful fcntl call above created a fresh descriptor that
    // has no other Rust owner.
    Ok(unsafe { UnixStream::from_raw_fd(duplicated) })
}

pub fn control_stream_from_systemd_stdin() -> Result<UnixStream, CapsuleLinuxError> {
    let stream = duplicate_control_fd_above_stdio(libc::STDIN_FILENO)?;

    // systemd's StandardInputFileDescriptor hands the transported descriptor
    // to the service as fd 0. Normalize it immediately into a private fd >= 3
    // before any lifecycle protocol work, then retire the stdio alias.
    // SAFETY: fd 0 belongs to this short-lived trusted supervisor process.
    if unsafe { libc::close(libc::STDIN_FILENO) } != 0 {
        return Err(CapsuleLinuxError::ControlProtocolViolation);
    }

    Ok(stream)
}

pub fn run_landlock_self_test(
    workspace: &Path,
    denied_path: &Path,
    launch_marker: Option<&Path>,
) -> Result<(), CapsuleLinuxError> {
    validate_minimum_landlock_abi(STRICT_MIN_LANDLOCK_ABI)?;
    apply_strict_landlock(workspace)?;

    if let Some(marker) = launch_marker {
        fs::write(marker, b"landlock-applied")
            .map_err(|_| CapsuleLinuxError::RuntimeStructureFailed)?;
    }

    let allowed = workspace.join("allowed.txt");
    fs::read_to_string(&allowed).map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?;
    fs::write(workspace.join("worker-write.txt"), b"allowed")
        .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?;

    if fs::read_to_string(denied_path).is_ok() {
        return Err(CapsuleLinuxError::LandlockApplyFailed);
    }
    if fs::write(denied_path, b"forbidden").is_ok() {
        return Err(CapsuleLinuxError::LandlockApplyFailed);
    }

    let child = Command::new("/usr/bin/cat")
        .arg(denied_path)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|_| CapsuleLinuxError::LandlockApplyFailed)?;
    if child.success() {
        return Err(CapsuleLinuxError::LandlockApplyFailed);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;

    #[test]
    fn landlock_rejects_abi_below_strict_minimum() {
        assert_eq!(
            validate_minimum_landlock_abi(7).unwrap_err(),
            CapsuleLinuxError::LandlockAbiTooOld
        );
        assert!(validate_minimum_landlock_abi(8).is_ok());
        assert!(validate_minimum_landlock_abi(9).is_ok());
    }

    #[test]
    fn apparmor_enforcement_requires_exact_profile_and_enforce_mode() {
        // Valid exact enforce cases
        assert!(
            verify_apparmor_enforcement("bear-worker-v1 (enforce)\n", STRICT_APPARMOR_PROFILE)
                .is_ok()
        );
        assert!(
            verify_apparmor_enforcement("bear-worker-v1 (enforce)", STRICT_APPARMOR_PROFILE)
                .is_ok()
        );
        assert!(verify_apparmor_enforcement("bear-worker-v1", STRICT_APPARMOR_PROFILE).is_ok());

        // Stacked profiles in enforce mode where expected profile is an exact member
        assert!(
            verify_apparmor_enforcement(
                "bear-worker-v1//&unconfined (enforce)",
                STRICT_APPARMOR_PROFILE
            )
            .is_ok()
        );
        assert!(
            verify_apparmor_enforcement(
                "unconfined//&bear-worker-v1 (enforce)",
                STRICT_APPARMOR_PROFILE
            )
            .is_ok()
        );

        // Stacked profiles with evil / prefix spoofing MUST be rejected
        assert_eq!(
            verify_apparmor_enforcement(
                "bear-worker-v1-evil//&unconfined (enforce)",
                STRICT_APPARMOR_PROFILE
            )
            .unwrap_err(),
            CapsuleLinuxError::AppArmorMismatch
        );

        // Stacked profiles in complain mode MUST be rejected
        assert_eq!(
            verify_apparmor_enforcement(
                "bear-worker-v1//&unconfined (complain)",
                STRICT_APPARMOR_PROFILE
            )
            .unwrap_err(),
            CapsuleLinuxError::AppArmorMismatch
        );

        // Complain mode MUST be rejected
        assert_eq!(
            verify_apparmor_enforcement("bear-worker-v1 (complain)", STRICT_APPARMOR_PROFILE)
                .unwrap_err(),
            CapsuleLinuxError::AppArmorMismatch
        );

        // Prefix match with different profile MUST be rejected
        assert_eq!(
            verify_apparmor_enforcement("bear-worker-v1-evil (enforce)", STRICT_APPARMOR_PROFILE)
                .unwrap_err(),
            CapsuleLinuxError::AppArmorMismatch
        );

        // Unconfined and arbitrary profiles MUST be rejected
        assert_eq!(
            verify_apparmor_enforcement("unconfined", STRICT_APPARMOR_PROFILE).unwrap_err(),
            CapsuleLinuxError::AppArmorMismatch
        );
        assert_eq!(
            verify_apparmor_enforcement("other-profile (enforce)", STRICT_APPARMOR_PROFILE)
                .unwrap_err(),
            CapsuleLinuxError::AppArmorMismatch
        );
    }

    #[test]
    fn seccomp_requires_active_bpf_filter_mode() {
        // Mode 2 (SECCOMP_MODE_FILTER) is mandatory
        assert!(verify_seccomp_filter_mode("Name:\ttest\nSeccomp:\t2\nSigPnd:\t0\n").is_ok());

        // Mode 0 (disabled) must fail closed
        assert_eq!(
            verify_seccomp_filter_mode("Name:\ttest\nSeccomp:\t0\n").unwrap_err(),
            CapsuleLinuxError::SeccompMissing
        );

        // Mode 1 (strict) is insufficient for systemd filter policies and must fail closed
        assert_eq!(
            verify_seccomp_filter_mode("Name:\ttest\nSeccomp:\t1\n").unwrap_err(),
            CapsuleLinuxError::SeccompMissing
        );

        // Missing field must fail closed
        assert_eq!(
            verify_seccomp_filter_mode("Name:\ttest\n").unwrap_err(),
            CapsuleLinuxError::SeccompMissing
        );
    }

    #[test]
    fn landlock_environment_is_fixed_and_rejects_unreviewed_keys() {
        let environment = fixed_worker_environment(&[
            "PATH".to_string(),
            "LANG".to_string(),
            "CARGO_TERM_COLOR".to_string(),
        ])
        .unwrap();
        assert!(environment.contains(&("HOME", "/workspace/.bear-home")));
        assert!(environment.contains(&("LANG", "C.UTF-8")));
        assert_eq!(
            fixed_worker_environment(&["DBUS_SESSION_BUS_ADDRESS".to_string()]).unwrap_err(),
            CapsuleLinuxError::InvalidBootstrap
        );
    }

    #[test]
    fn landlock_reason_codes_are_path_free() {
        for error in [
            CapsuleLinuxError::LandlockAbiTooOld,
            CapsuleLinuxError::LandlockApplyFailed,
            CapsuleLinuxError::ControlChannelLost,
        ] {
            let reason = capsule_linux_reason(error);
            assert!(!reason.contains('/'));
            assert!(!reason.contains("home"));
        }
    }

    fn task2_bootstrap(
        executable: &str,
        argv: Vec<String>,
        working_directory: &str,
    ) -> CapsuleBootstrap {
        CapsuleBootstrap {
            schema_version: crate::capsule_protocol::CAPSULE_PROTOCOL_VERSION,
            profile_id: crate::capsule_protocol::STRICT_PROFILE_ID.to_string(),
            capsule_uid: "phase24d-task2".to_string(),
            spec_digest:
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            expected_unit_name: "bear-worker-phase24d-task2.service".to_string(),
            expected_control_group:
                "/user.slice/user-1000.slice/user@1000.service/app.slice/bear-worker-phase24d-task2.service"
                    .to_string(),
            apparmor_profile: STRICT_APPARMOR_PROFILE.to_string(),
            minimum_landlock_abi: STRICT_MIN_LANDLOCK_ABI,
            host_namespaces: NamespaceIdentities {
                mnt: "mnt:[4026531841]".to_string(),
                pid: "pid:[4026531842]".to_string(),
                net: "net:[4026531843]".to_string(),
                ipc: "ipc:[4026531844]".to_string(),
                user: "user:[4026531845]".to_string(),
            },
            workspace_root: "/workspace".to_string(),
            worker_executable: executable.to_string(),
            worker_argv: argv,
            working_directory: working_directory.to_string(),
            environment_keys: vec!["PATH".to_string(), "LANG".to_string()],
        }
    }

    #[cfg(target_os = "linux")]
    fn assert_control_socket_not_inherited(child: &Child, control_target: &Path) {
        let fd_dir = format!("/proc/{}/fd", child.id());

        for entry in fs::read_dir(&fd_dir).unwrap() {
            let entry = entry.unwrap();

            let target = match fs::read_link(entry.path()) {
                Ok(target) => target,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                Err(error) => {
                    panic!(
                        "unable to inspect child descriptor {}: {error}",
                        entry.path().display()
                    );
                }
            };

            assert_ne!(
                target,
                control_target,
                "the trusted lifecycle socket survived worker exec as child fd {}",
                entry.file_name().to_string_lossy()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lifecycle_control_fd_is_close_on_exec_and_worker_stdin_is_null() {
        let (control, _peer) = UnixStream::pair().unwrap();
        let control_fd = control.as_raw_fd();
        set_close_on_exec(control_fd).unwrap();
        let control_target = fs::read_link(format!("/proc/self/fd/{control_fd}")).unwrap();

        // SAFETY: F_GETFD reads flags for a live descriptor and has no pointer arguments.
        let flags = unsafe { libc::fcntl(control_fd, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);

        let bootstrap = task2_bootstrap("/usr/bin/sleep", vec!["2".to_string()], "/tmp");
        let mut child = spawn_worker(&bootstrap).unwrap();

        let stdin_target = fs::read_link(format!("/proc/{}/fd/0", child.id())).unwrap();
        assert_eq!(stdin_target, PathBuf::from("/dev/null"));
        assert_control_socket_not_inherited(&child, &control_target);

        terminate_child(&mut child);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lifecycle_control_fd_does_not_survive_shell_python_node_or_helper_exec() {
        let cases: Vec<(&str, Vec<String>)> = vec![
            (
                "/bin/sh",
                vec!["-c".to_string(), "exec /usr/bin/sleep 30".to_string()],
            ),
            (
                "/usr/bin/python3",
                vec!["-c".to_string(), "import time; time.sleep(30)".to_string()],
            ),
            ("/usr/bin/sleep", vec!["30".to_string()]),
        ];

        for (executable, argv) in cases {
            if !Path::new(executable).exists() {
                continue;
            }

            let (control, _peer) = UnixStream::pair().unwrap();
            let control_fd = control.as_raw_fd();
            set_close_on_exec(control_fd).unwrap();
            let control_target = fs::read_link(format!("/proc/self/fd/{control_fd}")).unwrap();

            let bootstrap = task2_bootstrap(executable, argv, "/tmp");
            let mut child = spawn_worker(&bootstrap).unwrap();
            assert_control_socket_not_inherited(&child, &control_target);
            terminate_child(&mut child);
        }

        let node = "/usr/bin/node";
        if Path::new(node).exists() {
            let (control, _peer) = UnixStream::pair().unwrap();
            let control_fd = control.as_raw_fd();
            set_close_on_exec(control_fd).unwrap();
            let control_target = fs::read_link(format!("/proc/self/fd/{control_fd}")).unwrap();

            let bootstrap = task2_bootstrap(
                node,
                vec!["-e".to_string(), "setTimeout(() => {}, 30000)".to_string()],
                "/tmp",
            );
            let mut child = spawn_worker(&bootstrap).unwrap();
            assert_control_socket_not_inherited(&child, &control_target);
            terminate_child(&mut child);
        }
    }

    #[test]
    fn lifecycle_control_rejects_stdio_descriptors() {
        for fd in [0, 1, 2] {
            assert_eq!(
                control_stream_from_fd(fd).unwrap_err(),
                CapsuleLinuxError::InvalidBootstrap
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_control_handoff_is_duplicated_above_stdio_and_close_on_exec() {
        let (control, _peer) = UnixStream::pair().unwrap();
        let duplicate = duplicate_control_fd_above_stdio(control.as_raw_fd()).unwrap();
        let duplicate_fd = duplicate.as_raw_fd();

        assert!(duplicate_fd >= 3);
        assert_ne!(duplicate_fd, control.as_raw_fd());

        // SAFETY: F_GETFD reads flags for a live descriptor and has no pointer arguments.
        let flags = unsafe { libc::fcntl(duplicate_fd, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn post_activation_payload_is_protocol_violation_and_kills_worker() {
        let (mut supervisor_control, mut bear_control) = UnixStream::pair().unwrap();
        supervisor_control.set_nonblocking(true).unwrap();

        let mut child = Command::new("/usr/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();

        bear_control.write_all(b"x").unwrap();
        let result = supervise_child(&mut child, &mut supervisor_control);

        assert_eq!(
            result.unwrap_err(),
            CapsuleLinuxError::ControlProtocolViolation
        );
        assert!(child.try_wait().unwrap().is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lifecycle_control_loss_still_kills_worker() {
        let (mut supervisor_control, bear_control) = UnixStream::pair().unwrap();
        supervisor_control.set_nonblocking(true).unwrap();

        let mut child = Command::new("/usr/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();

        drop(bear_control);
        let result = supervise_child(&mut child, &mut supervisor_control);

        assert_eq!(result.unwrap_err(), CapsuleLinuxError::ControlChannelLost);
        assert!(child.try_wait().unwrap().is_some());
    }
}
