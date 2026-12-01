use crate::runtime::containment::{
    CapsuleUid, ContainmentError, HostContainmentCapabilities, ResourceBudget,
};
use crate::runtime::containment_compiler::{
    ContainmentCompiler, ContainmentPlan, WorkerCapsuleSpec, WorkspaceBindingSpec,
};
use crate::runtime::containment_profile::{
    STRICT_OFFLINE_APPARMOR_PROFILE, STRICT_OFFLINE_SECCOMP_DENY_GROUPS, strict_offline_v1_profile,
};
use crate::runtime::systemd_capsule_backend::{
    CapsuleUnitBackend, CapsuleUnitStatus, LinuxSystemdCapsuleBackend, StartedCapsuleUnit,
    SystemdBindPath, SystemdProperty, SystemdPropertyName, SystemdPropertyValue, SystemdTransport,
    ZbusSystemdTransport, compile_systemd_properties,
};
use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn strict_host() -> HostContainmentCapabilities {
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

fn strict_plan() -> ContainmentPlan {
    let spec = WorkerCapsuleSpec {
        capsule_uid: CapsuleUid::new("task5-capsule").unwrap(),
        workspace: WorkspaceBindingSpec {
            source_identity: "repo:task5".to_string(),
            source_revision: "0123456789abcdef0123456789abcdef01234567".to_string(),
            materialization_identity: "task5-materialization".to_string(),
            host_materialized_root: PathBuf::from("/var/tmp/bear/task5/workspace"),
        },
        executable: PathBuf::from("/workspace/bin/worker"),
        argv: vec![
            "--property=Delegate=true".to_string(),
            "MemoryMax=18446744073709551615".to_string(),
        ],
        working_directory: PathBuf::from("/workspace"),
        requested_environment_keys: vec![
            "PATH".to_string(),
            "LANG".to_string(),
            "CARGO_TERM_COLOR".to_string(),
        ],
        resource_budget: ResourceBudget::new(256 * 1024 * 1024, 512 * 1024 * 1024, 250, 150, 96)
            .unwrap(),
    };
    ContainmentCompiler::compile(&strict_offline_v1_profile().unwrap(), &strict_host(), &spec)
        .unwrap()
}

fn property<'a>(
    properties: &'a [SystemdProperty],
    name: SystemdPropertyName,
) -> &'a SystemdPropertyValue {
    &properties
        .iter()
        .find(|property| property.name == name)
        .unwrap_or_else(|| panic!("missing property {}", name.as_str()))
        .value
}

#[test]
fn systemd_capsule_backend_compiles_every_strict_property_without_duplicates() {
    let properties = compile_systemd_properties(&strict_plan()).unwrap();
    let names: BTreeSet<_> = properties.iter().map(|property| property.name).collect();
    assert_eq!(names.len(), properties.len());

    for required in [
        SystemdPropertyName::ExecStart,
        SystemdPropertyName::KillMode,
        SystemdPropertyName::KillSignal,
        SystemdPropertyName::LimitCORE,
        SystemdPropertyName::Delegate,
        SystemdPropertyName::NoNewPrivileges,
        SystemdPropertyName::OOMPolicy,
        SystemdPropertyName::PrivateTmp,
        SystemdPropertyName::PrivateNetwork,
        SystemdPropertyName::ProtectSystem,
        SystemdPropertyName::ProtectHome,
        SystemdPropertyName::BindPaths,
        SystemdPropertyName::BindReadOnlyPaths,
        SystemdPropertyName::ReadOnlyPaths,
        SystemdPropertyName::CapabilityBoundingSet,
        SystemdPropertyName::AmbientCapabilities,
        SystemdPropertyName::RestrictNamespaces,
        SystemdPropertyName::SystemCallErrorNumber,
        SystemdPropertyName::SystemCallFilter,
        SystemdPropertyName::MemoryAccounting,
        SystemdPropertyName::MemoryHigh,
        SystemdPropertyName::MemoryMax,
        SystemdPropertyName::MemorySwapMax,
        SystemdPropertyName::TasksMax,
        SystemdPropertyName::CPUWeight,
        SystemdPropertyName::CPUQuotaPerSecUSec,
        SystemdPropertyName::Environment,
        SystemdPropertyName::UnsetEnvironment,
        SystemdPropertyName::WorkingDirectory,
        SystemdPropertyName::StandardOutput,
        SystemdPropertyName::StandardError,
        SystemdPropertyName::AppArmorProfile,
    ] {
        assert!(names.contains(&required), "missing {}", required.as_str());
    }
}

#[test]
fn systemd_capsule_backend_encodes_strict_values_and_resource_limits() {
    let plan = strict_plan();
    let properties = compile_systemd_properties(&plan).unwrap();

    assert_eq!(
        property(&properties, SystemdPropertyName::KillMode),
        &SystemdPropertyValue::String("control-group".to_string())
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::KillSignal),
        &SystemdPropertyValue::I32(libc::SIGKILL)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::LimitCORE),
        &SystemdPropertyValue::U64(0)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::Delegate),
        &SystemdPropertyValue::Bool(false)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::NoNewPrivileges),
        &SystemdPropertyValue::Bool(true)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::OOMPolicy),
        &SystemdPropertyValue::String("kill".to_string())
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::CapabilityBoundingSet),
        &SystemdPropertyValue::U64(0)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::AmbientCapabilities),
        &SystemdPropertyValue::U64(0)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::RestrictNamespaces),
        &SystemdPropertyValue::U64(0),
        "strict-offline must deny every namespace type; the D-Bus mask encodes allowed types"
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::PrivateNetwork),
        &SystemdPropertyValue::Bool(true)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::MemoryAccounting),
        &SystemdPropertyValue::Bool(true)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::MemoryHigh),
        &SystemdPropertyValue::U64(plan.resource_budget.memory_high_bytes)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::MemoryMax),
        &SystemdPropertyValue::U64(plan.resource_budget.memory_max_bytes)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::MemorySwapMax),
        &SystemdPropertyValue::U64(0),
        "strict-offline must not allow swap to bypass the hard MemoryMax budget"
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::TasksMax),
        &SystemdPropertyValue::U64(u64::from(plan.resource_budget.tasks_max))
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::CPUWeight),
        &SystemdPropertyValue::U64(u64::from(plan.resource_budget.cpu_weight))
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::CPUQuotaPerSecUSec),
        &SystemdPropertyValue::U64(1_500_000)
    );

    let SystemdPropertyValue::BindPaths(bind_paths) =
        property(&properties, SystemdPropertyName::BindPaths)
    else {
        panic!("BindPaths had wrong type");
    };
    assert_eq!(
        bind_paths,
        &[SystemdBindPath {
            source: "/var/tmp/bear/task5/workspace".to_string(),
            destination: "/workspace".to_string(),
            ignore_missing: false,
            mount_flags: 0x4000,
        }]
    );

    let SystemdPropertyValue::BindPaths(supervisor_bind) =
        property(&properties, SystemdPropertyName::BindReadOnlyPaths)
    else {
        panic!("BindReadOnlyPaths had wrong type");
    };
    assert_eq!(
        supervisor_bind,
        &[SystemdBindPath {
            source: "/var/tmp/bear/task5/workspace/.bear-runtime/bear-capsule-init".to_string(),
            destination: "/workspace/.bear-runtime/bear-capsule-init".to_string(),
            ignore_missing: false,
            mount_flags: 0,
        }]
    );
    let SystemdPropertyValue::ExecStart(commands) =
        property(&properties, SystemdPropertyName::ExecStart)
    else {
        panic!("ExecStart had wrong type");
    };
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].path,
        "/workspace/.bear-runtime/bear-capsule-init"
    );
    assert_eq!(
        commands[0].argv,
        vec![
            "/workspace/.bear-runtime/bear-capsule-init".to_string(),
            "--control-stdin".to_string(),
        ]
    );

    assert_eq!(
        property(&properties, SystemdPropertyName::AppArmorProfile),
        &SystemdPropertyValue::BoolString(false, "bear-worker-v1".to_string())
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::SystemCallErrorNumber),
        &SystemdPropertyValue::I32(libc::EPERM)
    );
}

#[test]
fn strict_capsule_exposes_no_cross_capsule_or_shared_writable_host_resource() {
    let properties = compile_systemd_properties(&strict_plan()).unwrap();

    assert_eq!(
        property(&properties, SystemdPropertyName::PrivateTmp),
        &SystemdPropertyValue::Bool(true)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::PrivateIPC),
        &SystemdPropertyValue::Bool(true)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::PrivateMounts),
        &SystemdPropertyValue::Bool(true)
    );
    assert_eq!(
        property(&properties, SystemdPropertyName::PrivateNetwork),
        &SystemdPropertyValue::Bool(true)
    );

    let SystemdPropertyValue::BindPaths(writable) =
        property(&properties, SystemdPropertyName::BindPaths)
    else {
        panic!("BindPaths had wrong type");
    };
    assert_eq!(writable.len(), 1);
    assert_eq!(writable[0].destination, "/workspace");
    assert!(
        !writable[0].source.contains("bear-worker-"),
        "a capsule must not bind another capsule path writable"
    );

    let SystemdPropertyValue::BindPaths(read_only) =
        property(&properties, SystemdPropertyName::BindReadOnlyPaths)
    else {
        panic!("BindReadOnlyPaths had wrong type");
    };
    for binding in writable.iter().chain(read_only.iter()) {
        assert!(!binding.source.starts_with("/run/user/"));
        assert!(!binding.source.contains("statememory"));
        assert!(!binding.source.contains("allied-memory"));
    }
}

#[test]
fn strict_apparmor_denies_addressed_unix_and_host_runtime_sockets() {
    assert!(STRICT_APPARMOR_SOURCE.contains("deny network,"));
    assert!(STRICT_APPARMOR_SOURCE.contains(
        "unix (create, send, receive, getattr, setattr, setopt, getopt, shutdown) addr=none,"
    ));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny /run/user/** rwklm,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny /run/workbenchos/** rwklm,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny /run/bear/** rwklm,"));
}

#[test]
fn worker_strings_cannot_inject_systemd_property_names_or_shell_commands() {
    let properties = compile_systemd_properties(&strict_plan()).unwrap();

    assert_eq!(
        properties
            .iter()
            .filter(|property| property.name == SystemdPropertyName::Delegate)
            .count(),
        1
    );
    assert_eq!(
        properties
            .iter()
            .filter(|property| property.name == SystemdPropertyName::MemoryMax)
            .count(),
        1
    );

    let rendered = format!("{properties:?}");
    assert!(!rendered.contains("--property=Delegate=true"));
    assert!(!rendered.contains("18446744073709551615"));
    assert!(!rendered.contains("sh -c"));
    assert!(!rendered.contains("bash -c"));
}

#[test]
fn systemd_capsule_backend_builds_environment_from_fixed_values_only() {
    let properties = compile_systemd_properties(&strict_plan()).unwrap();
    let SystemdPropertyValue::StringList(environment) =
        property(&properties, SystemdPropertyName::Environment)
    else {
        panic!("Environment had wrong type");
    };
    assert!(environment.contains(&"HOME=/workspace/.bear-home".to_string()));
    assert!(environment.contains(
        &"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()
    ));
    assert!(environment.contains(&"LANG=C.UTF-8".to_string()));
    assert!(environment.contains(&"CARGO_TERM_COLOR=never".to_string()));

    let SystemdPropertyValue::StringList(unset) =
        property(&properties, SystemdPropertyName::UnsetEnvironment)
    else {
        panic!("UnsetEnvironment had wrong type");
    };
    for denied in [
        "DBUS_SESSION_BUS_ADDRESS",
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "SSH_AUTH_SOCK",
        "XAUTHORITY",
    ] {
        assert!(unset.contains(&denied.to_string()));
    }
}

#[derive(Default)]
struct RecordingTransport {
    starts: Mutex<Vec<(String, Vec<SystemdProperty>)>>,
    control_fds: Mutex<Vec<bool>>,
    status: Mutex<Option<CapsuleUnitStatus>>,
    stale: Mutex<Vec<StartedCapsuleUnit>>,
    stopped: Mutex<Vec<String>>,
}

impl SystemdTransport for RecordingTransport {
    fn start_transient_unit(
        &self,
        unit_name: &str,
        properties: &[SystemdProperty],
        control_fd: Option<OwnedFd>,
    ) -> Result<String, ContainmentError> {
        self.starts
            .lock()
            .unwrap()
            .push((unit_name.to_string(), properties.to_vec()));
        self.control_fds.lock().unwrap().push(control_fd.is_some());
        Ok("/org/freedesktop/systemd1/unit/bear_2dworker_2dtask5_2dcapsule_2eservice".to_string())
    }

    fn inspect_unit(
        &self,
        unit_name: &str,
        _object_path: &str,
    ) -> Result<CapsuleUnitStatus, ContainmentError> {
        self.status
            .lock()
            .unwrap()
            .clone()
            .ok_or(ContainmentError::ContainmentAttestationFailed)
            .map(|mut status| {
                status.unit_name = unit_name.to_string();
                status
            })
    }

    fn stop_unit(&self, unit_name: &str) -> Result<(), ContainmentError> {
        self.stopped.lock().unwrap().push(unit_name.to_string());
        Ok(())
    }

    fn list_bear_units(&self) -> Result<Vec<StartedCapsuleUnit>, ContainmentError> {
        Ok(self.stale.lock().unwrap().clone())
    }
}

#[test]
fn systemd_capsule_backend_uses_typed_transport_and_validates_cgroup_identity() {
    let transport = Arc::new(RecordingTransport::default());
    *transport.status.lock().unwrap() = Some(CapsuleUnitStatus {
        unit_name: String::new(),
        active_state: "active".to_string(),
        sub_state: "running".to_string(),
        control_group:
            "/user.slice/user-1000.slice/user@1000.service/app.slice/bear-worker-task5-capsule.service"
                .to_string(),
        main_pid: 4242,
        result: "success".to_string(),
        exec_main_code: 0,
        exec_main_status: 0,
    });

    let backend = LinuxSystemdCapsuleBackend::with_transport(transport.clone());
    let (_host_control, service_control) = UnixStream::pair().unwrap();
    let started = backend
        .start(&strict_plan(), Some(service_control.into()))
        .unwrap();

    assert_eq!(started.unit_name, "bear-worker-task5-capsule.service");
    assert_eq!(transport.starts.lock().unwrap().len(), 1);
    assert_eq!(transport.control_fds.lock().unwrap().as_slice(), &[true]);
    assert_eq!(backend.inspect(&started).unwrap().main_pid, 4242);

    *transport.status.lock().unwrap() = Some(CapsuleUnitStatus {
        unit_name: String::new(),
        active_state: "active".to_string(),
        sub_state: "running".to_string(),
        control_group: "/user.slice/not-the-capsule.service".to_string(),
        main_pid: 4242,
        result: "success".to_string(),
        exec_main_code: 0,
        exec_main_status: 0,
    });
    assert_eq!(
        backend.inspect(&started).unwrap_err(),
        ContainmentError::CgroupBindingMismatch
    );

    backend.stop(&started).unwrap();
    assert_eq!(
        transport.stopped.lock().unwrap().as_slice(),
        &["bear-worker-task5-capsule.service".to_string()]
    );
}

#[test]
fn systemd_cleanup_contract_stops_exact_bear_unit_before_state_is_reused() {
    let transport = Arc::new(RecordingTransport::default());
    let backend = LinuxSystemdCapsuleBackend::with_transport(transport.clone());
    let unit = StartedCapsuleUnit {
        unit_name: "bear-worker-cleanup-capsule.service".to_string(),
        object_path: "/org/freedesktop/systemd1/unit/bear_2dworker_2dcleanup_2dcapsule_2eservice"
            .to_string(),
    };

    backend.stop(&unit).unwrap();

    assert_eq!(
        transport.stopped.lock().unwrap().as_slice(),
        &["bear-worker-cleanup-capsule.service".to_string()]
    );
}

#[test]
fn systemd_capsule_backend_rejects_non_bear_units_from_stale_listing() {
    let transport = Arc::new(RecordingTransport::default());
    transport.stale.lock().unwrap().push(StartedCapsuleUnit {
        unit_name: "not-bear.service".to_string(),
        object_path: "/org/freedesktop/systemd1/unit/not_2dbear_2eservice".to_string(),
    });
    let backend = LinuxSystemdCapsuleBackend::with_transport(transport);

    assert_eq!(
        backend.list_stale_bear_units().unwrap_err(),
        ContainmentError::TransientUnitRejected
    );
}

#[test]
#[ignore = "real user-systemd smoke test; starts only /usr/bin/sleep and always requests cleanup"]
fn systemd_capsule_backend_real_user_manager_smoke() {
    let transport = ZbusSystemdTransport::connect_user().unwrap();
    let unit_name = format!("bear-worker-smoke-{}.service", std::process::id());
    let properties = vec![
        SystemdProperty {
            name: SystemdPropertyName::Description,
            value: SystemdPropertyValue::String("BEAR Task 5 smoke".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::Type,
            value: SystemdPropertyValue::String("exec".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::ExecStart,
            value: SystemdPropertyValue::ExecStart(vec![
                crate::runtime::systemd_capsule_backend::SystemdExecCommand {
                    path: "/usr/bin/sleep".to_string(),
                    argv: vec!["/usr/bin/sleep".to_string(), "30".to_string()],
                    ignore_failure: false,
                },
            ]),
        },
        SystemdProperty {
            name: SystemdPropertyName::KillMode,
            value: SystemdPropertyValue::String("control-group".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::NoNewPrivileges,
            value: SystemdPropertyValue::Bool(true),
        },
        SystemdProperty {
            name: SystemdPropertyName::PrivateNetwork,
            value: SystemdPropertyValue::Bool(true),
        },
        SystemdProperty {
            name: SystemdPropertyName::CapabilityBoundingSet,
            value: SystemdPropertyValue::U64(0),
        },
        SystemdProperty {
            name: SystemdPropertyName::AmbientCapabilities,
            value: SystemdPropertyValue::U64(0),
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

    let object_path = transport
        .start_transient_unit(&unit_name, &properties, None)
        .unwrap();

    let assertion = (|| {
        let status = transport.inspect_unit(&unit_name, &object_path)?;
        if status.control_group.is_empty() {
            return Err(ContainmentError::CgroupBindingMismatch);
        }
        Ok(())
    })();

    let cleanup = transport.stop_unit(&unit_name);
    assertion.unwrap();
    cleanup.unwrap();
    assert!(
        !transport
            .list_bear_units()
            .unwrap()
            .iter()
            .any(|unit| unit.unit_name == unit_name),
        "successful systemd cleanup must unload the transient unit"
    );
}

const STRICT_APPARMOR_SOURCE: &str = include_str!("../../../../security/apparmor/bear-worker-v1");

#[test]
fn strict_apparmor_profile_caps_worker_authority_without_unconfined_exec() {
    assert!(STRICT_APPARMOR_SOURCE.contains("profile bear-worker-v1"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny capability,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny network,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny mount,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny remount,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny umount,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny pivot_root,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny ptrace (trace, read),"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny dbus bus=session,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny dbus bus=system,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny /home/** rwklm,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny /run/user/** rwklm,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("deny /var/lib/workbenchos/** rwklm,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("/workspace/** rwklm,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("/workspace/** ix,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("/usr/** ix,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("/lib/** ix,"));
    assert!(STRICT_APPARMOR_SOURCE.contains("unix (create, send, receive"));

    for forbidden in ["flags=(complain", " ux,", " Ux,", " pux", " cux"] {
        assert!(
            !STRICT_APPARMOR_SOURCE.contains(forbidden),
            "strict profile contains forbidden broadening token {forbidden}"
        );
    }

    for line in STRICT_APPARMOR_SOURCE.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let rule = line.strip_prefix("owner ").unwrap_or(line);
        assert!(
            !rule.starts_with("/** "),
            "strict profile contains a root-wide filesystem allow rule: {line}"
        );
    }

    assert_eq!(STRICT_OFFLINE_APPARMOR_PROFILE, "bear-worker-v1");
}

#[test]
fn strict_seccomp_property_is_a_reviewed_deny_list_not_a_worker_allow_list() {
    let properties = compile_systemd_properties(&strict_plan()).unwrap();
    let SystemdPropertyValue::BoolStringList(allow_list, groups) =
        property(&properties, SystemdPropertyName::SystemCallFilter)
    else {
        panic!("SystemCallFilter had wrong type");
    };

    assert!(
        !allow_list,
        "strict filter must serialize as SystemCallFilter=~..."
    );
    let expected: Vec<String> = STRICT_OFFLINE_SECCOMP_DENY_GROUPS
        .iter()
        .map(|group| (*group).to_string())
        .collect();
    assert_eq!(groups, &expected);

    for required in [
        "@mount",
        "@module",
        "@raw-io",
        "@reboot",
        "@swap",
        "@obsolete",
        "@clock",
        "@debug",
        "@privileged",
        "@cpu-emulation",
    ] {
        assert!(groups.contains(&required.to_string()), "missing {required}");
    }

    for compiler_required in ["@process", "@file-system", "@basic-io", "@signal", "@sync"] {
        assert!(
            !groups.contains(&compiler_required.to_string()),
            "strict deny list would over-block normal worker runtime group {compiler_required}"
        );
    }
}

#[cfg(target_arch = "x86_64")]
fn modify_ldt_zero_probe() -> i64 {
    const SYS_MODIFY_LDT: i64 = 154;

    unsafe extern "C" {
        fn syscall(number: i64, ...) -> i64;
    }

    // SAFETY: modify_ldt function 0 with a null pointer and zero byte count
    // performs a zero-length read of the calling process LDT. No memory is
    // dereferenced and no process state is mutated.
    unsafe { syscall(SYS_MODIFY_LDT, 0_i32, std::ptr::null::<u8>(), 0_usize) }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn seccomp_cpu_emulation_fixture() {
    if std::env::var_os("BEAR_SECCOMP_FIXTURE").is_none() {
        return;
    }

    let result = modify_ldt_zero_probe();
    let errno = std::io::Error::last_os_error().raw_os_error();

    assert_eq!(result, -1, "seccomp should deny modify_ldt");
    assert_eq!(
        errno,
        Some(libc::EPERM),
        "seccomp should return EPERM for the denied syscall"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
#[ignore = "real user-systemd seccomp smoke; launches only the current test binary in a transient unit"]
fn systemd_capsule_backend_real_seccomp_denies_cpu_emulation_syscall() {
    const CLD_EXITED: i32 = 1;

    assert_eq!(
        modify_ldt_zero_probe(),
        0,
        "host baseline must prove modify_ldt succeeds before seccomp is applied"
    );

    let transport = ZbusSystemdTransport::connect_user().unwrap();
    let current_exe = std::env::current_exe().unwrap();
    let current_exe = current_exe.to_str().unwrap().to_string();
    let unit_name = format!("bear-worker-seccomp-smoke-{}.service", std::process::id());

    let properties = vec![
        SystemdProperty {
            name: SystemdPropertyName::Description,
            value: SystemdPropertyValue::String("BEAR Task 7 seccomp smoke".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::Type,
            value: SystemdPropertyValue::String("oneshot".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::RemainAfterExit,
            value: SystemdPropertyValue::Bool(true),
        },
        SystemdProperty {
            name: SystemdPropertyName::ExecStart,
            value: SystemdPropertyValue::ExecStart(vec![
                crate::runtime::systemd_capsule_backend::SystemdExecCommand {
                    path: current_exe.clone(),
                    argv: vec![
                        current_exe,
                        "--exact".to_string(),
                        "runtime::systemd_capsule_backend_tests::seccomp_cpu_emulation_fixture"
                            .to_string(),
                        "--nocapture".to_string(),
                    ],
                    ignore_failure: false,
                },
            ]),
        },
        SystemdProperty {
            name: SystemdPropertyName::Environment,
            value: SystemdPropertyValue::StringList(vec!["BEAR_SECCOMP_FIXTURE=1".to_string()]),
        },
        SystemdProperty {
            name: SystemdPropertyName::KillMode,
            value: SystemdPropertyValue::String("control-group".to_string()),
        },
        SystemdProperty {
            name: SystemdPropertyName::NoNewPrivileges,
            value: SystemdPropertyValue::Bool(true),
        },
        SystemdProperty {
            name: SystemdPropertyName::CapabilityBoundingSet,
            value: SystemdPropertyValue::U64(0),
        },
        SystemdProperty {
            name: SystemdPropertyName::AmbientCapabilities,
            value: SystemdPropertyValue::U64(0),
        },
        SystemdProperty {
            name: SystemdPropertyName::PrivateNetwork,
            value: SystemdPropertyValue::Bool(true),
        },
        SystemdProperty {
            name: SystemdPropertyName::SystemCallErrorNumber,
            value: SystemdPropertyValue::I32(libc::EPERM),
        },
        SystemdProperty {
            name: SystemdPropertyName::SystemCallFilter,
            value: SystemdPropertyValue::BoolStringList(false, vec!["@cpu-emulation".to_string()]),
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

    let object_path = transport
        .start_transient_unit(&unit_name, &properties, None)
        .unwrap();

    let assertion = (|| {
        let mut observed = None;
        for _ in 0..100 {
            let status = transport.inspect_unit(&unit_name, &object_path)?;
            if status.sub_state == "exited" || status.active_state == "failed" {
                observed = Some(status);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        let status = observed.ok_or(ContainmentError::ContainmentAttestationFailed)?;
        if status.result != "success"
            || status.exec_main_code != CLD_EXITED
            || status.exec_main_status != 0
        {
            return Err(ContainmentError::ContainmentAttestationFailed);
        }

        Ok(())
    })();

    let cleanup = transport.stop_unit(&unit_name);
    assertion.unwrap();
    cleanup.unwrap();
    assert!(
        !transport
            .list_bear_units()
            .unwrap()
            .iter()
            .any(|unit| unit.unit_name == unit_name),
        "successful systemd cleanup must unload the transient unit"
    );
}
