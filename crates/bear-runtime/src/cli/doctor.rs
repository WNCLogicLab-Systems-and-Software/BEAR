use serde::Serialize;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::ai::provider::AIProviderConfig;
use crate::runtime::containment_probe::LinuxContainmentProbe;
use crate::runtime::local_intelligence::{
    OllamaTagsResponse, PROBE_TIMEOUT, fetch_bounded_json, sanitize_endpoint_display,
    validate_endpoint_url,
};
use crate::service::build_identity::{PACKAGE_VERSION, SOURCE_REVISION};

const APPARMOR_PROFILES: &str = "/sys/kernel/security/apparmor/profiles";
const APPARMOR_INSTALLED_PROFILE: &str = "/etc/apparmor.d/bear-worker-v1";
const STRICT_APPARMOR_PROFILE: &str = "bear-worker-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
    Unverified,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: DoctorStatus,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorSummary {
    pub total: usize,
    pub passed: usize,
    pub warnings: usize,
    pub failures: usize,
    pub unverified: usize,
    pub prerequisites_satisfied: bool,
    pub overall_status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub bear_version: String,
    pub source_revision: String,
    pub os: String,
    pub arch: String,
    pub kernel_release: String,
    pub checks: Vec<DoctorCheck>,
    pub summary: DoctorSummary,
}

fn check(
    id: &str,
    category: &str,
    title: &str,
    status: DoctorStatus,
    message: impl Into<String>,
) -> DoctorCheck {
    DoctorCheck {
        id: id.to_string(),
        category: category.to_string(),
        title: title.to_string(),
        status,
        message: message.into(),
    }
}

pub fn build_doctor_report() -> DoctorReport {
    let caps = LinuxContainmentProbe::new().probe();
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let mut checks = Vec::new();

    // 1. Landlock ABI
    checks.push(match caps.landlock_abi {
        Some(abi) if abi >= 8 => check(
            "kernel.landlock",
            "Kernel & LSM",
            "Landlock LSM ABI",
            DoctorStatus::Pass,
            format!("Landlock ABI {abi} detected (strict ABI >= 8 prerequisite met; execution not verified)"),
        ),
        Some(abi) => check(
            "kernel.landlock",
            "Kernel & LSM",
            "Landlock LSM ABI",
            DoctorStatus::Fail,
            format!("Landlock ABI {abi} detected, but strict worker containment requires ABI >= 8"),
        ),
        None => check(
            "kernel.landlock",
            "Kernel & LSM",
            "Landlock LSM ABI",
            DoctorStatus::Fail,
            "Landlock LSM unavailable",
        ),
    });

    // 2. AppArmor (distinguish enforced, installed-unverified, unreadable securityfs, missing)
    let apparmor_check = if !caps.apparmor_enabled {
        check(
            "kernel.apparmor",
            "Kernel & LSM",
            "AppArmor Confinement",
            DoctorStatus::Fail,
            "AppArmor kernel parameter is disabled or unavailable",
        )
    } else if caps.apparmor_profile_available {
        check(
            "kernel.apparmor",
            "Kernel & LSM",
            "AppArmor Confinement",
            DoctorStatus::Pass,
            "bear-worker-v1 profile confirmed loaded in enforce mode",
        )
    } else {
        let installed = Path::new(APPARMOR_INSTALLED_PROFILE).is_file();
        match fs::read_to_string(APPARMOR_PROFILES) {
            Ok(profiles) if profiles.contains(&format!("{STRICT_APPARMOR_PROFILE} (complain)")) => {
                check(
                    "kernel.apparmor",
                    "Kernel & LSM",
                    "AppArmor Confinement",
                    DoctorStatus::Fail,
                    "bear-worker-v1 loaded in complain mode; strict containment requires enforce",
                )
            }
            Ok(_) if installed => check(
                "kernel.apparmor",
                "Kernel & LSM",
                "AppArmor Confinement",
                DoctorStatus::Unverified,
                "bear-worker-v1 installed in /etc/apparmor.d/ but not loaded in kernel profiles",
            ),
            Ok(_) => check(
                "kernel.apparmor",
                "Kernel & LSM",
                "AppArmor Confinement",
                DoctorStatus::Fail,
                "AppArmor enabled, but bear-worker-v1 profile is not installed or loaded",
            ),
            Err(_) if installed => check(
                "kernel.apparmor",
                "Kernel & LSM",
                "AppArmor Confinement",
                DoctorStatus::Unverified,
                "bear-worker-v1 exists in /etc/apparmor.d/, but kernel securityfs profiles are unreadable unprivileged",
            ),
            Err(_) => check(
                "kernel.apparmor",
                "Kernel & LSM",
                "AppArmor Confinement",
                DoctorStatus::Unverified,
                "AppArmor enabled, but kernel securityfs profiles are unreadable unprivileged",
            ),
        }
    };
    checks.push(apparmor_check);

    // 3. Seccomp
    checks.push(check(
        "kernel.seccomp",
        "Kernel & LSM",
        "Seccomp Syscall Filter",
        if caps.seccomp_available {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Fail
        },
        if caps.seccomp_available {
            "seccomp actions allow/errno/kill available"
        } else {
            "required seccomp filter actions unavailable"
        },
    ));

    // 4. cgroup v2 + user slice delegation
    checks.push(check_cgroup_v2_delegation(caps.cgroup_v2));

    // 5. systemd user manager & pidfd & userns
    checks.push(check(
        "systemd.user",
        "Kernel & LSM",
        "systemd User Manager",
        if caps.systemd_user_manager {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Fail
        },
        if caps.systemd_user_manager {
            "/run/user/<uid>/systemd/private reachable"
        } else {
            "systemd user manager socket unavailable"
        },
    ));

    checks.push(check(
        "kernel.pidfd",
        "Kernel & LSM",
        "pidfd Process Pinning",
        if caps.pidfd_available {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Fail
        },
        if caps.pidfd_available {
            "SYS_pidfd_open supported"
        } else {
            "SYS_pidfd_open unsupported"
        },
    ));

    checks.push(check(
        "fs.userns",
        "Kernel & LSM",
        "Unprivileged User Namespaces",
        if caps.namespace_isolation_available {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Fail
        },
        if caps.namespace_isolation_available {
            "mount/pid/net/ipc/user namespaces enabled"
        } else {
            "user namespace isolation disabled or restricted"
        },
    ));

    // 6. Private workspace mountpoint
    checks.push(check(
        "fs.workspace_mount",
        "Filesystem",
        "Private Workspace Mountpoint (/workspace)",
        if caps.private_filesystem_view_available {
            DoctorStatus::Pass
        } else {
            DoctorStatus::Warn
        },
        if caps.private_filesystem_view_available {
            "root-owned empty /workspace mountpoint present"
        } else {
            "/workspace mountpoint missing or not root-owned (worker capsules gated; general runtime unaffected)"
        },
    ));

    // 7. Local AI provider (strictly optional for standalone operation)
    checks.push(check_ai_provider());

    // 8. Python runtime
    checks.push(check_python());

    let total = checks.len();
    let passed = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Pass)
        .count();
    let warnings = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Warn)
        .count();
    let failures = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Fail)
        .count();
    let unverified = checks
        .iter()
        .filter(|c| c.status == DoctorStatus::Unverified)
        .count();

    let overall_status = if failures > 0 {
        "NOT READY — REQUIRED SECURITY PREREQUISITES MISSING".to_string()
    } else if unverified > 0 {
        "HOST PREREQUISITES PARTIALLY VERIFIED — SOME CHECKS UNVERIFIED (CONTAINMENT NOT EXECUTION-VERIFIED)".to_string()
    } else {
        "HOST PREREQUISITES SATISFIED — CONTAINMENT NOT EXECUTION-VERIFIED".to_string()
    };

    DoctorReport {
        bear_version: PACKAGE_VERSION.to_string(),
        source_revision: SOURCE_REVISION.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        kernel_release,
        checks,
        summary: DoctorSummary {
            total,
            passed,
            warnings,
            failures,
            unverified,
            prerequisites_satisfied: failures == 0 && unverified == 0,
            overall_status,
        },
    }
}

pub fn doctor_exit_code(summary: &DoctorSummary) -> i32 {
    if summary.failures > 0 {
        1
    } else if summary.unverified > 0 {
        2
    } else {
        0
    }
}

pub fn run_doctor_cli(json: bool) -> i32 {
    let report = build_doctor_report();
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(err) => {
                eprintln!("Failed to serialize doctor report: {err}");
                return 1;
            }
        }
    } else {
        println!(
            "B.E.A.R. Standalone Host Doctor ({}, source_revision={})",
            report.bear_version, report.source_revision
        );
        println!(
            "Host: {} {} (Kernel: {})",
            report.os, report.arch, report.kernel_release
        );
        println!("-------------------------------------------------------------------");
        for item in &report.checks {
            let label = match item.status {
                DoctorStatus::Pass => "PASS",
                DoctorStatus::Warn => "WARN",
                DoctorStatus::Fail => "FAIL",
                DoctorStatus::Unverified => "UNVERIFIED",
            };
            println!("  [{:<10}] {:<24} {}", label, item.id, item.message);
        }
        println!("-------------------------------------------------------------------");
        println!("Summary: {}", report.summary.overall_status);
        println!(
            "Note: Worker execution remains disabled/gated in DP1; doctor does not execute capsules."
        );
    }
    doctor_exit_code(&report.summary)
}

fn check_cgroup_v2_delegation(cgroup_v2_present: bool) -> DoctorCheck {
    if !cgroup_v2_present {
        return check(
            "kernel.cgroup_v2",
            "Kernel & LSM",
            "cgroup v2 User Hierarchy",
            DoctorStatus::Fail,
            "/sys/fs/cgroup/cgroup.controllers unavailable",
        );
    }
    let Ok(proc_cgroup) = fs::read_to_string("/proc/self/cgroup") else {
        return check(
            "kernel.cgroup_v2",
            "Kernel & LSM",
            "cgroup v2 User Hierarchy",
            DoctorStatus::Unverified,
            "/proc/self/cgroup unreadable",
        );
    };
    let rel_path = proc_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .unwrap_or("")
        .trim();
    if rel_path.is_empty() {
        return check(
            "kernel.cgroup_v2",
            "Kernel & LSM",
            "cgroup v2 User Hierarchy",
            DoctorStatus::Unverified,
            "cgroup v2 unified path not found in /proc/self/cgroup",
        );
    }
    let controllers_path = Path::new("/sys/fs/cgroup")
        .join(rel_path.trim_start_matches('/'))
        .join("cgroup.controllers");
    match fs::read_to_string(&controllers_path) {
        Ok(controllers) => {
            let list: Vec<&str> = controllers.split_whitespace().collect();
            let has_cpu = list.contains(&"cpu");
            let has_memory = list.contains(&"memory");
            let has_pids = list.contains(&"pids");
            if has_cpu && has_memory && has_pids {
                check(
                    "kernel.cgroup_v2",
                    "Kernel & LSM",
                    "cgroup v2 User Hierarchy",
                    DoctorStatus::Pass,
                    "user cgroup delegates cpu, memory, and pids controllers",
                )
            } else {
                check(
                    "kernel.cgroup_v2",
                    "Kernel & LSM",
                    "cgroup v2 User Hierarchy",
                    DoctorStatus::Warn,
                    format!(
                        "user cgroup controllers limited ({}) - transient units rely on systemd user slice delegation",
                        controllers.trim()
                    ),
                )
            }
        }
        Err(_) => check(
            "kernel.cgroup_v2",
            "Kernel & LSM",
            "cgroup v2 User Hierarchy",
            DoctorStatus::Unverified,
            "effective user cgroup.controllers unreadable",
        ),
    }
}

fn check_ai_provider() -> DoctorCheck {
    let config = match AIProviderConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            return check(
                "runtime.ai_provider",
                "Optional Runtimes",
                "Local AI Provider",
                DoctorStatus::Warn,
                format!(
                    "AI provider env conflict ({err}); deterministic offline operations still work"
                ),
            );
        }
    };
    let kind = config.provider.trim().to_ascii_lowercase();
    if kind == "none" || kind == "disabled" {
        return check(
            "runtime.ai_provider",
            "Optional Runtimes",
            "Local AI Provider",
            DoctorStatus::Pass,
            "disabled via BEAR_AI_PROVIDER=none (standalone deterministic mode)",
        );
    }
    if kind == "mock" {
        return check(
            "runtime.ai_provider",
            "Optional Runtimes",
            "Local AI Provider",
            DoctorStatus::Warn,
            "mock test fixture configured (BEAR_AI_PROVIDER=mock; not live inference)",
        );
    }
    let valid_url = match validate_endpoint_url(&config.base_url) {
        Ok(u) => u,
        Err(err) => {
            return check(
                "runtime.ai_provider",
                "Optional Runtimes",
                "Local AI Provider",
                DoctorStatus::Warn,
                format!(
                    "endpoint rejected by loopback policy ({err}); optional for standalone CLI"
                ),
            );
        }
    };
    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
    else {
        return check(
            "runtime.ai_provider",
            "Optional Runtimes",
            "Local AI Provider",
            DoctorStatus::Warn,
            "unable to build local HTTP probe client (optional for standalone CLI)",
        );
    };
    let tags_url = format!("{}/api/tags", valid_url.trim_end_matches('/'));
    let (res, status) = fetch_bounded_json::<OllamaTagsResponse>(&client, &tags_url);
    match res {
        Ok(tags) => check(
            "runtime.ai_provider",
            "Optional Runtimes",
            "Local AI Provider",
            DoctorStatus::Pass,
            format!(
                "Ollama reachable at {} ({} model(s) listed; inference unverified)",
                sanitize_endpoint_display(&valid_url),
                tags.models.len()
            ),
        ),
        Err(_) => check(
            "runtime.ai_provider",
            "Optional Runtimes",
            "Local AI Provider",
            DoctorStatus::Warn,
            format!(
                "Ollama unavailable at {} ({status}); standalone deterministic operations unaffected",
                sanitize_endpoint_display(&valid_url)
            ),
        ),
    }
}

fn check_python() -> DoctorCheck {
    match Command::new("python3").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            check(
                "runtime.python",
                "Optional Runtimes",
                "Python 3 Runtime",
                DoctorStatus::Pass,
                text,
            )
        }
        _ => check(
            "runtime.python",
            "Optional Runtimes",
            "Python 3 Runtime",
            DoctorStatus::Warn,
            "python3 not found on PATH (optional for standalone bear binary)",
        ),
    }
}
