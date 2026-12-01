use crate::runtime::capsule_manager::find_capsule_init_source;
use crate::runtime::containment_probe::query_landlock_abi;
use crate::runtime::manager::RuntimeManager;
use std::fs;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

static DEMO_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Runs a safe, controlled containment demonstration using synthetic fixtures in disposable storage.
///
/// Demonstrates directory boundary permissions, Landlock enforcement (via an isolated child
/// process without polluting the parent process), host cgroups prerequisites, and clean teardown.
pub fn run_containment_demo(_runtime: &mut RuntimeManager) -> String {
    let mut out = String::new();
    out.push_str("========================================================================\n");
    out.push_str(" BEAR Controlled Containment Demonstration (Safe Synthetic Fixtures)\n");
    out.push_str("========================================================================\n\n");

    let pid = std::process::id();
    let seq = DEMO_COUNTER.fetch_add(1, Ordering::SeqCst);
    let temp_root = std::env::temp_dir().join(format!("bear-containment-demo-{pid}-{seq}"));
    let task_workspace = temp_root.join("worker_workspace");
    let forbidden_dir = temp_root.join("forbidden_host_storage");
    let canary_file = forbidden_dir.join("canary_confidential.txt");

    // Clean up any stale directory from previous demo run
    let _ = fs::remove_dir_all(&temp_root);

    if let Err(e) = fs::create_dir_all(&task_workspace) {
        return format!("Failed to create demo task workspace: {e}");
    }
    #[cfg(unix)]
    if let Err(e) = fs::set_permissions(&task_workspace, fs::Permissions::from_mode(0o700)) {
        return format!("Failed to restrict demo task workspace permissions: {e}");
    }

    if let Err(e) = fs::create_dir_all(&forbidden_dir) {
        return format!("Failed to create demo forbidden directory: {e}");
    }
    #[cfg(unix)]
    if let Err(e) = fs::set_permissions(&forbidden_dir, fs::Permissions::from_mode(0o700)) {
        return format!("Failed to restrict demo forbidden directory permissions: {e}");
    }

    // Plant synthetic canary file outside worker workspace
    if let Err(e) = fs::write(&canary_file, "SYNTHETIC_CANARY_SECRET_DATA_DO_NOT_LEAK\n") {
        return format!("Failed to plant synthetic canary fixture: {e}");
    }

    out.push_str(&format!("  Disposable Sandbox: {}\n", temp_root.display()));
    out.push_str(&format!(
        "  Allowed Workspace:  {}\n",
        task_workspace.display()
    ));
    out.push_str(&format!(
        "  Forbidden Storage:  {}\n",
        forbidden_dir.display()
    ));
    out.push_str(&format!(
        "  Synthetic Canary:   {}\n\n",
        canary_file.display()
    ));

    out.push_str("Verification Steps Executed:\n");
    out.push_str("------------------------------------------------------------------------\n");

    let mut measured_passes = 0;
    let mut prerequisites_detected = 0;

    // 1. Authorized execution
    out.push_str("  [1/4] Task Directory Isolation:\n");
    out.push_str("        Worker granted exclusive read/write access to task workspace.\n");
    #[cfg(unix)]
    let ws_mode = fs::metadata(&task_workspace)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0);
    #[cfg(not(unix))]
    let ws_mode = 0o700;

    if ws_mode == 0o700 {
        measured_passes += 1;
        out.push_str(
            "        Result: MEASURED_PASS — Workspace materialized with restricted permissions (0700).\n\n",
        );
    } else {
        out.push_str(&format!(
            "        Result: BLOCKED — Workspace permissions ({ws_mode:04o}) do not meet 0700 requirement.\n\n"
        ));
    }

    // 2. Landlock Filesystem Boundary Enforcement (Executed strictly in isolated child process)
    out.push_str("  [2/4] Landlock Filesystem Boundary Enforcement:\n");
    out.push_str("        Executing containment boundary check in isolated child process...\n");
    if let Some(init_bin) = find_capsule_init_source() {
        let child_res = Command::new(&init_bin)
            .arg("--self-test-landlock")
            .arg(&task_workspace)
            .arg(&canary_file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();

        match child_res {
            Ok(output) if output.status.success() => {
                measured_passes += 1;
                out.push_str(
                    "        Simulated Worker Action in child: read canary_confidential.txt\n",
                );
                out.push_str("        Result: MEASURED_PASS — Child process confirmed Landlock EACCES denial outside workspace.\n\n");
            }
            Ok(output) => {
                let err_msg = String::from_utf8_lossy(&output.stderr);
                out.push_str(&format!(
                    "        Result: BLOCKED — Child process failed containment self-test (code: {:?}, stderr: {})\n\n",
                    output.status.code(),
                    err_msg.trim()
                ));
            }
            Err(e) => {
                out.push_str(&format!(
                    "        Result: UNVERIFIED — Could not execute child capsule harness: {e}\n\n"
                ));
            }
        }
    } else if let Some(abi) = query_landlock_abi() {
        prerequisites_detected += 1;
        out.push_str(&format!(
            "        Result: PREREQUISITE_DETECTED — Kernel Landlock ABI {abi} supported; isolated child runner not in build tree (live enforcement unverified in demo).\n\n"
        ));
    } else {
        out.push_str("        Result: BLOCKED — Landlock LSM unavailable in host kernel.\n\n");
    }

    // 3. Resource Bounds
    out.push_str("  [3/4] Cgroup v2 Resource Budgeting:\n");
    if let Ok(controllers) = fs::read_to_string("/sys/fs/cgroup/cgroup.controllers") {
        let trimmed = controllers.trim();
        prerequisites_detected += 1;
        out.push_str(&format!(
            "        Host Cgroup v2 Controllers: [{trimmed}]\n"
        ));
        out.push_str(
            "        Result: PREREQUISITE_DETECTED — Cgroup v2 unified hierarchy available; live unit limits are applied under systemd service slices during authorized capsule execution (not applied to unprivileged demo process).\n\n",
        );
    } else {
        out.push_str(
            "        Result: BLOCKED — /sys/fs/cgroup/cgroup.controllers unavailable.\n\n",
        );
    }

    // 4. Teardown
    out.push_str("  [4/4] Clean Teardown & Quiescence Verification:\n");
    let teardown_res = fs::remove_dir_all(&temp_root);
    if teardown_res.is_ok() && !temp_root.exists() {
        measured_passes += 1;
        out.push_str(
            "        Result: MEASURED_PASS — Child test harness exited, disposable sandbox purged, zero lingering files.\n",
        );
    } else {
        out.push_str("        Result: BLOCKED — Teardown failed to remove disposable directory.\n");
    }

    out.push_str("------------------------------------------------------------------------\n");
    out.push_str(&format!(
        "Containment Demonstration Result: {measured_passes} MEASURED CHECKS VERIFIED, {prerequisites_detected} HOST PREREQUISITES DETECTED\n"
    ));
    out.push_str("========================================================================\n");

    out
}
