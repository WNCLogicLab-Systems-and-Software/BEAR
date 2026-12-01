#[allow(unused_imports)]
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::runtime::agent_adapter::{AgentKind, read_bounded_report};
use crate::runtime::capsule_manager::CapsuleLaunchRequest;
use crate::runtime::containment::{CapsuleUid, ResourceBudget};
use crate::runtime::error::RuntimeError;
use crate::runtime::manager::RuntimeManager;
use crate::runtime::pending_approval::{PendingApproval, PendingWorkerProposal};
use crate::runtime::requester_identity::{RequesterInstanceUid, RequesterUid};
use crate::runtime::workspace_materializer::WorkspaceSource;

static PROPOSAL_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerLifecycleState {
    Proposed,
    AwaitingApproval,
    Authorized,
    Starting,
    Running,
    Completed,
    Failed,
    Cancelled,
    Quarantined,
    CleanupPending,
}

impl WorkerLifecycleState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Proposed => "Proposed",
            Self::AwaitingApproval => "AwaitingApproval",
            Self::Authorized => "Authorized",
            Self::Starting => "Starting",
            Self::Running => "Running",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
            Self::Quarantined => "Quarantined",
            Self::CleanupPending => "CleanupPending",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveWorkerSession {
    pub proposal_id: String,
    pub state: WorkerLifecycleState,
    pub capsule_uid: Option<CapsuleUid>,
    pub requester_uid: RequesterUid,
    pub started_at_epoch: u64,
    pub exit_code: Option<i32>,
    pub error_message: Option<String>,
}

static ACTIVE_WORKER_SESSION: Mutex<Option<ActiveWorkerSession>> = Mutex::new(None);

#[cfg(test)]
pub fn set_active_session_for_test(session: Option<ActiveWorkerSession>) {
    *ACTIVE_WORKER_SESSION.lock().unwrap() = session;
}

fn current_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Renders supported and prototype agent integrations.
pub fn render_agent_list() -> String {
    let mut out = String::new();
    out.push_str("Agent Integrations:\n");
    out.push_str("------------------------------------------------------------------------\n");
    out.push_str("  1. Hermes     [DISABLED IN DP1] Execution disabled in DP1 Developer Preview (Pending qualification)\n");
    out.push_str("  2. Ollama     [SUPPORTED]       Local Inference Runtime Host\n");
    out.push_str(
        "  3. ClaudeCode [UNSUPPORTED]     Phase 3 Design Prototype (Not available in DP1)\n",
    );
    out.push_str(
        "  4. Codex      [UNSUPPORTED]     Phase 3 Design Prototype (Not available in DP1)\n",
    );
    out.push_str("------------------------------------------------------------------------\n");
    out.push_str(
        "Notice: Background AI agent worker execution is disabled in BEAR DP1 Developer Preview.\n",
    );
    out.push_str("Use `agent.hermes.status` to inspect Hermes adapter detection status.\n");
    out
}

#[cfg(test)]
static TEST_HERMES_BIN: std::sync::RwLock<Option<PathBuf>> = std::sync::RwLock::new(None);

#[cfg(test)]
pub fn set_test_hermes_bin(bin: PathBuf) {
    *TEST_HERMES_BIN.write().unwrap() = Some(bin);
}

#[cfg(test)]
pub fn clear_test_hermes_bin() {
    *TEST_HERMES_BIN.write().unwrap() = None;
}

/// Discovers Hermes binary or wrapper script across standard paths.
pub fn discover_hermes_executable() -> Option<PathBuf> {
    #[cfg(test)]
    if let Ok(guard) = TEST_HERMES_BIN.read() {
        if let Some(p) = guard.as_ref() {
            if p.is_file() {
                return Some(p.clone());
            }
        }
    }

    if let Ok(path) = std::env::var("HERMES_BIN") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(p);
        } else {
            return None;
        }
    }

    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("hermes");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        let home_p = PathBuf::from(home);
        let standard_locations = [
            home_p.join(".local/bin/hermes"),
            home_p.join("hermes/bin/hermes"),
            home_p.join(".cargo/bin/hermes"),
        ];
        for candidate in standard_locations {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

/// Checks Hermes adapter and local installation status.
pub fn render_hermes_status() -> String {
    let mut out = String::new();
    out.push_str("Hermes Agent Adapter Status:\n");
    out.push_str("------------------------------------------------------------------------\n");
    out.push_str("  Adapter:       HermesAgentAdapter (Strict Offline Capsule Containment)\n");
    out.push_str("  Inference:     Local Inference Broker -> Ollama (qwen3.5:9b-q4_K_M)\n");
    out.push_str("  Filesystem:    Multi-layer Landlock ABI 8 strict isolation\n");
    out.push_str("  Network:       Isolated loopback only; direct socket denied\n");
    out.push_str("  Supervisor:    systemd user manager dynamic slice\n\n");

    match discover_hermes_executable() {
        Some(path) => {
            out.push_str(&format!("  Executable:    FOUND ({})\n", path.display()));
            out.push_str("  Status:        Discovered (Execution disabled in DP1 Developer Preview; pending qualification)\n");
        }
        None => {
            out.push_str("  Executable:    NOT FOUND in PATH or ~/.local/bin\n");
            out.push_str(
                "  Status:        UNAVAILABLE (Execution disabled in DP1 Developer Preview)\n",
            );
            out.push_str(
                "  Setup Guide:   Install hermes CLI into ~/.local/bin/hermes or set $HERMES_BIN\n",
            );
        }
    }
    out.push_str("  Execution Gate: DISABLED IN DP1 (Unqualified worker execution blocked)\n");
    out.push_str("  Diagnostic:    Worker execution is disabled in BEAR DP1 Developer Preview. Background agent task execution is gated pending qualification in a future release.\n");
    out.push_str("------------------------------------------------------------------------\n");
    out
}

/// Proposes a worker task.
///
/// In distributed BEAR DP1 builds, background AI worker execution is unqualified and disabled.
/// Fails closed with an actionable diagnostic.
pub fn propose_worker_task(
    _runtime: &mut RuntimeManager,
    _task_prompt: &str,
) -> Result<String, RuntimeError> {
    Err(RuntimeError::PermissionDenied(
        "Worker task proposal is disabled in BEAR DP1 Developer Preview (unqualified worker-facing workflow). Background agent task execution is gated pending qualification in a future release.".to_string(),
    ))
}

/// Preserved worker proposal implementation for future corrective development.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn propose_worker_task_unqualified_preserved(
    runtime: &mut RuntimeManager,
    task_prompt: &str,
) -> Result<String, RuntimeError> {
    if task_prompt.trim().is_empty() {
        return Err(RuntimeError::InvalidConfiguration(
            "Worker task prompt cannot be empty".to_string(),
        ));
    }

    if runtime.pending_approval().is_some() {
        return Err(RuntimeError::InvalidConfiguration(
            "Another approval is already pending. Authorize (yes) or reject (no) before proposing a new task.".to_string(),
        ));
    }

    // Fail-closed if Hermes agent executable is not available on host
    let executable = discover_hermes_executable().ok_or_else(|| {
        RuntimeError::ResourceUnavailable(
            "Hermes agent executable not found. Install hermes into ~/.local/bin/hermes or set HERMES_BIN before proposing worker tasks.".to_string(),
        )
    })?;

    // Compute cryptographic SHA-256 digest of executable content on disk
    let binary_bytes = fs::read(&executable).map_err(|e| {
        RuntimeError::ResourceUnavailable(format!(
            "Cannot read Hermes executable '{}': {e}",
            executable.display()
        ))
    })?;
    let mut hasher = Sha256::new();
    hasher.update(&binary_bytes);
    let executable_digest = format!("{:x}", hasher.finalize());

    let seq = PROPOSAL_COUNTER.fetch_add(1, Ordering::SeqCst);
    let proposal_id = format!("prop-{:04}", seq);
    let now = current_epoch();
    let expires = now + 300; // 5 minute validity window

    let workspace_root = if let Some(proj) = &runtime.workspace_context().active_project {
        let p = PathBuf::from(proj);
        if p.is_absolute() && p.is_dir() {
            p.canonicalize().unwrap_or(p)
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.canonicalize().unwrap_or(cwd)
        } else {
            PathBuf::from("/tmp")
        }
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.canonicalize().unwrap_or(cwd)
    } else {
        PathBuf::from("/tmp")
    };

    let revision = match std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&workspace_root)
        .output()
    {
        Ok(out) if out.status.success() => {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                s
            } else {
                "0".repeat(40)
            }
        }
        _ => "0".repeat(40),
    };

    // Canonical authenticated operator requester identity and runtime epoch
    let operator_identity = runtime.operator_requester_identity()?;
    let requester_uid = operator_identity.requester_uid.as_str().to_string();
    let requester_instance_uid = operator_identity.instance_uid.as_str().to_string();
    let runtime_epoch_uid = runtime.capsule_manager().runtime_epoch_uid().to_string();

    let proposal = PendingWorkerProposal::new(
        proposal_id.clone(),
        "hermes".to_string(),
        task_prompt.trim().to_string(),
        workspace_root,
        revision,
        executable,
        executable_digest,
        "qwen3.5:9b-q4_K_M".to_string(),
        512 * 1024 * 1024, // 512 MiB memory limit
        80,                // 80% CPU quota
        vec![
            "read".to_string(),
            "write".to_string(),
            "execute_contained".to_string(),
        ],
        vec!["PATH".to_string(), "LANG".to_string()],
        PathBuf::from("/workspace"),
        requester_uid.clone(),
        requester_instance_uid,
        runtime_epoch_uid,
        now,
        expires,
    );

    let rendered = crate::runtime::pending_approval::render_pending_approval(
        &PendingApproval::WorkerTaskProposal(proposal.clone()),
    );

    runtime
        .state_manager_mut()
        .set_pending_approval(PendingApproval::WorkerTaskProposal(proposal))?;

    *ACTIVE_WORKER_SESSION.lock().unwrap() = Some(ActiveWorkerSession {
        proposal_id,
        state: WorkerLifecycleState::AwaitingApproval,
        capsule_uid: None,
        requester_uid: RequesterUid::from_raw(requester_uid),
        started_at_epoch: now,
        exit_code: None,
        error_message: None,
    });

    Ok(rendered)
}

/// Executes an approved worker task proposal inside a contained capsule.
///
/// In distributed BEAR DP1 builds, background AI worker execution is unqualified and disabled.
/// Fails closed with an actionable diagnostic and guarantees zero launch attempts.
pub fn execute_approved_worker_task(
    _runtime: &mut RuntimeManager,
    _proposal: &PendingWorkerProposal,
) -> Result<String, RuntimeError> {
    if let Some(session) = ACTIVE_WORKER_SESSION.lock().unwrap().as_mut() {
        session.state = WorkerLifecycleState::Failed;
        session.error_message = Some(
            "Worker execution is disabled in BEAR DP1 Developer Preview (unqualified worker-facing workflow)".to_string(),
        );
    }
    Err(RuntimeError::PermissionDenied(
        "Worker execution is disabled in BEAR DP1 Developer Preview (unqualified worker-facing workflow). Background agent task execution is gated pending qualification in a future release.".to_string(),
    ))
}

/// Preserved worker capsule launch implementation for future corrective development.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn execute_approved_worker_task_unqualified_preserved(
    runtime: &mut RuntimeManager,
    proposal: &PendingWorkerProposal,
) -> Result<String, RuntimeError> {
    // Exact execution identity revalidation before launch
    if let Err(e) = proposal.validate_execution_parameters(runtime) {
        if let Some(session) = ACTIVE_WORKER_SESSION.lock().unwrap().as_mut() {
            session.state = WorkerLifecycleState::Failed;
            session.error_message = Some(e.to_string());
        }
        return Err(e);
    }

    if let Some(session) = ACTIVE_WORKER_SESSION.lock().unwrap().as_mut() {
        session.state = WorkerLifecycleState::Starting;
    }

    let capsule_uid = CapsuleUid::new(format!("capsule-{}", proposal.proposal_id))
        .map_err(|e| RuntimeError::InvalidConfiguration(format!("invalid capsule uid: {e:?}")))?;
    let requester_uid = RequesterUid::from_raw(&proposal.requester_uid);
    let requester_instance_uid = RequesterInstanceUid::from_raw(&proposal.requester_instance_uid);

    let launch_request = CapsuleLaunchRequest {
        capsule_uid: capsule_uid.clone(),
        requester_uid: requester_uid.clone(),
        requester_instance_uid,
        workspace_source: WorkspaceSource {
            source_id: "local-task".to_string(),
            approved_root: proposal.workspace_root.clone(),
            revision: proposal.workspace_revision.clone(),
        },
        executable: proposal.executable_path.clone(),
        argv: vec!["run".to_string(), proposal.task_prompt.clone()],
        working_directory: proposal.working_directory.clone(),
        requested_environment_keys: proposal.environment_whitelist.clone(),
        resource_budget: ResourceBudget {
            memory_max_bytes: proposal.memory_max_bytes,
            memory_high_bytes: proposal.memory_max_bytes * 8 / 10,
            cpu_weight: 100,
            cpu_quota_percent: proposal.cpu_quota_percent as u16,
            tasks_max: 64,
        },
        agent_target: Some(AgentKind::Hermes),
    };

    let handle = runtime
        .capsule_manager_mut()
        .launch(launch_request)
        .map_err(|e| {
            if let Some(session) = ACTIVE_WORKER_SESSION.lock().unwrap().as_mut() {
                session.state = WorkerLifecycleState::Failed;
                session.error_message = Some(format!("{e:?}"));
            }
            RuntimeError::ResourceUnavailable(format!("Failed to launch worker capsule: {e:?}"))
        })?;

    if let Some(session) = ACTIVE_WORKER_SESSION.lock().unwrap().as_mut() {
        session.state = WorkerLifecycleState::Running;
        session.capsule_uid = Some(capsule_uid);
    }

    let mut out = String::new();
    out.push_str("Worker task execution launch initiated.\n");
    out.push_str(&format!("  Capsule UID:   {}\n", handle.capsule_uid));
    out.push_str(&format!(
        "  Process UID:   {}\n",
        handle.process_binding_uid
    ));
    out.push_str(&format!(
        "  Lifecycle:     {}\n",
        WorkerLifecycleState::Running.label()
    ));
    out.push_str(&format!("  Task Prompt:   {}\n", proposal.task_prompt));
    out.push_str(&format!("  Bound Digest:  {}\n", proposal.proposal_digest));
    out.push_str("Use `worker.status` to query execution progress.\n");
    out.push_str("Use `worker.report` to read generated results.\n");
    out.push_str("Use `worker.stop` to terminate the worker cleanly.\n");

    Ok(out)
}

/// Inspects active worker state scoped to owned capsules.
pub fn render_worker_status(runtime: &RuntimeManager) -> String {
    let manager = runtime.capsule_manager();
    let is_lockdown = manager.is_lockdown();
    let is_reconciled = manager.is_reconciled();

    let session_guard = ACTIVE_WORKER_SESSION.lock().unwrap();
    let mut out = String::new();
    out.push_str("Active Worker Status:\n");
    out.push_str("------------------------------------------------------------------------\n");
    out.push_str(&format!(
        "  Capsule Supervisor: {}\n",
        if is_reconciled {
            "Reconciled (Active)"
        } else {
            "Unreconciled"
        }
    ));
    out.push_str(&format!(
        "  Global Lockdown:    {}\n",
        if is_lockdown {
            "ACTIVE (Execution Blocked)"
        } else {
            "Inactive (Normal Operations)"
        }
    ));
    out.push_str("  Execution Gate:     DISABLED IN DP1 (Unqualified worker execution blocked)\n");

    match &*session_guard {
        Some(session) => {
            out.push_str(&format!(
                "  Lifecycle State:    {}\n",
                session.state.label()
            ));
            out.push_str(&format!("  Proposal ID:        {}\n", session.proposal_id));
            if let Some(cap) = &session.capsule_uid {
                out.push_str(&format!("  Capsule UID:        {cap}\n"));
            }
            out.push_str(&format!(
                "  Requester UID:      {}\n",
                session.requester_uid.as_str()
            ));
            if let Some(code) = session.exit_code {
                out.push_str(&format!("  Exit Code:          {code}\n"));
            }
            if let Some(err) = &session.error_message {
                out.push_str(&format!("  Error Detail:       {err}\n"));
            }
        }
        None => {
            out.push_str("  Active Worker Units: 0 running\n");
            out.push_str(
                "------------------------------------------------------------------------\n",
            );
            out.push_str("No background worker unit is currently executing.\n");
            out.push_str(
                "Background AI worker execution is disabled in BEAR DP1 Developer Preview.\n",
            );
        }
    }
    out
}

/// Safely reads the latest worker session report using descriptor-relative validation.
///
/// In distributed BEAR DP1 builds, background AI worker execution is unqualified and disabled.
/// Report inspection fails closed with PermissionDenied.
pub fn read_worker_report(_report_path: Option<&Path>) -> Result<String, RuntimeError> {
    Err(RuntimeError::PermissionDenied(
        "Worker reporting is disabled in BEAR DP1 Developer Preview (unqualified worker-facing workflow). Background agent task workflows are gated pending qualification in a future release.".to_string(),
    ))
}

/// Preserved worker session report read implementation for future corrective development.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn read_worker_report_unqualified_preserved(
    report_path: Option<&Path>,
) -> Result<String, RuntimeError> {
    let path = match report_path {
        Some(p) => p.to_path_buf(),
        None => PathBuf::from("/workspace/logs/report.json"),
    };

    if !path.exists() {
        return Ok("No worker report found at /workspace/logs/report.json. Worker has not yet produced a session report.".to_string());
    }

    let session_guard = ACTIVE_WORKER_SESSION.lock().unwrap();
    let supervisor_failed = session_guard.as_ref().is_some_and(|s| {
        s.state == WorkerLifecycleState::Failed || s.exit_code.is_some_and(|c| c != 0)
    });

    match read_bounded_report(&path) {
        Ok(json_value) => {
            let pretty = serde_json::to_string_pretty(&json_value)
                .unwrap_or_else(|_| json_value.to_string());
            if supervisor_failed {
                Ok(format!(
                    "Worker Session Report (Validated Read):\n\
                     Note: Supervisor observed non-zero exit or abnormal termination; internal worker claims are UNVERIFIED.\n\
                     {pretty}"
                ))
            } else {
                Ok(format!("Worker Session Report (Validated Read):\n{pretty}"))
            }
        }
        Err(error) => Ok(format!(
            "Worker report rejected by descriptor-safe validation: {error}"
        )),
    }
}

/// Terminates all owned worker capsules cleanly.
///
/// In distributed BEAR DP1 builds, background AI worker execution is unqualified and disabled.
/// Worker stopping fails closed with PermissionDenied.
pub fn stop_worker(_runtime: &mut RuntimeManager) -> Result<String, RuntimeError> {
    Err(RuntimeError::PermissionDenied(
        "Worker stopping is disabled in BEAR DP1 Developer Preview (unqualified worker-facing workflow). Background agent task workflows are gated pending qualification in a future release.".to_string(),
    ))
}

/// Preserved worker termination implementation for future corrective development.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn stop_worker_unqualified_preserved(
    runtime: &mut RuntimeManager,
) -> Result<String, RuntimeError> {
    if let Some(session) = ACTIVE_WORKER_SESSION.lock().unwrap().as_mut() {
        session.state = WorkerLifecycleState::Cancelled;
    }
    runtime.capsule_manager_mut().shutdown_all().map_err(|e| {
        RuntimeError::ResourceUnavailable(format!("Failed to stop worker capsules: {e:?}"))
    })?;
    Ok("All active worker capsules stopped and torn down cleanly.".to_string())
}

/// Quarantines requester and isolates worker capsules.
///
/// In distributed BEAR DP1 builds, background AI worker execution is unqualified and disabled.
/// Worker quarantine fails closed with PermissionDenied to protect requester authority.
pub fn quarantine_worker(_runtime: &mut RuntimeManager) -> Result<String, RuntimeError> {
    Err(RuntimeError::PermissionDenied(
        "Worker quarantine is disabled in BEAR DP1 Developer Preview (unqualified worker-facing workflow). Background agent task workflows are gated pending qualification in a future release.".to_string(),
    ))
}

/// Preserved worker quarantine implementation for future corrective development.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn quarantine_worker_unqualified_preserved(
    runtime: &mut RuntimeManager,
) -> Result<String, RuntimeError> {
    let requester_uid = if let Some(session) = ACTIVE_WORKER_SESSION.lock().unwrap().as_mut() {
        session.state = WorkerLifecycleState::Quarantined;
        session.requester_uid.clone()
    } else {
        return Err(RuntimeError::InvalidConfiguration(
            "No active worker session to quarantine".to_string(),
        ));
    };

    runtime.quarantine_requester(&requester_uid).map_err(|e| {
        RuntimeError::ResourceUnavailable(format!("Worker quarantine failed: {e:?}"))
    })?;
    Ok("Worker requester authority quarantined and units terminated.".to_string())
}
