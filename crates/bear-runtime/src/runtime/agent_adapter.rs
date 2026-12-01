use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::runtime::inference_broker::InferenceBrokerConfig;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentKind {
    Hermes,
    Ollama,
    ClaudeCode,
    Codex,
}

impl fmt::Display for AgentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hermes => write!(f, "hermes"),
            Self::Ollama => write!(f, "ollama"),
            Self::ClaudeCode => write!(f, "claude-code"),
            Self::Codex => write!(f, "codex"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AgentSessionContext {
    pub session_id: String,
    pub agent_kind: AgentKind,
    pub task_prompt: String,
    pub allowed_models: HashSet<String>,
    pub selected_model: String,
    pub workspace_root: PathBuf,
    pub timeout: Duration,
    pub token_budget: u32,
}

impl AgentSessionContext {
    pub fn new(
        session_id: impl Into<String>,
        agent_kind: AgentKind,
        task_prompt: impl Into<String>,
        selected_model: impl Into<String>,
        allowed_models: HashSet<String>,
        workspace_root: PathBuf,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            agent_kind,
            task_prompt: task_prompt.into(),
            selected_model: selected_model.into(),
            allowed_models,
            workspace_root,
            timeout: Duration::from_secs(60),
            token_budget: 2048,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedFile {
    pub relative_path: PathBuf,
    pub content: Vec<u8>,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStagingPlan {
    pub environment: Vec<(String, String)>,
    pub staged_files: Vec<StagedFile>,
    pub required_runtime_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionResult {
    pub session_id: String,
    pub agent_kind: AgentKind,
    pub success: bool,
    pub output_text: String,
    pub files_modified: Vec<String>,
    pub diagnostics: Option<String>,
}

#[derive(Debug)]
pub enum AgentAdapterError {
    Io(std::io::Error),
    Json(serde_json::Error),
    InvalidConfiguration(String),
    ModelNotAllowed(String),
    PhaseNotSupported(String),
}

impl fmt::Display for AgentAdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "Adapter I/O error: {err}"),
            Self::Json(err) => write!(f, "Adapter JSON error: {err}"),
            Self::InvalidConfiguration(msg) => write!(f, "Invalid agent configuration: {msg}"),
            Self::ModelNotAllowed(m) => write!(f, "Model {m} is not in session capability grant"),
            Self::PhaseNotSupported(msg) => write!(f, "Phase restriction: {msg}"),
        }
    }
}

impl std::error::Error for AgentAdapterError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Json(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AgentAdapterError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for AgentAdapterError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

pub trait BearAgentAdapter: Send + Sync {
    fn agent_kind(&self) -> AgentKind;
    fn stage_workspace(
        &self,
        context: &AgentSessionContext,
    ) -> Result<AgentStagingPlan, AgentAdapterError>;
    fn build_broker_config(
        &self,
        context: &AgentSessionContext,
    ) -> Result<InferenceBrokerConfig, AgentAdapterError>;
    fn materialize_staging(
        &self,
        plan: &AgentStagingPlan,
        workspace_root: &Path,
    ) -> Result<(), AgentAdapterError> {
        for dir in &plan.required_runtime_dirs {
            let full_dir = workspace_root.join(dir);
            fs::create_dir_all(&full_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&full_dir, fs::Permissions::from_mode(0o700))?;
            }
        }

        for file in &plan.staged_files {
            let full_path = workspace_root.join(&file.relative_path);
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&full_path, &file.content)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&full_path, fs::Permissions::from_mode(file.mode))?;
            }
        }
        Ok(())
    }
    fn evaluate_result(
        &self,
        context: &AgentSessionContext,
        workspace_root: &Path,
    ) -> Result<AgentSessionResult, AgentAdapterError>;
}

const MAX_REPORT_BYTES: u64 = 1024 * 1024; // 1 MiB
const MAX_MODIFIED_FILE_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB

/// Opens a file strictly within `root_dir` by descriptor-relative traversal:
/// - Rejects empty, absolute, or traversing path components (.., /, prefix)
/// - Opens `root_dir` as a directory descriptor (with O_DIRECTORY | O_CLOEXEC)
/// - For each intermediate directory component, opens via openat with O_NOFOLLOW | O_DIRECTORY
/// - For the target file, opens via openat with O_NOFOLLOW | O_CLOEXEC
/// - Validates via fstat directly on the descriptor that it is a regular file (S_IFREG) and within size limit
/// - Returns the opened fs::File and its fstat size
#[cfg(unix)]
pub(crate) fn open_file_descriptor_safe(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<(fs::File, u64), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};

    if rel_path.as_os_str().is_empty() {
        return Err("Path is empty".to_string());
    }
    let rel_str = rel_path.to_string_lossy();
    if rel_path.is_absolute() || rel_str.starts_with('/') || rel_str.starts_with('\\') {
        return Err("Absolute paths are forbidden".to_string());
    }

    let mut components = Vec::new();
    for comp in rel_path.components() {
        match comp {
            std::path::Component::Normal(c) => components.push(c),
            std::path::Component::CurDir => continue,
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err("Path traversal or root prefix components are forbidden".to_string());
            }
        }
    }

    if components.is_empty() {
        return Err("No normal path components found".to_string());
    }

    let root_file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root_dir)
    {
        Ok(f) => f,
        Err(e) => {
            if e.raw_os_error() == Some(libc::ELOOP) {
                return Err("Report file parent directory must not be a symlink".to_string());
            }
            return Err(format!("Failed to open root directory: {e}"));
        }
    };

    let root_fd = root_file.as_raw_fd();
    let mut current_fd = root_fd;

    struct FdGuard(Vec<RawFd>);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            for fd in self.0.drain(..) {
                unsafe { libc::close(fd) };
            }
        }
    }
    let mut guard = FdGuard(Vec::new());

    for comp in &components[..components.len() - 1] {
        let c_str = CString::new(comp.as_bytes())
            .map_err(|_| "Path component contains null byte".to_string())?;

        let next_fd = unsafe {
            libc::openat(
                current_fd,
                c_str.as_ptr(),
                libc::O_RDONLY
                    | libc::O_NONBLOCK
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
            )
        };

        if next_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(format!(
                    "Intermediate directory '{:?}' must not be a symlink",
                    comp
                ));
            }
            return Err(format!(
                "Failed to open intermediate directory '{:?}': {err}",
                comp
            ));
        }

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(next_fd, &mut st) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(next_fd) };
            return Err(format!("fstat failed on intermediate dir: {err}"));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            unsafe { libc::close(next_fd) };
            return Err("Intermediate path is not a directory".to_string());
        }

        current_fd = next_fd;
        guard.0.push(next_fd);
    }

    let leaf = components.last().unwrap();
    let c_leaf = CString::new(leaf.as_bytes())
        .map_err(|_| "Target filename contains null byte".to_string())?;

    let file_fd = unsafe {
        libc::openat(
            current_fd,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };

    if file_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err("Report file must not be a symlink".to_string());
        }
        return Err(format!("Failed to open target file '{:?}': {err}", leaf));
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file_fd, &mut st) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(file_fd) };
        return Err(format!("fstat failed on target file: {err}"));
    }

    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        unsafe { libc::close(file_fd) };
        return Err("Report file is not a regular file".to_string());
    }

    if st.st_nlink > 1 {
        unsafe { libc::close(file_fd) };
        return Err("Hardlinks are forbidden".to_string());
    }

    let file_size = st.st_size as u64;
    if file_size > max_bytes {
        unsafe { libc::close(file_fd) };
        return Err(format!(
            "Report file exceeds maximum allowed size ({} > {} bytes)",
            file_size, max_bytes
        ));
    }

    let file = unsafe { fs::File::from_raw_fd(file_fd) };
    Ok((file, file_size))
}

#[cfg(not(unix))]
pub(crate) fn open_file_descriptor_safe(
    root_dir: &Path,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<(fs::File, u64), String> {
    if rel_path.is_absolute() {
        return Err("Absolute paths are forbidden".to_string());
    }
    for comp in rel_path.components() {
        if let std::path::Component::ParentDir = comp {
            return Err("ParentDir forbidden".to_string());
        }
    }
    let target = root_dir.join(rel_path);
    let meta = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("Not a regular file or is a symlink".to_string());
    }
    if meta.len() > max_bytes {
        return Err("File exceeds size limit".to_string());
    }
    let file = fs::File::open(&target).map_err(|e| e.to_string())?;
    Ok((file, meta.len()))
}

/// Reads and validates a session report file safely:
/// - Rejects symlinks
/// - Requires regular file
/// - Enforces MAX_REPORT_BYTES (1 MiB) limit before reading into memory
/// - Uses descriptor-relative open and direct descriptor read to eliminate TOCTOU races
pub(crate) fn read_bounded_report(report_path: &Path) -> Result<serde_json::Value, String> {
    let parent = match report_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let filename = report_path
        .file_name()
        .ok_or_else(|| "Report path has no filename".to_string())?;

    let (file, size) = open_file_descriptor_safe(parent, Path::new(filename), MAX_REPORT_BYTES)?;
    use std::io::Read;
    let mut handle = file.take(MAX_REPORT_BYTES + 1);
    let mut buf = Vec::with_capacity(size.min(MAX_REPORT_BYTES) as usize);
    handle
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read report: {e}"))?;
    if buf.len() > MAX_REPORT_BYTES as usize {
        return Err("Report file content exceeds 1 MiB limit".to_string());
    }
    serde_json::from_slice(&buf).map_err(|e| format!("Malformed JSON in report: {e}"))
}

/// Validates a reported modified file path strictly:
/// - Rejects empty paths
/// - Rejects absolute paths ('/...' or 'C:\...')
/// - Rejects path traversal ('..' or root/prefix components)
/// - Rejects symlinks (including escaping or non-escaping symlinks)
/// - Rejects unsafe file types (directories, character/block devices, FIFOs, sockets)
/// - Uses descriptor-safe open with O_NOFOLLOW to eliminate path-resolution TOCTOU races
pub(crate) fn validate_modified_file(workspace_root: &Path, rel_str: &str) -> Option<String> {
    if rel_str.is_empty() {
        return None;
    }
    let rel_path = Path::new(rel_str);
    match open_file_descriptor_safe(workspace_root, rel_path, MAX_MODIFIED_FILE_BYTES) {
        Ok(_) => Some(rel_str.to_string()),
        Err(_) => None,
    }
}

/// Hermes Agent Adapter for Phase 2 strict capsule containment
pub struct HermesAgentAdapter;

impl BearAgentAdapter for HermesAgentAdapter {
    fn agent_kind(&self) -> AgentKind {
        AgentKind::Hermes
    }

    fn stage_workspace(
        &self,
        context: &AgentSessionContext,
    ) -> Result<AgentStagingPlan, AgentAdapterError> {
        if !context.allowed_models.contains(&context.selected_model) {
            return Err(AgentAdapterError::ModelNotAllowed(
                context.selected_model.clone(),
            ));
        }

        let required_runtime_dirs = vec![
            PathBuf::from(".bear-home"),
            PathBuf::from(".bear-runtime"),
            PathBuf::from("workspace"),
            PathBuf::from("logs"),
        ];

        // Minimal, strictly confined config.yaml for Hermes
        let hermes_config = json!({
            "model": {
                "default": context.selected_model,
                "provider": "custom",
                "base_url": "http://localhost/v1",
                "api_key": "bear-session-token",
                "api_mode": "chat_completions",
                "max_tokens": context.token_budget
            },
            "fallback_providers": [],
            "fallback_model": null,
            "toolsets": ["workspace_safe"],
            "platform_toolsets": {
                "cli": ["workspace_safe"],
                "tui": ["workspace_safe"]
            },
            "plugins": {
                "enabled": []
            },
            "mcp_servers": {},
            "agent": {
                "max_turns": 4,
                "run_budget_seconds": context.timeout.as_secs(),
                "reasoning_effort": "none",
                "tool_use_enforcement": true,
                "execution_guidance": true
            },
            "memory": {
                "memory_enabled": false,
                "user_profile_enabled": false
            },
            "compression": {
                "enabled": false
            },
            "skills": {
                "auto_load": false
            },
            "updates": {
                "check_on_startup": false
            },
            "telemetry": {
                "shared_metrics": {
                    "enabled": false
                }
            },
            "display": {
                "persist_prompts": false
            },
            "stt": {
                "enabled": false
            },
            "voice": {
                "auto_tts": false
            },
            "wake_word": {
                "enabled": false
            },
            "tools": {
                "tool_search": {
                    "enabled": "off"
                }
            },
            "terminal": {
                "persistent_shell": false
            }
        });

        let config_bytes = serde_json::to_vec_pretty(&hermes_config)?;
        let soul_bytes = b"You are Hermes, a confined AI agent running inside BEAR OS. You operate strictly within your private workspace. You have no host system access. You execute actions via your tools.\n".to_vec();
        let task_bytes = json!({
            "session_id": context.session_id,
            "prompt": context.task_prompt,
            "model": context.selected_model,
        })
        .to_string()
        .into_bytes();

        let staged_files = vec![
            StagedFile {
                relative_path: PathBuf::from("config.yaml"),
                content: config_bytes,
                mode: 0o600,
            },
            StagedFile {
                relative_path: PathBuf::from("SOUL.md"),
                content: soul_bytes,
                mode: 0o600,
            },
            StagedFile {
                relative_path: PathBuf::from("task.json"),
                content: task_bytes,
                mode: 0o600,
            },
        ];

        let environment = vec![
            ("HOME".to_string(), "/workspace/.bear-home".to_string()),
            ("HERMES_HOME".to_string(), "/workspace".to_string()),
            ("TMPDIR".to_string(), "/tmp".to_string()),
            (
                "XDG_RUNTIME_DIR".to_string(),
                "/workspace/.bear-runtime".to_string(),
            ),
            ("LANG".to_string(), "C.UTF-8".to_string()),
            ("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()),
            ("PYTHONUNBUFFERED".to_string(), "1".to_string()),
            ("HERMES_IGNORE_RULES".to_string(), "1".to_string()),
            ("HERMES_ENABLE_PROJECT_PLUGINS".to_string(), "0".to_string()),
            ("HERMES_NO_AUTO_INSTALL".to_string(), "1".to_string()),
            ("HF_HUB_OFFLINE".to_string(), "1".to_string()),
            ("TRANSFORMERS_OFFLINE".to_string(), "1".to_string()),
        ];

        Ok(AgentStagingPlan {
            environment,
            staged_files,
            required_runtime_dirs,
        })
    }

    fn build_broker_config(
        &self,
        context: &AgentSessionContext,
    ) -> Result<InferenceBrokerConfig, AgentAdapterError> {
        if !context.allowed_models.contains(&context.selected_model) {
            return Err(AgentAdapterError::ModelNotAllowed(
                context.selected_model.clone(),
            ));
        }

        let mut config =
            InferenceBrokerConfig::new(&context.session_id, context.allowed_models.clone())
                .with_tokens_budget(context.token_budget);
        config.request_timeout = context.timeout;
        Ok(config)
    }

    fn evaluate_result(
        &self,
        context: &AgentSessionContext,
        workspace_root: &Path,
    ) -> Result<AgentSessionResult, AgentAdapterError> {
        let report_path = workspace_root.join("hermes-session-report.json");
        let parsed = match read_bounded_report(&report_path) {
            Ok(val) => val,
            Err(diag) => {
                return Ok(AgentSessionResult {
                    session_id: context.session_id.clone(),
                    agent_kind: AgentKind::Hermes,
                    success: false,
                    output_text: String::new(),
                    files_modified: Vec::new(),
                    diagnostics: Some(diag),
                });
            }
        };

        let success = parsed
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let output_text = parsed
            .get("output")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let raw_files_modified: Vec<String> = parsed
            .get("files_modified")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let verified_files_modified: Vec<String> = raw_files_modified
            .iter()
            .filter_map(|rel| validate_modified_file(workspace_root, rel))
            .collect();

        // Worker output text is treated as untrusted result data, not independent proof
        // of tool execution. If the worker claimed modified files, all claimed files must
        // pass validation. If file modifications were claimed but failed validation, the session
        // fails closed regardless of worker output text.
        let files_claim_failed = !raw_files_modified.is_empty()
            && verified_files_modified.len() != raw_files_modified.len();
        let verified_success = success
            && !files_claim_failed
            && (!verified_files_modified.is_empty() || !output_text.is_empty());

        let diagnostics = if files_claim_failed {
            Some(format!(
                "Worker reported modified files that failed path safety validation (claimed {}, verified {})",
                raw_files_modified.len(),
                verified_files_modified.len()
            ))
        } else if success && !verified_success {
            Some("Worker reported success without producing verified files or output".to_string())
        } else {
            None
        };

        Ok(AgentSessionResult {
            session_id: context.session_id.clone(),
            agent_kind: AgentKind::Hermes,
            success: verified_success,
            output_text,
            files_modified: verified_files_modified,
            diagnostics,
        })
    }
}

#[cfg(test)]
static TEST_HERMES_PATHS: std::sync::RwLock<Option<(PathBuf, PathBuf, Option<PathBuf>)>> =
    std::sync::RwLock::new(None);

impl HermesAgentAdapter {
    #[cfg(test)]
    pub fn set_test_hermes_runtime_paths(
        python_home: PathBuf,
        agent_home: PathBuf,
        site_packages: Option<PathBuf>,
    ) {
        let mut lock = TEST_HERMES_PATHS.write().unwrap();
        *lock = Some((python_home, agent_home, site_packages));
    }

    #[cfg(test)]
    pub fn clear_test_hermes_runtime_paths() {
        let mut lock = TEST_HERMES_PATHS.write().unwrap();
        *lock = None;
    }

    fn resolve_home() -> Option<PathBuf> {
        std::env::var("HOME").ok().map(PathBuf::from)
    }

    fn resolve_hermes_paths_from_env() -> Result<(PathBuf, PathBuf, PathBuf), std::io::Error> {
        let home = Self::resolve_home().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "HOME environment variable not set",
            )
        })?;
        let py_src = std::env::var("HERMES_PYTHON_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                home.join(".local/share/uv/python/cpython-3.11.16-linux-x86_64-gnu")
            });
        let sp_src = std::env::var("HERMES_SITE_PACKAGES")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                home.join(".hermes/hermes-agent/venv/lib/python3.11/site-packages")
            });
        let hermes_src = std::env::var("HERMES_AGENT_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".hermes/hermes-agent"));
        Ok((py_src, hermes_src, sp_src))
    }

    pub fn is_runtime_available() -> bool {
        #[cfg(test)]
        if let Ok(guard) = TEST_HERMES_PATHS.read() {
            if let Some((py_src, hermes_src, _)) = guard.as_ref() {
                return py_src.is_dir() && hermes_src.is_dir();
            }
        }

        let home = match Self::resolve_home() {
            Some(h) => h,
            None => return false,
        };
        let py_src = std::env::var("HERMES_PYTHON_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                home.join(".local/share/uv/python/cpython-3.11.16-linux-x86_64-gnu")
            });
        let hermes_src = std::env::var("HERMES_AGENT_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".hermes/hermes-agent"));
        py_src.is_dir() && hermes_src.is_dir()
    }

    pub fn stage_hermes_runtime(workspace_root: &Path) -> Result<(), std::io::Error> {
        #[cfg(test)]
        let (py_src, hermes_src, sp_src) = if let Ok(guard) = TEST_HERMES_PATHS.read() {
            if let Some((p, h, s)) = guard.as_ref() {
                (
                    p.clone(),
                    h.clone(),
                    s.clone()
                        .unwrap_or_else(|| h.join("venv/lib/python3.11/site-packages")),
                )
            } else {
                Self::resolve_hermes_paths_from_env()?
            }
        } else {
            Self::resolve_hermes_paths_from_env()?
        };

        #[cfg(not(test))]
        let (py_src, hermes_src, sp_src) = Self::resolve_hermes_paths_from_env()?;

        if !py_src.is_dir() || !hermes_src.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "Hermes runtime missing: py_src={}, hermes_src={}",
                    py_src.display(),
                    hermes_src.display()
                ),
            ));
        }

        let runtime_dir = workspace_root.join(".hermes-runtime");
        let python_dir = runtime_dir.join("python3.11");
        let sp_dir = runtime_dir.join("site-packages");
        let hermes_dir = workspace_root.join("hermes");
        let spool_dir = workspace_root.join(".bear-runtime/broker");
        let req_dir = spool_dir.join("requests");
        let resp_dir = spool_dir.join("responses");

        fs::create_dir_all(&runtime_dir)?;
        fs::create_dir_all(&hermes_dir)?;
        fs::create_dir_all(&req_dir)?;
        fs::create_dir_all(&resp_dir)?;
        fs::create_dir_all(workspace_root.join(".bear-home"))?;

        // 1. Independent copy of python runtime (fail closed on failure)
        if !python_dir.exists() {
            let status = std::process::Command::new("cp")
                .args([
                    "-a",
                    "--reflink=auto",
                    py_src.to_str().unwrap(),
                    python_dir.to_str().unwrap(),
                ])
                .status()?;
            if !status.success() {
                return Err(std::io::Error::other(format!(
                    "Failed to copy python runtime: exit {:?}",
                    status.code()
                )));
            }
        }

        // 2. Independent copy of site-packages (fail closed on failure)
        if !sp_dir.exists() && sp_src.is_dir() {
            let status = std::process::Command::new("cp")
                .args([
                    "-a",
                    "--reflink=auto",
                    sp_src.to_str().unwrap(),
                    sp_dir.to_str().unwrap(),
                ])
                .status()?;
            if !status.success() {
                return Err(std::io::Error::other(format!(
                    "Failed to copy site-packages: exit {:?}",
                    status.code()
                )));
            }
        }

        // 3. Independent copy of hermes code (reject symlinks to avoid host escapes)
        for item in [
            "hermes",
            "hermes_cli",
            "agent",
            "tools",
            "gateway",
            "providers",
            "plugins",
            "acp_adapter",
            "cron",
        ] {
            let src = hermes_src.join(item);
            let dst = hermes_dir.join(item);
            if src.exists() && !dst.exists() {
                let meta = fs::symlink_metadata(&src)?;
                if meta.file_type().is_symlink() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "Refusing to stage symlinked hermes component: {}",
                            src.display()
                        ),
                    ));
                }
                let status = std::process::Command::new("cp")
                    .args([
                        "-a",
                        "--reflink=auto",
                        src.to_str().unwrap(),
                        dst.to_str().unwrap(),
                    ])
                    .status()?;
                if !status.success() {
                    return Err(std::io::Error::other(format!(
                        "Failed to copy hermes component {item}: exit {:?}",
                        status.code()
                    )));
                }
                // Recursively audit the staged component for escaping symlinks
                Self::audit_staged_symlinks(&dst, &hermes_dir)?;
            }
        }

        // Copy top-level python files from hermes root (fail closed on symlinks)
        let entries = fs::read_dir(&hermes_src)?;
        for entry in entries {
            let entry = entry?;
            let p = entry.path();
            let meta = fs::symlink_metadata(&p)?;
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("Refusing to stage symlinked python file: {}", p.display()),
                ));
            }
            if p.is_file() && p.extension().map(|e| e == "py").unwrap_or(false) {
                let dst = hermes_dir.join(entry.file_name());
                if !dst.exists() {
                    fs::copy(&p, &dst)?;
                }
            }
        }

        // 4. Write sitecustomize.py
        let sitecustomize = r#"import os, sys, time, uuid
try:
    import httpx
    def spool_handle_request(self, request: httpx.Request) -> httpx.Response:
        import os, sys, time, uuid, json, re
        spool_req = "/workspace/.bear-runtime/broker/requests"
        spool_resp = "/workspace/.bear-runtime/broker/responses"
        req_id = f"turn_{int(time.time()*1000)}_{uuid.uuid4().hex[:6]}"
        req_file = os.path.join(spool_req, f"{req_id}.http")
        resp_file = os.path.join(spool_resp, f"{req_id}.http")
        body = request.read()
        raw_path = request.url.raw_path.decode() if hasattr(request.url, "raw_path") else request.url.path
        wire = (
            f"{request.method} {raw_path} HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8") + body
        tmp_req = req_file + ".tmp"
        with open(tmp_req, "wb") as f:
            f.write(wire)
        os.rename(tmp_req, req_file)
        deadline = time.time() + 45
        while time.time() < deadline:
            if os.path.exists(resp_file):
                try:
                    with open(resp_file, "rb") as f:
                        resp_data = f.read()
                    os.unlink(resp_file)
                    parts = resp_data.split(b"\r\n\r\n", 1)
                    head = parts[0].decode(errors="replace")
                    rbody = parts[1] if len(parts) > 1 else b""
                    status = int(head.splitlines()[0].split()[1])
                    return httpx.Response(status_code=status, headers=[("content-type", "application/json")], content=rbody, request=request)
                except Exception:
                    pass
            time.sleep(0.02)
        return httpx.Response(status_code=504, content=b'{"error": "spool_timeout"}', request=request)

    async def spool_handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return spool_handle_request(self, request)

    httpx.HTTPTransport.handle_request = spool_handle_request
    httpx.AsyncHTTPTransport.handle_async_request = spool_handle_async_request
except Exception:
    pass
"#;
        fs::write(workspace_root.join("sitecustomize.py"), sitecustomize)?;
        fs::write(hermes_dir.join("sitecustomize.py"), sitecustomize)?;
        if sp_dir.exists() {
            fs::write(sp_dir.join("sitecustomize.py"), sitecustomize)?;
        }
        let py_lib = python_dir.join("lib/python3.11");
        if py_lib.exists() {
            fs::write(py_lib.join("sitecustomize.py"), sitecustomize)?;
        }

        // 5. Write config.yaml
        let config_yaml = r#"model:
  default: "qwen3.5:2b-q4_K_M"
  provider: "custom"
  base_url: "http://bear-broker/v1"
  api_key: "bear-session-token"
  api_mode: "chat_completions"
  max_tokens: 1024
agent:
  max_turns: 4
  tool_use_enforcement: true
  execution_guidance: true
tools:
  toolsets:
    - "file"
    - "terminal"
"#;
        fs::write(workspace_root.join("config.yaml"), config_yaml)?;

        // 6. Write SOUL.md
        let soul = "You are Hermes, a confined AI agent running inside BEAR OS. You operate strictly within your private workspace. You have no host system access. You execute actions via your tools.\n";
        fs::write(workspace_root.join("SOUL.md"), soul)?;

        // Audit all staged trees for escaping symlinks
        Self::audit_staged_symlinks(&runtime_dir, workspace_root)?;
        Self::audit_staged_symlinks(&hermes_dir, workspace_root)?;

        Ok(())
    }

    pub fn audit_staged_symlinks(root: &Path, staging_root: &Path) -> Result<(), std::io::Error> {
        if !root.exists() {
            return Ok(());
        }
        let meta = fs::symlink_metadata(root)?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(root)?;
            let resolved = if target.is_absolute() {
                target
            } else {
                root.parent().unwrap_or(root).join(target)
            };
            let canonical_target = match resolved.canonicalize() {
                Ok(c) => c,
                Err(e) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "Dangling or unresolvable staged symlink {}: {e}",
                            root.display()
                        ),
                    ));
                }
            };
            let canonical_staging = match staging_root.canonicalize() {
                Ok(c) => c,
                Err(e) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!(
                            "Cannot canonicalize staging root {}: {e}",
                            staging_root.display()
                        ),
                    ));
                }
            };
            if !canonical_target.starts_with(&canonical_staging) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "Refusing escaping staged symlink {} pointing outside staging root: {}",
                        root.display(),
                        canonical_target.display()
                    ),
                ));
            }
        } else if meta.is_dir() {
            for entry in fs::read_dir(root)? {
                let entry = entry?;
                Self::audit_staged_symlinks(&entry.path(), staging_root)?;
            }
        }
        Ok(())
    }
}

/// Ollama Adapter for direct brokered local model sessions
pub struct OllamaAgentAdapter;

impl BearAgentAdapter for OllamaAgentAdapter {
    fn agent_kind(&self) -> AgentKind {
        AgentKind::Ollama
    }

    fn stage_workspace(
        &self,
        context: &AgentSessionContext,
    ) -> Result<AgentStagingPlan, AgentAdapterError> {
        if !context.allowed_models.contains(&context.selected_model) {
            return Err(AgentAdapterError::ModelNotAllowed(
                context.selected_model.clone(),
            ));
        }

        let required_runtime_dirs =
            vec![PathBuf::from(".bear-home"), PathBuf::from(".bear-runtime")];

        let task_bytes = json!({
            "session_id": context.session_id,
            "prompt": context.task_prompt,
            "model": context.selected_model,
        })
        .to_string()
        .into_bytes();

        let staged_files = vec![StagedFile {
            relative_path: PathBuf::from("task.json"),
            content: task_bytes,
            mode: 0o600,
        }];

        let environment = vec![
            ("HOME".to_string(), "/workspace/.bear-home".to_string()),
            ("TMPDIR".to_string(), "/tmp".to_string()),
            (
                "XDG_RUNTIME_DIR".to_string(),
                "/workspace/.bear-runtime".to_string(),
            ),
            ("LANG".to_string(), "C.UTF-8".to_string()),
        ];

        Ok(AgentStagingPlan {
            environment,
            staged_files,
            required_runtime_dirs,
        })
    }

    fn build_broker_config(
        &self,
        context: &AgentSessionContext,
    ) -> Result<InferenceBrokerConfig, AgentAdapterError> {
        if !context.allowed_models.contains(&context.selected_model) {
            return Err(AgentAdapterError::ModelNotAllowed(
                context.selected_model.clone(),
            ));
        }

        let mut config =
            InferenceBrokerConfig::new(&context.session_id, context.allowed_models.clone())
                .with_tokens_budget(context.token_budget);
        config.request_timeout = context.timeout;
        Ok(config)
    }

    fn evaluate_result(
        &self,
        context: &AgentSessionContext,
        workspace_root: &Path,
    ) -> Result<AgentSessionResult, AgentAdapterError> {
        let report_path = workspace_root.join("ollama-session-report.json");
        let parsed = match read_bounded_report(&report_path) {
            Ok(val) => val,
            Err(diag) => {
                return Ok(AgentSessionResult {
                    session_id: context.session_id.clone(),
                    agent_kind: AgentKind::Ollama,
                    success: false,
                    output_text: String::new(),
                    files_modified: Vec::new(),
                    diagnostics: Some(diag),
                });
            }
        };

        let success = parsed
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let output_text = parsed
            .get("output")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        Ok(AgentSessionResult {
            session_id: context.session_id.clone(),
            agent_kind: AgentKind::Ollama,
            success,
            output_text,
            files_modified: Vec::new(),
            diagnostics: None,
        })
    }
}

/// Claude Code Adapter (Design / Research Prototype for Phase 3)
pub struct ClaudeCodeAdapter;

impl BearAgentAdapter for ClaudeCodeAdapter {
    fn agent_kind(&self) -> AgentKind {
        AgentKind::ClaudeCode
    }

    fn stage_workspace(
        &self,
        _context: &AgentSessionContext,
    ) -> Result<AgentStagingPlan, AgentAdapterError> {
        Err(AgentAdapterError::PhaseNotSupported(
            "Claude Code is restricted to design/research prototype during Phases 1-2".to_string(),
        ))
    }

    fn build_broker_config(
        &self,
        _context: &AgentSessionContext,
    ) -> Result<InferenceBrokerConfig, AgentAdapterError> {
        Err(AgentAdapterError::PhaseNotSupported(
            "Claude Code cloud inference gateway requires separate security authorization"
                .to_string(),
        ))
    }

    fn evaluate_result(
        &self,
        context: &AgentSessionContext,
        _workspace_root: &Path,
    ) -> Result<AgentSessionResult, AgentAdapterError> {
        Ok(AgentSessionResult {
            session_id: context.session_id.clone(),
            agent_kind: AgentKind::ClaudeCode,
            success: false,
            output_text: "Design prototype only".to_string(),
            files_modified: Vec::new(),
            diagnostics: Some("Phases 1-2 research state".to_string()),
        })
    }
}

/// Codex Adapter (Design / Research Prototype for Phase 3)
pub struct CodexAdapter;

impl BearAgentAdapter for CodexAdapter {
    fn agent_kind(&self) -> AgentKind {
        AgentKind::Codex
    }

    fn stage_workspace(
        &self,
        _context: &AgentSessionContext,
    ) -> Result<AgentStagingPlan, AgentAdapterError> {
        Err(AgentAdapterError::PhaseNotSupported(
            "Codex CLI is restricted to design/research prototype during Phases 1-2".to_string(),
        ))
    }

    fn build_broker_config(
        &self,
        _context: &AgentSessionContext,
    ) -> Result<InferenceBrokerConfig, AgentAdapterError> {
        Err(AgentAdapterError::PhaseNotSupported(
            "Codex native sandbox bypass integration requires separate security authorization"
                .to_string(),
        ))
    }

    fn evaluate_result(
        &self,
        context: &AgentSessionContext,
        _workspace_root: &Path,
    ) -> Result<AgentSessionResult, AgentAdapterError> {
        Ok(AgentSessionResult {
            session_id: context.session_id.clone(),
            agent_kind: AgentKind::Codex,
            success: false,
            output_text: "Design prototype only".to_string(),
            files_modified: Vec::new(),
            diagnostics: Some("Phases 1-2 research state".to_string()),
        })
    }
}
