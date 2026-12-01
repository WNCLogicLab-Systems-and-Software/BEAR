use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::runtime::configuration::RuntimeConfiguration;
use crate::runtime::error::RuntimeError;
use crate::runtime::health::HealthStatus;
use crate::runtime::project_memory::{ProjectMemory, ProjectMemoryIndex};
use crate::runtime::state::{RecoveryMode, RuntimeState};
use crate::runtime::workspace_context::WorkspaceContextState;

/// Trait implemented by storage backends for persisting runtime state and configuration.
pub trait StateStorage: Send + Sync {
    /// Hold exclusive runtime ownership for the backend's lifetime.
    fn acquire_runtime_ownership(&mut self) -> Result<(), RuntimeError> {
        #[cfg(test)]
        {
            Ok(())
        }
        #[cfg(not(test))]
        {
            Err(RuntimeError::InitializationFailed(
                "storage backend does not establish exclusive runtime ownership".to_string(),
            ))
        }
    }

    /// Save runtime state.
    fn save_state(&self, state: &RuntimeState) -> Result<(), RuntimeError>;

    /// Load runtime state from storage.
    fn load_state(&self) -> Result<Option<RuntimeState>, RuntimeError>;

    /// Save runtime configuration.
    fn save_configuration(&self, config: &RuntimeConfiguration) -> Result<(), RuntimeError>;

    /// Load runtime configuration from storage.
    fn load_configuration(&self) -> Result<Option<RuntimeConfiguration>, RuntimeError>;

    /// Save authoritative workspace context.
    fn save_workspace_context(
        &self,
        _workspace: &WorkspaceContextState,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Load authoritative workspace context.
    fn load_workspace_context(&self) -> Result<Option<WorkspaceContextState>, RuntimeError> {
        Ok(None)
    }

    /// Save the central project-memory path index.
    fn save_project_memory_index(&self, _index: &ProjectMemoryIndex) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Load the central project-memory path index.
    fn load_project_memory_index(&self) -> Result<Option<ProjectMemoryIndex>, RuntimeError> {
        Ok(None)
    }

    /// Save one complete project-memory document.
    fn save_project_memory(&self, _memory: &ProjectMemory) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Load one project-memory document by its validated project ID.
    fn load_project_memory(
        &self,
        _project_id: &str,
    ) -> Result<Option<ProjectMemory>, RuntimeError> {
        Ok(None)
    }

    /// Record a consumed worker proposal ID and digest for replay protection.
    fn record_consumed_proposal(
        &self,
        _proposal_id: &str,
        _digest: &str,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Check if a proposal ID or digest has already been consumed.
    fn is_proposal_consumed(
        &self,
        _proposal_id: &str,
        _digest: &str,
    ) -> Result<bool, RuntimeError> {
        Ok(false)
    }

    /// Clear transient runtime state storage.
    fn clear_state(&self) -> Result<(), RuntimeError>;
}

/// Isolated state/configuration backend for unit tests that do not test filesystem I/O.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestStateStorage {
    state: std::sync::Mutex<Option<RuntimeState>>,
    configuration: std::sync::Mutex<Option<RuntimeConfiguration>>,
    consumed_proposals: std::sync::Mutex<std::collections::HashSet<String>>,
}

#[cfg(test)]
impl StateStorage for TestStateStorage {
    fn save_state(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
        *self.state.lock().unwrap() = Some(state.clone());
        Ok(())
    }

    fn load_state(&self) -> Result<Option<RuntimeState>, RuntimeError> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn save_configuration(&self, config: &RuntimeConfiguration) -> Result<(), RuntimeError> {
        *self.configuration.lock().unwrap() = Some(config.clone());
        Ok(())
    }

    fn load_configuration(&self) -> Result<Option<RuntimeConfiguration>, RuntimeError> {
        Ok(self.configuration.lock().unwrap().clone())
    }

    fn record_consumed_proposal(
        &self,
        proposal_id: &str,
        digest: &str,
    ) -> Result<(), RuntimeError> {
        let key = format!("{proposal_id}:{digest}");
        self.consumed_proposals.lock().unwrap().insert(key);
        Ok(())
    }

    fn is_proposal_consumed(&self, proposal_id: &str, digest: &str) -> Result<bool, RuntimeError> {
        let key = format!("{proposal_id}:{digest}");
        Ok(self.consumed_proposals.lock().unwrap().contains(&key))
    }

    fn clear_state(&self) -> Result<(), RuntimeError> {
        *self.state.lock().unwrap() = None;
        *self.configuration.lock().unwrap() = None;
        self.consumed_proposals.lock().unwrap().clear();
        Ok(())
    }
}

/// Filesystem storage implementation for WorkbenchOS runtime state.
pub struct FileStateStorage {
    storage_dir: PathBuf,
    ownership: Option<fs::File>,
}

impl FileStateStorage {
    /// Create a FileStateStorage pointing to given directory.
    pub fn new(storage_dir: impl AsRef<Path>) -> Self {
        Self {
            storage_dir: storage_dir.as_ref().to_path_buf(),
            ownership: None,
        }
    }

    /// Anchor operations to the locked directory and reject a changed root identity.
    pub(crate) fn record_root(&self) -> Result<PathBuf, RuntimeError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            if let Some(directory) = &self.ownership {
                let path: PathBuf = self.storage_dir.components().collect();
                let current = fs::symlink_metadata(&path)
                    .map_err(|error| RuntimeError::IOError(error.to_string()))?;
                let owned = directory
                    .metadata()
                    .map_err(|error| RuntimeError::IOError(error.to_string()))?;
                // SAFETY: geteuid takes no arguments and has no memory preconditions.
                if !current.is_dir()
                    || current.dev() != owned.dev()
                    || current.ino() != owned.ino()
                    || current.mode() & 0o022 != 0
                    || current.uid() != unsafe { libc::geteuid() }
                {
                    return Err(RuntimeError::PermissionDenied(
                        "runtime state directory identity or permissions changed".to_string(),
                    ));
                }
                return Ok(descriptor_path(directory));
            } else if let Ok(current) = fs::symlink_metadata(&self.storage_dir) {
                let euid = unsafe { libc::geteuid() };
                if current.file_type().is_symlink()
                    || !current.is_dir()
                    || (current.uid() != euid && current.uid() != 0)
                    || current.mode() & 0o002 != 0
                {
                    return Err(RuntimeError::PermissionDenied(
                        "unowned runtime state directory permissions or ownership invalid"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(self.storage_dir.clone())
    }

    fn state_path(&self) -> Result<PathBuf, RuntimeError> {
        Ok(self.record_root()?.join("runtime_state.json"))
    }

    fn config_path(&self) -> Result<PathBuf, RuntimeError> {
        Ok(self.record_root()?.join("configuration.json"))
    }

    fn workspace_context_path(&self) -> Result<PathBuf, RuntimeError> {
        Ok(self.record_root()?.join("workspace_context.json"))
    }

    /// Hold the child directory open throughout each project record operation.
    fn with_project_directory<T>(
        &self,
        create: bool,
        operation: impl FnOnce(&Path) -> Result<T, RuntimeError>,
    ) -> Result<Option<T>, RuntimeError> {
        let path = self.record_root()?.join("project_memory");
        if create {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(&path)
                .map_err(|error| RuntimeError::IOError(error.to_string()))?;
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;

            let directory = match fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
            {
                Ok(directory) => directory,
                Err(error) if !create && error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(RuntimeError::IOError(error.to_string())),
            };
            operation(&descriptor_path(&directory)).map(Some)
        }
        #[cfg(not(target_os = "linux"))]
        {
            if !create && !path.exists() {
                return Ok(None);
            }
            operation(&path).map(Some)
        }
    }
}

/// Runtime state and configuration are small, flat boot records.
const MAX_BOOT_RECORD_BYTES: usize = 64 * 1024;
const MAX_PROJECT_RECORD_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROJECT_INDEX_BYTES: usize = 16 * 1024 * 1024;

/// Flat on-disk runtime record; retains the existing JSON key names.
#[derive(Deserialize, Serialize)]
struct RuntimeStateRecord {
    system_status: String,
    last_boot_time: u64,
    last_shutdown_time: u64,
    uptime: u64,
    shutdown_reason: String,
    recovery_mode: String,
    clean_shutdown: bool,
    #[serde(default)]
    consecutive_crashes: u32,
    total_completed_tasks: u64,
    total_failed_tasks: u64,
    grants_issued: u64,
    denied_requests: u64,
}

impl From<&RuntimeState> for RuntimeStateRecord {
    fn from(state: &RuntimeState) -> Self {
        Self {
            system_status: state.system_status.to_string(),
            last_boot_time: state.last_boot_time,
            last_shutdown_time: state.last_shutdown_time,
            uptime: state.uptime,
            shutdown_reason: state.shutdown_reason.clone(),
            recovery_mode: state.recovery_mode.to_string(),
            clean_shutdown: state.clean_shutdown,
            consecutive_crashes: state.consecutive_crashes,
            total_completed_tasks: state.task_history.total_completed,
            total_failed_tasks: state.task_history.total_failed,
            grants_issued: state.capability_history.grants_issued,
            denied_requests: state.capability_history.denied_requests,
        }
    }
}

impl RuntimeStateRecord {
    fn into_state(self) -> Result<RuntimeState, RuntimeError> {
        let system_status = match self.system_status.as_str() {
            "HEALTHY" => HealthStatus::Healthy,
            "DEGRADED" => HealthStatus::Degraded,
            "FAILED" => HealthStatus::Failed,
            "INITIALIZING" => HealthStatus::Initializing,
            "SHUTTING_DOWN" => HealthStatus::ShuttingDown,
            _ => {
                return Err(RuntimeError::InvalidConfiguration(
                    "invalid persisted system status".to_string(),
                ));
            }
        };
        let recovery_mode = match self.recovery_mode.as_str() {
            "NORMAL" => RecoveryMode::Normal,
            "RECOVERING" => RecoveryMode::Recovering,
            "SAFE_MODE" => RecoveryMode::SafeMode,
            "FAILED" => RecoveryMode::Failed,
            _ => {
                return Err(RuntimeError::InvalidConfiguration(
                    "invalid persisted recovery mode".to_string(),
                ));
            }
        };
        let mut state = RuntimeState {
            system_status,
            last_boot_time: self.last_boot_time,
            last_shutdown_time: self.last_shutdown_time,
            uptime: self.uptime,
            shutdown_reason: self.shutdown_reason,
            recovery_mode,
            clean_shutdown: self.clean_shutdown,
            consecutive_crashes: self.consecutive_crashes,
            ..RuntimeState::default()
        };
        state.task_history.total_completed = self.total_completed_tasks;
        state.task_history.total_failed = self.total_failed_tasks;
        state.capability_history.grants_issued = self.grants_issued;
        state.capability_history.denied_requests = self.denied_requests;
        Ok(state)
    }
}

/// The existing four-field configuration format; other settings retain their defaults.
#[derive(Deserialize, Serialize)]
struct ConfigurationRecord {
    auto_restart: bool,
    safe_mode: bool,
    gpu_limit: u64,
    max_parallel_tasks: usize,
}

impl From<&RuntimeConfiguration> for ConfigurationRecord {
    fn from(config: &RuntimeConfiguration) -> Self {
        Self {
            auto_restart: config.runtime.auto_restart,
            safe_mode: config.runtime.safe_mode,
            gpu_limit: config.resources.gpu_limit,
            max_parallel_tasks: config.scheduler.max_parallel_tasks,
        }
    }
}

impl ConfigurationRecord {
    fn into_configuration(self) -> RuntimeConfiguration {
        let mut config = RuntimeConfiguration::default();
        config.runtime.auto_restart = self.auto_restart;
        config.runtime.safe_mode = self.safe_mode;
        config.resources.gpu_limit = self.gpu_limit;
        config.scheduler.max_parallel_tasks = self.max_parallel_tasks;
        config
    }
}

impl StateStorage for FileStateStorage {
    fn acquire_runtime_ownership(&mut self) -> Result<(), RuntimeError> {
        if self.ownership.is_none() {
            self.ownership = Some(lock_state_directory(&self.storage_dir)?);
        }
        Ok(())
    }

    fn save_state(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
        write_record(
            &self.state_path()?,
            &RuntimeStateRecord::from(state),
            MAX_BOOT_RECORD_BYTES,
        )
    }

    fn load_state(&self) -> Result<Option<RuntimeState>, RuntimeError> {
        read_record::<RuntimeStateRecord>(&self.state_path()?, MAX_BOOT_RECORD_BYTES)?
            .map(RuntimeStateRecord::into_state)
            .transpose()
    }

    fn save_configuration(&self, config: &RuntimeConfiguration) -> Result<(), RuntimeError> {
        write_record(
            &self.config_path()?,
            &ConfigurationRecord::from(config),
            MAX_BOOT_RECORD_BYTES,
        )
    }

    fn load_configuration(&self) -> Result<Option<RuntimeConfiguration>, RuntimeError> {
        Ok(
            read_record::<ConfigurationRecord>(&self.config_path()?, MAX_BOOT_RECORD_BYTES)?
                .map(ConfigurationRecord::into_configuration),
        )
    }

    fn save_workspace_context(
        &self,
        workspace: &WorkspaceContextState,
    ) -> Result<(), RuntimeError> {
        write_record(
            &self.workspace_context_path()?,
            workspace,
            MAX_BOOT_RECORD_BYTES,
        )
    }

    fn load_workspace_context(&self) -> Result<Option<WorkspaceContextState>, RuntimeError> {
        read_record(&self.workspace_context_path()?, MAX_BOOT_RECORD_BYTES)
    }

    fn save_project_memory_index(&self, index: &ProjectMemoryIndex) -> Result<(), RuntimeError> {
        self.with_project_directory(true, |directory| {
            write_record(
                &directory.join("index.json"),
                index,
                MAX_PROJECT_INDEX_BYTES,
            )
        })?;
        Ok(())
    }

    fn load_project_memory_index(&self) -> Result<Option<ProjectMemoryIndex>, RuntimeError> {
        Ok(self
            .with_project_directory(false, |directory| {
                read_record(&directory.join("index.json"), MAX_PROJECT_INDEX_BYTES)
            })?
            .flatten())
    }

    fn save_project_memory(&self, memory: &ProjectMemory) -> Result<(), RuntimeError> {
        validate_project_id(&memory.project.id)?;
        self.with_project_directory(true, |directory| {
            write_record(
                &directory.join(format!("{}.json", memory.project.id)),
                memory,
                MAX_PROJECT_RECORD_BYTES,
            )
        })?;
        Ok(())
    }

    fn load_project_memory(&self, project_id: &str) -> Result<Option<ProjectMemory>, RuntimeError> {
        validate_project_id(project_id)?;
        Ok(self
            .with_project_directory(false, |directory| {
                read_record(
                    &directory.join(format!("{project_id}.json")),
                    MAX_PROJECT_RECORD_BYTES,
                )
            })?
            .flatten())
    }

    fn record_consumed_proposal(
        &self,
        proposal_id: &str,
        digest: &str,
    ) -> Result<(), RuntimeError> {
        let dir = self.record_root()?.join("consumed_proposals");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(format!("{proposal_id}.consumed"));
        fs::write(&path, digest.as_bytes()).map_err(|e| {
            RuntimeError::IOError(format!("Failed to record consumed proposal: {e}"))
        })?;
        Ok(())
    }

    fn is_proposal_consumed(&self, proposal_id: &str, digest: &str) -> Result<bool, RuntimeError> {
        let path = self
            .record_root()?
            .join("consumed_proposals")
            .join(format!("{proposal_id}.consumed"));
        if path.exists() {
            if let Ok(content) = fs::read_to_string(&path) {
                if content.trim() == digest.trim() {
                    return Ok(true);
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn clear_state(&self) -> Result<(), RuntimeError> {
        for path in [
            self.state_path()?,
            self.config_path()?,
            self.workspace_context_path()?,
        ] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(RuntimeError::IOError(error.to_string())),
            }
        }
        let dir = self.record_root()?.join("consumed_proposals");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for FileStateStorage {
    fn drop(&mut self) {
        if let Some(directory) = &self.ownership {
            use std::os::fd::AsRawFd;
            // Explicitly release the advisory lock before closing the file descriptor.
            // SAFETY: directory is a valid open file descriptor owned by self.
            unsafe {
                libc::flock(directory.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn descriptor_path(directory: &fs::File) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
}

/// Keep the directory inode locked until the owning storage is dropped.
/// This is an advisory lock for cooperating BEAR runtimes on a trusted state root.
#[cfg(target_os = "linux")]
fn lock_state_directory(path: &Path) -> Result<fs::File, RuntimeError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Component;

    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(RuntimeError::InvalidConfiguration(
            "runtime state root must be absolute and contain no parent traversal".to_string(),
        ));
    }
    // Normalize trailing separators and current-directory components before O_NOFOLLOW.
    let path: PathBuf = path.components().collect();
    if path.parent().is_none() {
        return Err(RuntimeError::InvalidConfiguration(
            "filesystem root cannot be used as the runtime state directory".to_string(),
        ));
    }
    // Verify all existing parent directory components up to the root to prevent parent substitution attacks
    let mut current_ancestor = path.parent();
    while let Some(ancestor) = current_ancestor {
        if ancestor.as_os_str().is_empty() || ancestor == Path::new("/") {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink() {
                return Err(RuntimeError::PermissionDenied(format!(
                    "parent directory traversal encountered symlink: {}",
                    ancestor.display()
                )));
            }
            let mode = meta.mode();
            let uid = meta.uid();
            let euid = unsafe { libc::geteuid() };
            if uid != euid && uid != 0 {
                return Err(RuntimeError::PermissionDenied(format!(
                    "parent directory must be owned by current user or root: {}",
                    ancestor.display()
                )));
            }
            if mode & 0o002 != 0 && mode & 0o1000 == 0 {
                return Err(RuntimeError::PermissionDenied(format!(
                    "parent directory is world-writable without sticky bit: {}",
                    ancestor.display()
                )));
            }
        }
        current_ancestor = ancestor.parent();
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(&path)
        .map_err(|error| RuntimeError::IOError(error.to_string()))?;
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| RuntimeError::IOError(error.to_string()))?;
    let metadata = directory
        .metadata()
        .map_err(|error| RuntimeError::IOError(error.to_string()))?;
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(RuntimeError::PermissionDenied(
            "runtime state directory must be owned by this user and not writable by others"
                .to_string(),
        ));
    }
    // SAFETY: the descriptor is valid for this call and remains owned by directory.
    let result = unsafe { libc::flock(directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        return Err(RuntimeError::InitializationFailed(format!(
            "exclusive runtime state ownership unavailable: {error}"
        )));
    }
    Ok(directory)
}

#[cfg(not(target_os = "linux"))]
fn lock_state_directory(_path: &Path) -> Result<fs::File, RuntimeError> {
    Err(RuntimeError::InitializationFailed(
        "exclusive runtime state ownership is unsupported on this platform".to_string(),
    ))
}

/// Read only a bounded regular file; reject final-component links on Unix.
fn read_record<T: DeserializeOwned>(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<T>, RuntimeError> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(RuntimeError::IOError(error.to_string())),
    };
    let metadata = file
        .metadata()
        .map_err(|error| RuntimeError::IOError(error.to_string()))?;
    if !metadata.is_file() || metadata.len() > max_bytes as u64 {
        return Err(RuntimeError::InvalidConfiguration(
            "storage record must be a bounded regular file".to_string(),
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| RuntimeError::IOError(error.to_string()))?;
    if bytes.len() > max_bytes {
        return Err(RuntimeError::InvalidConfiguration(
            "storage record exceeds size limit".to_string(),
        ));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|error| RuntimeError::IOError(error.to_string()))
}

/// Commit a complete record through an exclusive, same-directory file.
fn write_record<T: Serialize>(
    path: &Path,
    record: &T,
    max_bytes: usize,
) -> Result<(), RuntimeError> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|error| RuntimeError::IOError(error.to_string()))?;
    if bytes.len() > max_bytes {
        return Err(RuntimeError::InvalidConfiguration(
            "storage record exceeds size limit".to_string(),
        ));
    }
    let bytes = bytes.as_slice();
    let parent = path.parent().ok_or_else(|| {
        RuntimeError::InvalidConfiguration("state path has no parent".to_string())
    })?;
    fs::create_dir_all(parent).map_err(|error| RuntimeError::IOError(error.to_string()))?;

    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce).map_err(|error| RuntimeError::IOError(error.to_string()))?;
    let temporary = parent.join(format!(
        ".state-record-{}-{:016x}.tmp",
        std::process::id(),
        u64::from_le_bytes(nonce)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|error| RuntimeError::IOError(error.to_string()))?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        #[cfg(unix)]
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(|error| RuntimeError::IOError(error.to_string()))
}

fn validate_project_id(project_id: &str) -> Result<(), RuntimeError> {
    let valid = project_id.starts_with("project-")
        && project_id.len() > "project-".len()
        && project_id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-');

    if valid {
        Ok(())
    } else {
        Err(RuntimeError::InvalidConfiguration(format!(
            "Invalid project memory ID '{project_id}'"
        )))
    }
}
