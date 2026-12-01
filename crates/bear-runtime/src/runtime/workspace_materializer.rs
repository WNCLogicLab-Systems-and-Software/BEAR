use crate::runtime::containment::{CapsuleUid, ContainmentError};
use crate::runtime::storage_root::default_state_storage_root;
use crate::runtime::worker_context_bundle::{WORKER_CONTEXT_TARGET, WorkerContextBundle};
use crate::runtime::worker_result::{
    WORKER_RESULT_DIRECTORY, WorkerResultError, WorkerResultProposal, read_worker_result,
};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const GIT_PROGRAM: &str = "/usr/bin/git";
const MATERIALIZATION_MARKER: &str = "identity";
const WORKSPACE_DIRECTORY: &str = "workspace";
const CAPSULE_RUNTIME_DIRECTORY: &str = ".bear-runtime";
const CAPSULE_SUPERVISOR_FILENAME: &str = "bear-capsule-init";
const CONTEXT_DIRECTORY: &str = ".bear-context";
const CONTEXT_FILENAME: &str = "context.json";
const MAX_GIT_OUTPUT_BYTES: usize = 16 * 1024;
const MAX_SOURCE_ID_BYTES: usize = 256;
static NEXT_MATERIALIZATION_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspaceSource {
    pub source_id: String,
    pub approved_root: PathBuf,
    pub revision: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterializedWorkspace {
    pub materialization_uid: String,
    pub root: PathBuf,
    pub source_revision: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedWorkerContext {
    pub host_source: PathBuf,
    pub capsule_target: PathBuf,
    pub context_digest: String,
}

pub trait WorkspaceMaterializer: Send + Sync {
    fn materialize(
        &self,
        capsule_uid: &CapsuleUid,
        source: &WorkspaceSource,
    ) -> Result<MaterializedWorkspace, ContainmentError>;

    fn stage_capsule_supervisor(
        &self,
        workspace: &MaterializedWorkspace,
        supervisor_source: &Path,
    ) -> Result<PathBuf, ContainmentError>;

    fn stage_worker_context(
        &self,
        _workspace: &MaterializedWorkspace,
        _bundle: &WorkerContextBundle,
    ) -> Result<StagedWorkerContext, ContainmentError> {
        Err(ContainmentError::WorkerContextMaterializationFailed)
    }

    fn collect_worker_result(
        &self,
        _workspace: &MaterializedWorkspace,
    ) -> Result<WorkerResultProposal, ContainmentError> {
        Err(ContainmentError::WorkerResultUnavailable)
    }

    fn destroy(&self, workspace: &MaterializedWorkspace) -> Result<(), ContainmentError>;
}

pub trait WorkspaceGitRunner: Send + Sync {
    fn run(&self, args: &[OsString]) -> Result<String, ContainmentError>;
}

#[derive(Clone, Debug, Default)]
pub struct SystemWorkspaceGitRunner;

impl WorkspaceGitRunner for SystemWorkspaceGitRunner {
    fn run(&self, args: &[OsString]) -> Result<String, ContainmentError> {
        let output = Command::new(GIT_PROGRAM)
            .args(args)
            .env_clear()
            .env("HOME", "/nonexistent")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", "/bin/false")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;

        if output.stdout.len() > MAX_GIT_OUTPUT_BYTES || output.stderr.len() > MAX_GIT_OUTPUT_BYTES
        {
            return Err(ContainmentError::WorkspaceMaterializationFailed);
        }

        if !output.status.success() {
            return Err(ContainmentError::WorkspaceMaterializationFailed);
        }

        String::from_utf8(output.stdout)
            .map(|value| value.trim().to_string())
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)
    }
}

pub struct GitWorkspaceMaterializer {
    workspace_root: PathBuf,
    git: Box<dyn WorkspaceGitRunner>,
}

impl Default for GitWorkspaceMaterializer {
    fn default() -> Self {
        Self::new(default_workspace_root())
    }
}

impl GitWorkspaceMaterializer {
    pub fn new(workspace_root: PathBuf) -> Self {
        Self::with_git_runner(workspace_root, Box::new(SystemWorkspaceGitRunner))
    }

    pub fn with_git_runner(workspace_root: PathBuf, git: Box<dyn WorkspaceGitRunner>) -> Self {
        Self {
            workspace_root,
            git,
        }
    }

    fn prepare_root(&self) -> Result<PathBuf, ContainmentError> {
        if !self.workspace_root.is_absolute() || contains_unsafe_components(&self.workspace_root) {
            return Err(ContainmentError::WorkspaceSourceInvalid);
        }

        fs::create_dir_all(&self.workspace_root)
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        reject_symlink(&self.workspace_root)?;

        let canonical = fs::canonicalize(&self.workspace_root)
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        if canonical != self.workspace_root {
            return Err(ContainmentError::WorkspaceMaterializationFailed);
        }

        Ok(canonical)
    }

    fn source_root(source: &WorkspaceSource) -> Result<PathBuf, ContainmentError> {
        validate_source_id(&source.source_id)?;
        validate_revision(&source.revision)?;

        if !source.approved_root.is_absolute()
            || contains_unsafe_components(&source.approved_root)
            || source.approved_root == Path::new("/")
        {
            return Err(ContainmentError::WorkspaceSourceInvalid);
        }

        reject_symlink(&source.approved_root)?;
        let canonical = fs::canonicalize(&source.approved_root)
            .map_err(|_| ContainmentError::WorkspaceSourceInvalid)?;

        if canonical != source.approved_root {
            return Err(ContainmentError::WorkspaceSourceInvalid);
        }

        if !canonical.is_dir() {
            return Err(ContainmentError::WorkspaceSourceInvalid);
        }

        Ok(canonical)
    }

    fn materialization_uid(capsule_uid: &CapsuleUid) -> String {
        let sequence = NEXT_MATERIALIZATION_ID.fetch_add(1, Ordering::Relaxed);
        format!(
            "bear-materialization-{}-{}-{}",
            std::process::id(),
            sequence,
            capsule_uid.as_str()
        )
    }

    fn create_container(
        base: &Path,
        materialization_uid: &str,
    ) -> Result<PathBuf, ContainmentError> {
        let container = base.join(materialization_uid);
        if container.exists() {
            return Err(ContainmentError::WorkspaceMaterializationFailed);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
                .create(&container)
                .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        }

        #[cfg(not(unix))]
        {
            fs::create_dir(&container)
                .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        }

        reject_symlink(&container)?;
        Ok(container)
    }

    fn write_identity_marker(
        container: &Path,
        materialization_uid: &str,
        source_revision: &str,
    ) -> Result<(), ContainmentError> {
        let marker = container.join(MATERIALIZATION_MARKER);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        let mut file = options
            .open(marker)
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        writeln!(file, "{materialization_uid}")
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        writeln!(file, "{source_revision}")
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        file.sync_all()
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)
    }

    fn clone_args(source: &Path, destination: &Path) -> Vec<OsString> {
        vec![
            OsString::from("-c"),
            OsString::from("core.hooksPath=/dev/null"),
            OsString::from("clone"),
            OsString::from("--no-local"),
            OsString::from("--no-hardlinks"),
            OsString::from("--no-checkout"),
            OsString::from("--"),
            source.as_os_str().to_os_string(),
            destination.as_os_str().to_os_string(),
        ]
    }

    fn checkout_args(destination: &Path, revision: &str) -> Vec<OsString> {
        vec![
            OsString::from("-c"),
            OsString::from("core.hooksPath=/dev/null"),
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("checkout"),
            OsString::from("--detach"),
            OsString::from("--force"),
            OsString::from(revision),
            OsString::from("--"),
        ]
    }

    fn head_args(destination: &Path) -> Vec<OsString> {
        vec![
            OsString::from("-C"),
            destination.as_os_str().to_os_string(),
            OsString::from("rev-parse"),
            OsString::from("--verify"),
            OsString::from("HEAD"),
        ]
    }

    fn cleanup_failed_container(container: &Path) {
        let _ = fs::remove_dir_all(container);
    }
}

impl WorkspaceMaterializer for GitWorkspaceMaterializer {
    fn materialize(
        &self,
        capsule_uid: &CapsuleUid,
        source: &WorkspaceSource,
    ) -> Result<MaterializedWorkspace, ContainmentError> {
        let base = self.prepare_root()?;
        let source_root = Self::source_root(source)?;
        let materialization_uid = Self::materialization_uid(capsule_uid);
        let container = Self::create_container(&base, &materialization_uid)?;
        let workspace = container.join(WORKSPACE_DIRECTORY);

        let result = (|| {
            self.git.run(&Self::clone_args(&source_root, &workspace))?;
            reject_symlink(&workspace)?;

            self.git
                .run(&Self::checkout_args(&workspace, &source.revision))?;

            let actual_head = self.git.run(&Self::head_args(&workspace))?;
            if actual_head != source.revision {
                return Err(ContainmentError::WorkspaceMaterializationFailed);
            }

            if workspace.join(".git/objects/info/alternates").exists()
                || workspace.join(CAPSULE_RUNTIME_DIRECTORY).exists()
                || workspace.join(WORKER_RESULT_DIRECTORY).exists()
            {
                return Err(ContainmentError::WorkspaceMaterializationFailed);
            }

            let result_root = workspace.join(WORKER_RESULT_DIRECTORY);
            fs::create_dir(&result_root)
                .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&result_root, fs::Permissions::from_mode(0o700))
                    .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
            }

            let source_ai = source_root.join("ai");
            if source_ai.is_dir() {
                let dest_ai = workspace.join("ai");
                fs::create_dir_all(&dest_ai)
                    .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&dest_ai, fs::Permissions::from_mode(0o700))
                        .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
                }
                let entries = fs::read_dir(&source_ai)
                    .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
                for entry in entries {
                    let entry =
                        entry.map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
                    let entry_path = entry.path();
                    if entry_path.is_file() {
                        let dst_file = dest_ai.join(entry.file_name());
                        fs::copy(&entry_path, &dst_file)
                            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = if entry.file_name() == "engine" {
                                0o700
                            } else {
                                0o600
                            };
                            fs::set_permissions(&dst_file, fs::Permissions::from_mode(mode))
                                .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
                        }
                    }
                }
            }

            Self::write_identity_marker(&container, &materialization_uid, &source.revision)?;

            Ok(MaterializedWorkspace {
                materialization_uid,
                root: workspace,
                source_revision: source.revision.clone(),
            })
        })();

        if result.is_err() {
            Self::cleanup_failed_container(&container);
        }

        result
    }

    fn stage_capsule_supervisor(
        &self,
        workspace: &MaterializedWorkspace,
        supervisor_source: &Path,
    ) -> Result<PathBuf, ContainmentError> {
        validate_materialization_uid(&workspace.materialization_uid)?;
        validate_revision(&workspace.source_revision)?;

        if !supervisor_source.is_absolute() || contains_unsafe_components(supervisor_source) {
            return Err(ContainmentError::WorkspaceMaterializationFailed);
        }
        reject_symlink(supervisor_source)
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        let canonical_supervisor = fs::canonicalize(supervisor_source)
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        if canonical_supervisor != supervisor_source || !canonical_supervisor.is_file() {
            return Err(ContainmentError::WorkspaceMaterializationFailed);
        }

        let base = self.prepare_root()?;
        let container = workspace
            .root
            .parent()
            .ok_or(ContainmentError::WorkspaceIdentityMismatch)?;
        let canonical_container =
            fs::canonicalize(container).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        if !canonical_container.starts_with(&base)
            || workspace.root.file_name().and_then(|value| value.to_str())
                != Some(WORKSPACE_DIRECTORY)
            || container.file_name().and_then(|value| value.to_str())
                != Some(workspace.materialization_uid.as_str())
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        let runtime = workspace.root.join(CAPSULE_RUNTIME_DIRECTORY);
        if runtime.exists() {
            return Err(ContainmentError::WorkspaceMaterializationFailed);
        }
        fs::create_dir(&runtime).map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))
                .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        }

        let destination = runtime.join(CAPSULE_SUPERVISOR_FILENAME);
        fs::copy(&canonical_supervisor, &destination)
            .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o500))
                .map_err(|_| ContainmentError::WorkspaceMaterializationFailed)?;
        }

        Ok(destination)
    }

    fn stage_worker_context(
        &self,
        workspace: &MaterializedWorkspace,
        bundle: &WorkerContextBundle,
    ) -> Result<StagedWorkerContext, ContainmentError> {
        validate_materialization_uid(&workspace.materialization_uid)?;
        validate_revision(&workspace.source_revision)?;
        if bundle.source_revision != workspace.source_revision {
            return Err(ContainmentError::WorkerContextInvalid);
        }

        let bytes = bundle
            .to_json_bytes()
            .map_err(|_| ContainmentError::WorkerContextInvalid)?;
        let digest = bundle
            .digest()
            .map_err(|_| ContainmentError::WorkerContextInvalid)?;

        let base = self.prepare_root()?;
        let container = workspace
            .root
            .parent()
            .ok_or(ContainmentError::WorkspaceIdentityMismatch)?;
        let canonical_container =
            fs::canonicalize(container).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        if !canonical_container.starts_with(&base)
            || workspace.root.file_name().and_then(|value| value.to_str())
                != Some(WORKSPACE_DIRECTORY)
            || container.file_name().and_then(|value| value.to_str())
                != Some(workspace.materialization_uid.as_str())
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        let context_directory = container.join(CONTEXT_DIRECTORY);
        if context_directory.exists() {
            return Err(ContainmentError::WorkerContextMaterializationFailed);
        }
        fs::create_dir(&context_directory)
            .map_err(|_| ContainmentError::WorkerContextMaterializationFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&context_directory, fs::Permissions::from_mode(0o700))
                .map_err(|_| ContainmentError::WorkerContextMaterializationFailed)?;
        }

        let host_source = context_directory.join(CONTEXT_FILENAME);
        fs::write(&host_source, bytes)
            .map_err(|_| ContainmentError::WorkerContextMaterializationFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&host_source, fs::Permissions::from_mode(0o400))
                .map_err(|_| ContainmentError::WorkerContextMaterializationFailed)?;
        }

        let target_placeholder = workspace.root.join(".bear-context.json");
        if target_placeholder.exists() {
            return Err(ContainmentError::WorkerContextMaterializationFailed);
        }
        fs::write(&target_placeholder, [])
            .map_err(|_| ContainmentError::WorkerContextMaterializationFailed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target_placeholder, fs::Permissions::from_mode(0o400))
                .map_err(|_| ContainmentError::WorkerContextMaterializationFailed)?;
        }

        Ok(StagedWorkerContext {
            host_source,
            capsule_target: PathBuf::from(WORKER_CONTEXT_TARGET),
            context_digest: digest,
        })
    }

    fn collect_worker_result(
        &self,
        workspace: &MaterializedWorkspace,
    ) -> Result<WorkerResultProposal, ContainmentError> {
        validate_materialization_uid(&workspace.materialization_uid)?;
        validate_revision(&workspace.source_revision)?;

        let base = self.prepare_root()?;
        if workspace.root.file_name().and_then(|value| value.to_str()) != Some(WORKSPACE_DIRECTORY)
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        let container = workspace
            .root
            .parent()
            .ok_or(ContainmentError::WorkspaceIdentityMismatch)?;
        if container.file_name().and_then(|value| value.to_str())
            != Some(workspace.materialization_uid.as_str())
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        reject_symlink(container).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        reject_symlink(&workspace.root).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;

        let canonical_container =
            fs::canonicalize(container).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        let canonical_base =
            fs::canonicalize(&base).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        if !canonical_container.starts_with(&canonical_base)
            || canonical_container == canonical_base
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        let marker = fs::read_to_string(container.join(MATERIALIZATION_MARKER))
            .map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        let mut lines = marker.lines();
        if lines.next() != Some(workspace.materialization_uid.as_str())
            || lines.next() != Some(workspace.source_revision.as_str())
            || lines.next().is_some()
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        read_worker_result(&workspace.root).map_err(worker_result_to_containment)
    }

    fn destroy(&self, workspace: &MaterializedWorkspace) -> Result<(), ContainmentError> {
        validate_materialization_uid(&workspace.materialization_uid)?;
        validate_revision(&workspace.source_revision)?;

        let base = self.prepare_root()?;
        if workspace.root.file_name().and_then(|value| value.to_str()) != Some(WORKSPACE_DIRECTORY)
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        let container = workspace
            .root
            .parent()
            .ok_or(ContainmentError::WorkspaceIdentityMismatch)?;

        if container.file_name().and_then(|value| value.to_str())
            != Some(workspace.materialization_uid.as_str())
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        reject_symlink(container).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        reject_symlink(&workspace.root).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;

        let canonical_container =
            fs::canonicalize(container).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        let canonical_base =
            fs::canonicalize(&base).map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        if !canonical_container.starts_with(&canonical_base)
            || canonical_container == canonical_base
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        let marker = fs::read_to_string(container.join(MATERIALIZATION_MARKER))
            .map_err(|_| ContainmentError::WorkspaceIdentityMismatch)?;
        let mut lines = marker.lines();
        if lines.next() != Some(workspace.materialization_uid.as_str())
            || lines.next() != Some(workspace.source_revision.as_str())
            || lines.next().is_some()
        {
            return Err(ContainmentError::WorkspaceIdentityMismatch);
        }

        fs::remove_dir_all(container).map_err(|_| ContainmentError::WorkspaceDestroyFailed)
    }
}

pub fn default_workspace_root() -> PathBuf {
    default_state_storage_root()
        .join("capsules")
        .join("workspaces")
}

fn validate_source_id(value: &str) -> Result<(), ContainmentError> {
    if value.is_empty()
        || value.len() > MAX_SOURCE_ID_BYTES
        || value.chars().any(char::is_control)
        || value.as_bytes().contains(&0)
    {
        return Err(ContainmentError::WorkspaceSourceInvalid);
    }

    Ok(())
}

fn validate_revision(value: &str) -> Result<(), ContainmentError> {
    if !matches!(value.len(), 40 | 64) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ContainmentError::WorkspaceSourceInvalid);
    }

    Ok(())
}

fn validate_materialization_uid(value: &str) -> Result<(), ContainmentError> {
    if value.is_empty()
        || value.len() > 256
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(ContainmentError::WorkspaceIdentityMismatch);
    }

    Ok(())
}

fn contains_unsafe_components(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::CurDir | Component::Prefix(_)
        )
    })
}

fn reject_symlink(path: &Path) -> Result<(), ContainmentError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| ContainmentError::WorkspaceSourceInvalid)?;
    if metadata.file_type().is_symlink() {
        return Err(ContainmentError::WorkspaceSourceInvalid);
    }
    Ok(())
}

fn worker_result_to_containment(error: WorkerResultError) -> ContainmentError {
    match error {
        WorkerResultError::MissingResult => ContainmentError::WorkerResultUnavailable,
        WorkerResultError::OutputRootInvalid
        | WorkerResultError::ResultPathInvalid
        | WorkerResultError::ResultTooLarge
        | WorkerResultError::InvalidUtf8
        | WorkerResultError::InvalidJson
        | WorkerResultError::InvalidProposal => ContainmentError::WorkerResultInvalid,
    }
}
