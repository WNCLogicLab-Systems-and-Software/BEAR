use crate::runtime::manager::RuntimeManager;
use crate::runtime::project_memory::ProjectMemory;
use crate::runtime::state_manager::StateManager;
use crate::runtime::statememory_service::{STATEMEMORY_SERVICE_NAME, StateMemoryRuntimeService};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

const MAX_GIT_FILE_BYTES: u64 = 4096;
const MAX_SYSTEM_ACCOUNT_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_AWARENESS_RENDER_BYTES: usize = 16384;
pub const MAX_FIELD_CHARS: usize = 256;

#[derive(Debug, Clone)]
pub struct GitDiscovery {
    pub repo_root: PathBuf,
    pub branch: Option<String>,
    pub head_commit: Option<String>,
    pub worktree_status: &'static str,
}

#[derive(Debug, Clone)]
pub enum GitDiscoveryResult {
    Detected(GitDiscovery),
    NoGitRepository,
    UnsupportedWorktreeLayout(String),
    SymlinkRejected,
    AccessError(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceMatchBasis {
    CanonicalProjectId,
    UniqueApprovedProjectName,
}

impl WorkspaceMatchBasis {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::CanonicalProjectId => "canonical_project_id",
            Self::UniqueApprovedProjectName => "unique_approved_project_name",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedAuthorizedWorkspace {
    pub memory: ProjectMemory,
    pub root_path: PathBuf,
    pub basis: WorkspaceMatchBasis,
}

#[derive(Debug, Clone)]
pub enum WorkspaceResolution {
    NoActiveProject,
    Resolved(ResolvedAuthorizedWorkspace),
    Ambiguous {
        active_label: String,
        matching_ids: Vec<String>,
    },
    Unresolved {
        active_label: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitReadError {
    SymlinkRejected,
    UntrustedAncestor,
    NotFound,
    NonRegularFile,
    HardlinkRejected,
    TooLarge,
    InvalidPath,
    InvalidUtf8,
    IoError,
}

impl GitReadError {
    const fn as_str(self) -> &'static str {
        match self {
            Self::SymlinkRejected => "symlink rejected (O_NOFOLLOW)",
            Self::UntrustedAncestor => "untrusted ancestor directory ownership or permissions",
            Self::NotFound => "file not found",
            Self::NonRegularFile => "nonregular file rejected",
            Self::HardlinkRejected => "hardlink rejected",
            Self::TooLarge => "file exceeded maximum byte bound",
            Self::InvalidPath => "invalid relative path",
            Self::InvalidUtf8 => "malformed UTF-8",
            Self::IoError => "I/O error",
        }
    }
}

pub fn sanitize_data_field(raw: &str, max_chars: usize) -> String {
    let mut clean = String::with_capacity(raw.len().min(max_chars));
    for c in raw.chars() {
        if clean.len() >= max_chars {
            clean.push_str("...");
            break;
        }
        if c == '\n' || c == '\r' || c == '\t' {
            clean.push(' ');
        } else if c.is_control() {
            clean.push('?');
        } else {
            clean.push(c);
        }
    }
    clean
}

pub fn truncate_utf8(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut boundary = max_bytes;
    while boundary > 0 && !s.is_char_boundary(boundary) {
        boundary -= 1;
    }
    s.truncate(boundary);
    s
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirTrustRole {
    Ancestor,
    WorkspaceOrInternal,
}

#[cfg(unix)]
pub(crate) fn parse_exclusive_user_private_group(
    passwd_text: &str,
    group_text: &str,
    euid: u32,
    target_gid: u32,
) -> bool {
    if target_gid == 0 && euid != 0 {
        return false;
    }

    let mut own_usernames: Vec<&str> = Vec::new();
    for line in passwd_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let Some(name) = fields.next().map(str::trim).filter(|n| !n.is_empty()) else {
            return false;
        };
        let _pw = fields.next();
        let Some(uid) = fields.next().and_then(|s| s.trim().parse::<u32>().ok()) else {
            return false;
        };
        let Some(gid) = fields.next().and_then(|s| s.trim().parse::<u32>().ok()) else {
            return false;
        };
        if uid == euid {
            own_usernames.push(name);
        } else if gid == target_gid {
            return false;
        }
    }

    if own_usernames.is_empty() {
        return false;
    }

    let mut found_target_group = false;
    for line in group_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let _gname = fields.next();
        let _pw = fields.next();
        let Some(gid) = fields.next().and_then(|s| s.trim().parse::<u32>().ok()) else {
            return false;
        };
        if gid == target_gid {
            found_target_group = true;
            let members = fields.next().unwrap_or("");
            for member in members.split(',').map(str::trim).filter(|m| !m.is_empty()) {
                if !own_usernames.contains(&member) {
                    return false;
                }
            }
        }
    }

    found_target_group
}

#[cfg(unix)]
fn read_bounded_system_file(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut reader = file.take(MAX_SYSTEM_ACCOUNT_FILE_BYTES + 1);
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_SYSTEM_ACCOUNT_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

#[cfg(unix)]
fn is_exclusive_user_private_group(euid: u32, target_gid: u32) -> bool {
    if target_gid == 0 && euid != 0 {
        return false;
    }
    let Some(passwd_text) = read_bounded_system_file(Path::new("/etc/passwd")) else {
        return false;
    };
    let Some(group_text) = read_bounded_system_file(Path::new("/etc/group")) else {
        return false;
    };
    parse_exclusive_user_private_group(&passwd_text, &group_text, euid, target_gid)
}

#[cfg(unix)]
fn check_trusted_dir_stat(st: &libc::stat, role: DirTrustRole) -> Result<(), GitReadError> {
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(GitReadError::NonRegularFile);
    }
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let is_root_sticky_dir = st.st_uid == 0 && (st.st_mode & 0o1000) != 0;

    match role {
        DirTrustRole::Ancestor => {
            if st.st_uid != euid && st.st_uid != 0 {
                return Err(GitReadError::UntrustedAncestor);
            }
            if (st.st_mode & 0o002) != 0 && !is_root_sticky_dir {
                return Err(GitReadError::UntrustedAncestor);
            }
            if (st.st_mode & 0o020) != 0
                && !is_root_sticky_dir
                && !(st.st_uid == euid
                    && st.st_gid == egid
                    && is_exclusive_user_private_group(euid, st.st_gid))
            {
                return Err(GitReadError::UntrustedAncestor);
            }
        }
        DirTrustRole::WorkspaceOrInternal => {
            if st.st_uid != euid {
                return Err(GitReadError::UntrustedAncestor);
            }
            if (st.st_mode & 0o002) != 0 {
                return Err(GitReadError::UntrustedAncestor);
            }
            if (st.st_mode & 0o020) != 0
                && (st.st_gid != egid || !is_exclusive_user_private_group(euid, st.st_gid))
            {
                return Err(GitReadError::UntrustedAncestor);
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_trusted_dir_fd(
    dir_fd: std::os::fd::RawFd,
    role: DirTrustRole,
) -> Result<(), GitReadError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir_fd, &mut st) } != 0 {
        return Err(GitReadError::IoError);
    }
    check_trusted_dir_stat(&st, role)
}

#[cfg(unix)]
fn open_dir_nofollow(path: &Path) -> Result<std::os::fd::OwnedFd, GitReadError> {
    use std::fs;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;

    if !path.is_absolute() {
        return Err(GitReadError::InvalidPath);
    }

    let mut components = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(c) => components.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(GitReadError::InvalidPath);
            }
        }
    }

    let mut root_opts = fs::OpenOptions::new();
    root_opts.read(true);
    root_opts.custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let root_file = root_opts.open("/").map_err(|_| GitReadError::IoError)?;
    let mut current_fd: OwnedFd = root_file.into();
    let root_role = if components.is_empty() {
        DirTrustRole::WorkspaceOrInternal
    } else {
        DirTrustRole::Ancestor
    };
    check_trusted_dir_fd(current_fd.as_raw_fd(), root_role)?;

    for (idx, comp) in components.iter().enumerate() {
        let next_fd = open_sub_dir_at(current_fd.as_raw_fd(), comp)?;
        let role = if idx + 1 == components.len() {
            DirTrustRole::WorkspaceOrInternal
        } else {
            DirTrustRole::Ancestor
        };
        check_trusted_dir_fd(next_fd.as_raw_fd(), role)?;
        current_fd = next_fd;
    }

    Ok(current_fd)
}

#[cfg(unix)]
fn open_sub_dir_at(
    dir_fd: std::os::fd::RawFd,
    component: &std::ffi::OsStr,
) -> Result<std::os::fd::OwnedFd, GitReadError> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let c_name = CString::new(component.as_bytes()).map_err(|_| GitReadError::InvalidPath)?;
    let next_fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY
                | libc::O_NONBLOCK
                | libc::O_DIRECTORY
                | libc::O_NOFOLLOW
                | libc::O_CLOEXEC,
        )
    };
    if next_fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ELOOP) => Err(GitReadError::SymlinkRejected),
            Some(libc::ENOENT) => Err(GitReadError::NotFound),
            Some(libc::ENOTDIR) => {
                if let Some(name_str) = component.to_str() {
                    if fstatat_file_type(dir_fd, name_str) == Ok(libc::S_IFLNK) {
                        return Err(GitReadError::SymlinkRejected);
                    }
                }
                Err(GitReadError::NonRegularFile)
            }
            _ => Err(GitReadError::IoError),
        };
    }

    let owned = unsafe { OwnedFd::from_raw_fd(next_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(next_fd, &mut st) } != 0 {
        return Err(GitReadError::IoError);
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(GitReadError::NonRegularFile);
    }
    Ok(owned)
}

#[cfg(unix)]
fn fstatat_file_type(dir_fd: std::os::fd::RawFd, name: &str) -> Result<libc::mode_t, GitReadError> {
    use std::ffi::CString;

    let c_name = CString::new(name.as_bytes()).map_err(|_| GitReadError::InvalidPath)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOENT) => Err(GitReadError::NotFound),
            _ => Err(GitReadError::IoError),
        };
    }
    Ok(st.st_mode & libc::S_IFMT)
}

#[cfg(unix)]
fn read_bounded_file_at(
    root_fd: std::os::fd::RawFd,
    rel_path: &Path,
    max_bytes: u64,
) -> Result<String, GitReadError> {
    use std::ffi::CString;
    use std::fs;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    if rel_path.as_os_str().is_empty() || rel_path.is_absolute() {
        return Err(GitReadError::InvalidPath);
    }

    let mut components = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(c) => components.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(GitReadError::InvalidPath);
            }
        }
    }
    if components.is_empty() {
        return Err(GitReadError::InvalidPath);
    }

    let mut owned_dirs = Vec::new();
    let mut current_fd = root_fd;
    for dir_comp in &components[..components.len() - 1] {
        let next_dir = open_sub_dir_at(current_fd, dir_comp)?;
        check_trusted_dir_fd(next_dir.as_raw_fd(), DirTrustRole::WorkspaceOrInternal)?;
        current_fd = next_dir.as_raw_fd();
        owned_dirs.push(next_dir);
    }

    let leaf = components.last().ok_or(GitReadError::InvalidPath)?;
    let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| GitReadError::InvalidPath)?;
    let file_fd = unsafe {
        libc::openat(
            current_fd,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if file_fd < 0 {
        let err = std::io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ELOOP) => Err(GitReadError::SymlinkRejected),
            Some(libc::ENOENT) => Err(GitReadError::NotFound),
            _ => Err(GitReadError::IoError),
        };
    }

    let file = unsafe { fs::File::from_raw_fd(file_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(GitReadError::IoError);
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(GitReadError::NonRegularFile);
    }
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    if st.st_uid != euid || (st.st_mode & 0o002) != 0 {
        return Err(GitReadError::UntrustedAncestor);
    }
    if (st.st_mode & 0o020) != 0
        && (st.st_gid != egid || !is_exclusive_user_private_group(euid, st.st_gid))
    {
        return Err(GitReadError::UntrustedAncestor);
    }
    if st.st_nlink > 1 {
        return Err(GitReadError::HardlinkRejected);
    }
    if st.st_size < 0 || (st.st_size as u64) > max_bytes {
        return Err(GitReadError::TooLarge);
    }

    let mut reader = file.take(max_bytes + 1);
    let mut buf = Vec::new();
    if reader.read_to_end(&mut buf).is_err() {
        return Err(GitReadError::IoError);
    }
    if buf.len() > max_bytes as usize {
        return Err(GitReadError::TooLarge);
    }
    String::from_utf8(buf).map_err(|_| GitReadError::InvalidUtf8)
}

pub fn validate_commit_id(commit: &str) -> Option<String> {
    let trimmed = commit.trim();
    if (trimmed.len() == 40 || trimmed.len() == 64)
        && trimmed.chars().all(|c| c.is_ascii_hexdigit())
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn is_safe_git_ref(ref_path: &str) -> bool {
    let trimmed = ref_path.trim();
    if !trimmed.starts_with("refs/heads/")
        && !trimmed.starts_with("refs/tags/")
        && !trimmed.starts_with("refs/remotes/")
    {
        return false;
    }
    if trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.contains('\\')
        || trimmed.contains("//")
    {
        return false;
    }
    trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '/' || c == '.' || c == '_' || c == '-')
}

/// Inspects a standard `.git` directory inside `workspace_root` using descriptor-relative
/// (`openat`) component-by-component traversal anchored at the workspace directory descriptor
/// with `O_NOFOLLOW | O_DIRECTORY`, regular-file `fstat` validation, and bounded reads.
/// Note: Packed Git references and external `.git` worktree layouts remain unsupported in DP1.
#[cfg(unix)]
pub fn discover_git_repo_in_workspace(workspace_root: &Path) -> GitDiscoveryResult {
    use std::ffi::OsStr;
    use std::os::fd::AsRawFd;

    let workspace_fd = match open_dir_nofollow(workspace_root) {
        Ok(fd) => fd,
        Err(GitReadError::SymlinkRejected) => return GitDiscoveryResult::SymlinkRejected,
        Err(err) => {
            return GitDiscoveryResult::AccessError(format!(
                "cannot open workspace root: {}",
                err.as_str()
            ));
        }
    };

    let git_dir_fd = match open_sub_dir_at(workspace_fd.as_raw_fd(), OsStr::new(".git")) {
        Ok(fd) => fd,
        Err(GitReadError::SymlinkRejected) => return GitDiscoveryResult::SymlinkRejected,
        Err(GitReadError::NotFound) => return GitDiscoveryResult::NoGitRepository,
        Err(GitReadError::NonRegularFile) => {
            return match fstatat_file_type(workspace_fd.as_raw_fd(), ".git") {
                Ok(mode) if mode == libc::S_IFLNK => GitDiscoveryResult::SymlinkRejected,
                Ok(mode) if mode == libc::S_IFREG => {
                    GitDiscoveryResult::UnsupportedWorktreeLayout(
                        "git worktree or gitdir file layout is unsupported in DP1 (requires standard .git directory)"
                            .to_string(),
                    )
                }
                Ok(_) => GitDiscoveryResult::AccessError("non-directory .git entry".to_string()),
                Err(GitReadError::NotFound) => GitDiscoveryResult::NoGitRepository,
                Err(err) => GitDiscoveryResult::AccessError(format!(
                    "cannot inspect .git: {}",
                    err.as_str()
                )),
            };
        }
        Err(err) => {
            return GitDiscoveryResult::AccessError(format!("cannot open .git: {}", err.as_str()));
        }
    };
    if let Err(err) =
        check_trusted_dir_fd(git_dir_fd.as_raw_fd(), DirTrustRole::WorkspaceOrInternal)
    {
        return GitDiscoveryResult::AccessError(format!(
            "untrusted .git directory: {}",
            err.as_str()
        ));
    }

    let head_content = match read_bounded_file_at(
        git_dir_fd.as_raw_fd(),
        Path::new("HEAD"),
        MAX_GIT_FILE_BYTES,
    ) {
        Ok(content) => content,
        Err(GitReadError::SymlinkRejected) => return GitDiscoveryResult::SymlinkRejected,
        Err(err) => {
            return GitDiscoveryResult::AccessError(format!(
                "failed to read HEAD: {}",
                err.as_str()
            ));
        }
    };

    let trimmed_head = head_content.trim();
    let mut branch = None;
    let mut head_commit = None;
    let mut layout_note = None;

    if let Some(ref_path) = trimmed_head.strip_prefix("ref: ") {
        if is_safe_git_ref(ref_path) {
            branch = ref_path.strip_prefix("refs/heads/").map(|s| s.to_string());
            match read_bounded_file_at(
                git_dir_fd.as_raw_fd(),
                Path::new(ref_path),
                MAX_GIT_FILE_BYTES,
            ) {
                Ok(ref_content) => {
                    head_commit = validate_commit_id(&ref_content);
                    if head_commit.is_none() {
                        layout_note = Some("malformed commit ID in ref file");
                    }
                }
                Err(GitReadError::SymlinkRejected) => {
                    return GitDiscoveryResult::SymlinkRejected;
                }
                Err(GitReadError::NonRegularFile) => {
                    return GitDiscoveryResult::AccessError(
                        "ref target is not a regular file".to_string(),
                    );
                }
                Err(GitReadError::HardlinkRejected) => {
                    return GitDiscoveryResult::AccessError(
                        "ref target hardlink rejected".to_string(),
                    );
                }
                Err(GitReadError::NotFound) => {
                    if fstatat_file_type(git_dir_fd.as_raw_fd(), "packed-refs") == Ok(libc::S_IFREG)
                    {
                        layout_note = Some("unavailable (packed-refs layout unsupported in DP1)");
                    } else {
                        layout_note = Some("unresolved ref (loose ref file missing)");
                    }
                }
                Err(err) => {
                    return GitDiscoveryResult::AccessError(format!(
                        "failed to read ref: {}",
                        err.as_str()
                    ));
                }
            }
        } else {
            layout_note = Some("malformed ref path in HEAD");
        }
    } else if let Some(commit) = validate_commit_id(trimmed_head) {
        head_commit = Some(commit);
    } else {
        layout_note = Some("malformed commit ID in HEAD");
    }

    let worktree_status = if let Some(note) = layout_note {
        note
    } else {
        "unknown (unverified without subshell execution)"
    };

    GitDiscoveryResult::Detected(GitDiscovery {
        repo_root: workspace_root.to_path_buf(),
        branch,
        head_commit,
        worktree_status,
    })
}

#[cfg(not(unix))]
pub fn discover_git_repo_in_workspace(_workspace_root: &Path) -> GitDiscoveryResult {
    GitDiscoveryResult::AccessError(
        "descriptor-relative filesystem access requires Unix".to_string(),
    )
}

pub fn discover_git_repo(start_path: &Path) -> Option<GitDiscovery> {
    match discover_git_repo_in_workspace(start_path) {
        GitDiscoveryResult::Detected(d) => Some(d),
        _ => None,
    }
}

struct ApprovedProjectCatalog {
    records_by_id: BTreeMap<String, ProjectMemory>,
    invalid_records: BTreeMap<String, String>,
}

fn load_approved_project_catalog(state_manager: &StateManager) -> ApprovedProjectCatalog {
    let index = state_manager.project_memory_index();
    let mut records_by_id = BTreeMap::new();
    let mut invalid_records = BTreeMap::new();

    for (indexed_root, project_id) in &index.projects {
        match state_manager.load_approved_project_memory(project_id) {
            Ok(Some(memory)) => {
                if memory.project.id != *project_id {
                    invalid_records.insert(
                        project_id.clone(),
                        format!(
                            "approved memory project.id '{}' does not match index entry '{}'",
                            memory.project.id, project_id
                        ),
                    );
                } else if memory.project.root_path != *indexed_root {
                    invalid_records.insert(
                        project_id.clone(),
                        format!(
                            "approved memory root_path '{}' does not match index path '{}'",
                            memory.project.root_path, indexed_root
                        ),
                    );
                } else if !Path::new(&memory.project.root_path).is_absolute() {
                    invalid_records.insert(
                        project_id.clone(),
                        "approved memory root_path is not absolute".to_string(),
                    );
                } else {
                    records_by_id.insert(project_id.clone(), memory);
                }
            }
            Ok(None) => {
                invalid_records.insert(
                    project_id.clone(),
                    "approved project memory record is missing from storage".to_string(),
                );
            }
            Err(err) => {
                invalid_records.insert(
                    project_id.clone(),
                    format!("approved project memory record failed validation: {err}"),
                );
            }
        }
    }

    ApprovedProjectCatalog {
        records_by_id,
        invalid_records,
    }
}

/// Resolve the active workspace strictly from `WorkspaceContextState`, `ProjectMemoryIndex`,
/// and validated approved `ProjectMemory` records.
/// Never infers authorization from process `cwd`, directory-name similarity, or StateMemory observations.
pub fn resolve_authorized_workspace(state_manager: &StateManager) -> WorkspaceResolution {
    let Some(raw_active) = state_manager.workspace_context().active_project.as_deref() else {
        return WorkspaceResolution::NoActiveProject;
    };

    let active_label = raw_active.trim();
    if active_label.is_empty() {
        return WorkspaceResolution::Unresolved {
            active_label: raw_active.to_string(),
            reason: "active_project label is blank".to_string(),
        };
    }

    let catalog = load_approved_project_catalog(state_manager);

    if let Some(memory) = catalog.records_by_id.get(active_label) {
        return WorkspaceResolution::Resolved(ResolvedAuthorizedWorkspace {
            root_path: PathBuf::from(&memory.project.root_path),
            memory: memory.clone(),
            basis: WorkspaceMatchBasis::CanonicalProjectId,
        });
    }

    if let Some(err_reason) = catalog.invalid_records.get(active_label) {
        return WorkspaceResolution::Unresolved {
            active_label: active_label.to_string(),
            reason: err_reason.clone(),
        };
    }

    let name_matches: Vec<&ProjectMemory> = catalog
        .records_by_id
        .values()
        .filter(|memory| memory.project.name == active_label)
        .collect();

    match name_matches.len() {
        1 => {
            let memory = name_matches[0].clone();
            WorkspaceResolution::Resolved(ResolvedAuthorizedWorkspace {
                root_path: PathBuf::from(&memory.project.root_path),
                memory,
                basis: WorkspaceMatchBasis::UniqueApprovedProjectName,
            })
        }
        n if n > 1 => WorkspaceResolution::Ambiguous {
            active_label: active_label.to_string(),
            matching_ids: name_matches.iter().map(|m| m.project.id.clone()).collect(),
        },
        _ => {
            let reason = if state_manager.project_memory_index().projects.is_empty() {
                "no approved projects exist in ProjectMemoryIndex".to_string()
            } else {
                "active_project did not match any validated approved ProjectIdentity (id or unique approved name)"
                    .to_string()
            };
            WorkspaceResolution::Unresolved {
                active_label: active_label.to_string(),
                reason,
            }
        }
    }
}

pub fn render_development_project_awareness(runtime: &RuntimeManager) -> String {
    let mut out =
        String::from("DEVELOPMENT PROJECT AWARENESS\n=========================================\n");

    let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    out.push_str(&format!(
        "BEAR Process Working Directory: {}\n  (Notice: Process directory is an incidental runtime observation, not an authoritative user workspace boundary)\n",
        sanitize_data_field(&current_dir.display().to_string(), MAX_FIELD_CHARS)
    ));

    let state_manager = runtime.state_manager();
    let workspace = state_manager.workspace_context();
    let project_index = state_manager.project_memory_index();
    let catalog = load_approved_project_catalog(state_manager);
    let resolution = resolve_authorized_workspace(state_manager);

    out.push_str("\nACTIVE WORKSPACE CONTEXT:\n-----------------------------------------\n");
    out.push_str(&format!(
        "  Active project: {}\n",
        workspace
            .active_project
            .as_deref()
            .map(|id| sanitize_data_field(id, MAX_FIELD_CHARS))
            .as_deref()
            .unwrap_or("not set")
    ));
    out.push_str(&format!(
        "  Current task:   {}\n",
        workspace
            .current_task
            .as_deref()
            .map(|t| sanitize_data_field(t, MAX_FIELD_CHARS))
            .as_deref()
            .unwrap_or("not set")
    ));

    let (authorized_workspace_root, resolved_project) = match &resolution {
        WorkspaceResolution::Resolved(resolved) => {
            out.push_str(&format!(
                "  Canonical project ID: {}\n",
                sanitize_data_field(&resolved.memory.project.id, MAX_FIELD_CHARS)
            ));
            out.push_str(&format!(
                "  Approved project name: {}\n",
                sanitize_data_field(&resolved.memory.project.name, MAX_FIELD_CHARS)
            ));
            out.push_str(&format!(
                "  Resolution basis:     {}\n",
                resolved.basis.as_str()
            ));
            out.push_str(&format!(
                "  Workspace root:       {} (authorized read-only metadata scope)\n",
                sanitize_data_field(&resolved.root_path.display().to_string(), MAX_FIELD_CHARS)
            ));
            (Some(resolved.root_path.clone()), Some(resolved.clone()))
        }
        WorkspaceResolution::Ambiguous {
            active_label,
            matching_ids,
        } => {
            out.push_str(&format!(
                "  Workspace root: none (fail-closed: active project '{}' is ambiguous across approved IDs: {})\n",
                sanitize_data_field(active_label, MAX_FIELD_CHARS),
                sanitize_data_field(&matching_ids.join(", "), MAX_FIELD_CHARS)
            ));
            (None, None)
        }
        WorkspaceResolution::Unresolved {
            active_label,
            reason,
        } => {
            out.push_str(&format!(
                "  Workspace root: none (fail-closed: active project '{}' could not be resolved to an approved workspace - {})\n",
                sanitize_data_field(active_label, MAX_FIELD_CHARS),
                sanitize_data_field(reason, MAX_FIELD_CHARS)
            ));
            (None, None)
        }
        WorkspaceResolution::NoActiveProject => {
            out.push_str("  Workspace root: none (no active project set)\n");
            (None, None)
        }
    };

    out.push_str(
        "\nWORKING REPOSITORY (READ-ONLY PROBE):\n-----------------------------------------\n",
    );
    if let Some(ref ws_root) = authorized_workspace_root {
        match discover_git_repo_in_workspace(ws_root) {
            GitDiscoveryResult::Detected(git) => {
                out.push_str(&format!(
                    "  Repository Root: {}\n",
                    sanitize_data_field(&git.repo_root.display().to_string(), MAX_FIELD_CHARS)
                ));
                out.push_str(&format!(
                    "  Active Branch:   {}\n",
                    git.branch
                        .as_deref()
                        .map(|b| sanitize_data_field(b, MAX_FIELD_CHARS))
                        .unwrap_or_else(|| "detached HEAD / unknown".to_string())
                ));
                out.push_str(&format!(
                    "  HEAD Commit:     {}\n",
                    git.head_commit
                        .as_deref()
                        .map(|c| sanitize_data_field(c, MAX_FIELD_CHARS))
                        .unwrap_or_else(|| "unknown".to_string())
                ));
                out.push_str(&format!("  Worktree Status: {}\n", git.worktree_status));
            }
            GitDiscoveryResult::NoGitRepository => {
                out.push_str("  No Git repository detected in authorized workspace root.\n");
            }
            GitDiscoveryResult::UnsupportedWorktreeLayout(msg) => {
                out.push_str(&format!("  Git Repository:  unsupported ({msg})\n"));
            }
            GitDiscoveryResult::SymlinkRejected => {
                out.push_str(
                    "  Git Repository:  rejected (symlink traversal prohibited by descriptor-relative confinement)\n",
                );
            }
            GitDiscoveryResult::AccessError(err) => {
                out.push_str(&format!("  Git Repository:  access error ({err})\n"));
            }
        }
    } else {
        out.push_str("  (No authorized workspace active for repository probe)\n");
    }

    out.push_str("\nREGISTERED PROJECTS (PROJECT MEMORY INDEX):\n-----------------------------------------\n");
    if project_index.projects.is_empty() {
        out.push_str("  (no projects currently registered in project memory index)\n");
    } else {
        let active_canonical_id = resolved_project
            .as_ref()
            .map(|r| r.memory.project.id.as_str());
        for (i, (path, id)) in project_index.projects.iter().enumerate() {
            if i >= 20 {
                out.push_str(&format!(
                    "  ... (and {} more)\n",
                    project_index.projects.len() - 20
                ));
                break;
            }
            let is_active = active_canonical_id == Some(id.as_str());
            let active_tag = if is_active { " [ACTIVE]" } else { "" };
            let name_note = if let Some(mem) = catalog.records_by_id.get(id) {
                format!(
                    " | name: {}",
                    sanitize_data_field(&mem.project.name, MAX_FIELD_CHARS)
                )
            } else if let Some(err) = catalog.invalid_records.get(id) {
                format!(
                    " | status: invalid ({})",
                    sanitize_data_field(err, MAX_FIELD_CHARS)
                )
            } else {
                String::new()
            };
            out.push_str(&format!(
                "  - {}{} => path: {}{}\n",
                sanitize_data_field(id, MAX_FIELD_CHARS),
                name_note,
                sanitize_data_field(path, MAX_FIELD_CHARS),
                active_tag
            ));
        }
    }

    out.push_str(
        "\nACTIVE APPROVED PROJECT MEMORIES:\n-----------------------------------------\n",
    );
    if let Some(ref resolved) = resolved_project {
        let memory = &resolved.memory;
        out.push_str(&format!(
            "  Project ID: {} (name: {})\n",
            sanitize_data_field(&memory.project.id, MAX_FIELD_CHARS),
            sanitize_data_field(&memory.project.name, MAX_FIELD_CHARS)
        ));
        if memory.active.is_empty() {
            out.push_str("  (no active approved memories recorded for this project)\n");
        } else {
            for (i, entry) in memory.active.iter().enumerate() {
                if i >= 20 {
                    out.push_str(&format!("  ... (and {} more)\n", memory.active.len() - 20));
                    break;
                }
                out.push_str(&format!(
                    "  - [{:?}] {} (source: {:?})\n",
                    entry.kind,
                    sanitize_data_field(&entry.content, MAX_FIELD_CHARS),
                    entry.source
                ));
            }
        }
    } else {
        out.push_str(
            "  No approved project memory for the current project. (None bound to an authorized active workspace.)\n",
        );
    }

    out.push_str(
        "\nSTATEMEMORY OBSERVED PROJECTS & RUNTIMES:\n-----------------------------------------\n",
    );
    let sm_service = runtime
        .registry()
        .get(STATEMEMORY_SERVICE_NAME)
        .and_then(|entry| {
            entry
                .service
                .as_any()
                .downcast_ref::<StateMemoryRuntimeService>()
        });

    if let Some(service) = sm_service {
        let conn_state = service.detailed_connection_state_typed();
        out.push_str(&format!(
            "  StateMemory Connection: {}\n",
            conn_state.as_str()
        ));

        match service.connection_status() {
            crate::runtime::statememory_service::StateMemoryConnectionStatus::Incompatible => {
                out.push_str("  Evidence Mode: incompatible/isolated (observations excluded)\n");
            }
            crate::runtime::statememory_service::StateMemoryConnectionStatus::NeverConnected => {
                out.push_str("  Evidence Mode: unavailable (coprocessor offline)\n");
            }
            crate::runtime::statememory_service::StateMemoryConnectionStatus::Disconnected => {
                out.push_str(
                    "  Evidence Mode: cached/historical snapshot (live stream disconnected; non-authoritative)\n",
                );
                if let Some(snapshot) = service.current_snapshot() {
                    render_snapshot_projects_and_runtimes(
                        &mut out,
                        &snapshot,
                        authorized_workspace_root.as_deref(),
                    );
                } else {
                    out.push_str("  Observed Projects: none\n");
                }
            }
            crate::runtime::statememory_service::StateMemoryConnectionStatus::Connected => {
                out.push_str(
                    "  Evidence Mode: observational (live stream connected; non-authoritative)\n",
                );
                if let Some(snapshot) = service.current_snapshot() {
                    render_snapshot_projects_and_runtimes(
                        &mut out,
                        &snapshot,
                        authorized_workspace_root.as_deref(),
                    );
                } else {
                    out.push_str("  Observed Projects: none\n");
                }
            }
        }
    } else {
        out.push_str("  (StateMemory service is not registered in runtime)\n");
    }

    out.push_str("\nBOUNDARY & SAFETY DISPOSITION:\n-----------------------------------------\n");
    out.push_str("  - Operator-visible inventory (`ProjectMemoryIndex`) and StateMemory observations do not grant workspace access.\n");
    out.push_str("  - Active project evidence (`WorkspaceContextState`) resolves only against a validated approved `ProjectIdentity`.\n");
    out.push_str("  - Authorized workspace access here permits bounded descriptor-relative (`openat`) read-only inspection only.\n");
    out.push_str("  - Future worker execution authority is separate and remains disabled/gated in BEAR DP1.\n");
    out.push_str("  - Arbitrary recursive directory scans and uncontained execution of project scripts or build tools are prohibited.\n");
    out.push_str("=========================================\n");

    truncate_utf8(out, MAX_AWARENESS_RENDER_BYTES)
}

fn render_snapshot_projects_and_runtimes(
    out: &mut String,
    snapshot: &crate::runtime::statememory_protocol::StateMemorySnapshot,
    authorized_root: Option<&Path>,
) {
    out.push_str(&format!(
        "  Snapshot Revision: {} (Generated: {})\n",
        snapshot.revision,
        sanitize_data_field(&snapshot.generated_at, MAX_FIELD_CHARS)
    ));

    out.push_str("  Observed Projects:\n");
    if snapshot.states.projects.is_empty() {
        out.push_str("    none recorded\n");
    } else {
        for (i, p) in snapshot.states.projects.iter().enumerate() {
            if i >= 10 {
                out.push_str(&format!(
                    "    ... (and {} more)\n",
                    snapshot.states.projects.len() - 10
                ));
                break;
            }
            let is_scoped = authorized_root
                .map(|root| Path::new(&p.state.path) == root)
                .unwrap_or(false);
            let scope_tag = if is_scoped {
                " [MATCHES WORKSPACE]"
            } else {
                ""
            };
            out.push_str(&format!(
                "    - {} | path={} | types={} (observed: {}){}\n",
                sanitize_data_field(&p.subject, MAX_FIELD_CHARS),
                sanitize_data_field(&p.state.path, MAX_FIELD_CHARS),
                sanitize_data_field(&p.state.types.join(","), MAX_FIELD_CHARS),
                sanitize_data_field(&p.observed_at, MAX_FIELD_CHARS),
                scope_tag
            ));
        }
    }

    out.push_str("  Observed Development Runtimes:\n");
    if snapshot.states.runtimes.is_empty() {
        out.push_str("    none recorded\n");
    } else {
        for (i, r) in snapshot.states.runtimes.iter().enumerate() {
            if i >= 10 {
                out.push_str(&format!(
                    "    ... (and {} more)\n",
                    snapshot.states.runtimes.len() - 10
                ));
                break;
            }
            out.push_str(&format!(
                "    - {} | version={} | manager={} | active_on_path={} (observed: {})\n",
                sanitize_data_field(&r.subject, MAX_FIELD_CHARS),
                sanitize_data_field(
                    r.state.version.as_deref().unwrap_or("unknown"),
                    MAX_FIELD_CHARS
                ),
                sanitize_data_field(
                    r.state.manager.as_deref().unwrap_or("unknown"),
                    MAX_FIELD_CHARS
                ),
                r.state.active_on_path,
                sanitize_data_field(&r.observed_at, MAX_FIELD_CHARS)
            ));
        }
    }
}
