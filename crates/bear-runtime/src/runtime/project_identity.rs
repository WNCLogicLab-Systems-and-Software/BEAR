use std::path::{Path, PathBuf};

use crate::runtime::error::RuntimeError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRootCandidate {
    pub name: String,
    pub root_path: String,
    pub is_git_repository: bool,
}

pub fn detect_project_root(start: &Path) -> Result<ProjectRootCandidate, RuntimeError> {
    let absolute = absolute_path(start)?;
    let normalized_start = absolute.canonicalize().unwrap_or(absolute);

    let git_root = normalized_start
        .ancestors()
        .find(|candidate| has_valid_git_marker(candidate))
        .map(Path::to_path_buf);

    let is_git_repository = git_root.is_some();
    let root = git_root.unwrap_or(normalized_start);
    let name = root
        .file_name()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .unwrap_or("project")
        .to_string();

    Ok(ProjectRootCandidate {
        name,
        root_path: root.to_string_lossy().into_owned(),
        is_git_repository,
    })
}

fn read_bounded_identity_file(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;

    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut reader = file.take(max_bytes + 1);
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes as usize {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn has_valid_git_marker(candidate: &Path) -> bool {
    let marker = candidate.join(".git");
    let Ok(marker_meta) = std::fs::symlink_metadata(&marker) else {
        return false;
    };
    if marker_meta.file_type().is_symlink() {
        return false;
    }
    if marker_meta.is_dir() {
        return has_valid_git_head(&marker);
    }
    if !marker_meta.is_file() {
        return false;
    }

    let Some(contents) = read_bounded_identity_file(&marker, 4096) else {
        return false;
    };

    let Some(git_dir) = contents
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("gitdir:"))
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return false;
    };

    let git_dir = Path::new(git_dir);
    let git_dir = if git_dir.is_absolute() {
        git_dir.to_path_buf()
    } else {
        candidate.join(git_dir)
    };

    has_valid_git_head(&git_dir)
}

fn has_valid_git_head(git_dir: &Path) -> bool {
    let Some(contents) = read_bounded_identity_file(&git_dir.join("HEAD"), 4096) else {
        return false;
    };

    let head = contents.trim();

    if let Some(reference) = head.strip_prefix("ref:") {
        return !reference.trim().is_empty();
    }

    matches!(head.len(), 40 | 64) && head.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn detect_current_project_root() -> Result<ProjectRootCandidate, RuntimeError> {
    let current =
        std::env::current_dir().map_err(|error| RuntimeError::IOError(error.to_string()))?;
    detect_project_root(&current)
}

fn absolute_path(path: &Path) -> Result<PathBuf, RuntimeError> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }

    let current =
        std::env::current_dir().map_err(|error| RuntimeError::IOError(error.to_string()))?;
    Ok(current.join(path))
}
