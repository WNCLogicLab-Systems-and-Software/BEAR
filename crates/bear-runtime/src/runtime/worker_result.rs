use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const WORKER_RESULT_SCHEMA_VERSION: u16 = 1;
pub const WORKER_RESULT_DIRECTORY: &str = ".bear-result";
pub const WORKER_RESULT_FILENAME: &str = "result.json";
pub const WORKER_RESULT_TARGET: &str = "/workspace/.bear-result/result.json";
pub const MAX_WORKER_RESULT_BYTES: usize = 16 * 1024;
pub const MAX_RESULT_SUMMARY_BYTES: usize = 2 * 1024;
pub const MAX_RESULT_CHANGED_PATHS: usize = 64;
pub const MAX_RESULT_PATH_BYTES: usize = 512;
pub const MAX_RESULT_CHECKS: usize = 32;
pub const MAX_RESULT_CHECK_NAME_BYTES: usize = 128;
pub const MAX_RESULT_CHECK_DETAIL_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerResultError {
    MissingResult,
    OutputRootInvalid,
    ResultPathInvalid,
    ResultTooLarge,
    InvalidUtf8,
    InvalidJson,
    InvalidProposal,
}

pub const fn worker_result_reason_code(error: WorkerResultError) -> &'static str {
    match error {
        WorkerResultError::MissingResult => "worker_result_missing",
        WorkerResultError::OutputRootInvalid => "worker_result_root_invalid",
        WorkerResultError::ResultPathInvalid => "worker_result_path_invalid",
        WorkerResultError::ResultTooLarge => "worker_result_too_large",
        WorkerResultError::InvalidUtf8 => "worker_result_invalid_utf8",
        WorkerResultError::InvalidJson => "worker_result_invalid_json",
        WorkerResultError::InvalidProposal => "worker_result_invalid_proposal",
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerResultOutcome {
    Completed,
    Blocked,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerCheckStatus {
    Passed,
    Failed,
    Skipped,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerResultCheck {
    pub name: String,
    pub status: WorkerCheckStatus,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerResultProposal {
    pub schema_version: u16,
    pub outcome: WorkerResultOutcome,
    pub summary: String,
    pub changed_paths: Vec<String>,
    pub checks: Vec<WorkerResultCheck>,
}

impl WorkerResultProposal {
    pub fn validate(&self) -> Result<(), WorkerResultError> {
        if self.schema_version != WORKER_RESULT_SCHEMA_VERSION {
            return Err(WorkerResultError::InvalidProposal);
        }
        validate_text(&self.summary, MAX_RESULT_SUMMARY_BYTES, false)?;

        if self.changed_paths.len() > MAX_RESULT_CHANGED_PATHS {
            return Err(WorkerResultError::InvalidProposal);
        }
        for path in &self.changed_paths {
            validate_changed_path(path)?;
        }

        if self.checks.len() > MAX_RESULT_CHECKS {
            return Err(WorkerResultError::InvalidProposal);
        }
        for check in &self.checks {
            validate_text(&check.name, MAX_RESULT_CHECK_NAME_BYTES, false)?;
            if let Some(detail) = check.detail.as_ref() {
                validate_text(detail, MAX_RESULT_CHECK_DETAIL_BYTES, true)?;
            }
        }

        Ok(())
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, WorkerResultError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| WorkerResultError::InvalidJson)?;
        if bytes.is_empty() || bytes.len() > MAX_WORKER_RESULT_BYTES {
            return Err(WorkerResultError::ResultTooLarge);
        }
        Ok(bytes)
    }
}

pub fn decode_worker_result(bytes: &[u8]) -> Result<WorkerResultProposal, WorkerResultError> {
    if bytes.is_empty() {
        return Err(WorkerResultError::InvalidJson);
    }
    if bytes.len() > MAX_WORKER_RESULT_BYTES {
        return Err(WorkerResultError::ResultTooLarge);
    }
    std::str::from_utf8(bytes).map_err(|_| WorkerResultError::InvalidUtf8)?;
    let proposal: WorkerResultProposal =
        serde_json::from_slice(bytes).map_err(|_| WorkerResultError::InvalidJson)?;
    proposal.validate()?;
    Ok(proposal)
}

pub fn read_worker_result(
    workspace_root: &Path,
) -> Result<WorkerResultProposal, WorkerResultError> {
    let workspace_metadata =
        fs::symlink_metadata(workspace_root).map_err(|_| WorkerResultError::OutputRootInvalid)?;
    if workspace_metadata.file_type().is_symlink() || !workspace_metadata.is_dir() {
        return Err(WorkerResultError::OutputRootInvalid);
    }
    let canonical_workspace =
        fs::canonicalize(workspace_root).map_err(|_| WorkerResultError::OutputRootInvalid)?;

    let output_root = workspace_root.join(WORKER_RESULT_DIRECTORY);
    let output_metadata =
        fs::symlink_metadata(&output_root).map_err(|_| WorkerResultError::OutputRootInvalid)?;
    if output_metadata.file_type().is_symlink() || !output_metadata.is_dir() {
        return Err(WorkerResultError::OutputRootInvalid);
    }
    let canonical_output =
        fs::canonicalize(&output_root).map_err(|_| WorkerResultError::OutputRootInvalid)?;
    if canonical_output.parent() != Some(canonical_workspace.as_path()) {
        return Err(WorkerResultError::OutputRootInvalid);
    }

    let result_path = output_root.join(WORKER_RESULT_FILENAME);
    let result_metadata = match fs::symlink_metadata(&result_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(WorkerResultError::MissingResult);
        }
        Err(_) => return Err(WorkerResultError::ResultPathInvalid),
    };
    if result_metadata.file_type().is_symlink() || !result_metadata.is_file() {
        return Err(WorkerResultError::ResultPathInvalid);
    }
    if result_metadata.len() > MAX_WORKER_RESULT_BYTES as u64 {
        return Err(WorkerResultError::ResultTooLarge);
    }

    let canonical_result =
        fs::canonicalize(&result_path).map_err(|_| WorkerResultError::ResultPathInvalid)?;
    if canonical_result.parent() != Some(canonical_output.as_path()) {
        return Err(WorkerResultError::ResultPathInvalid);
    }

    let bytes = fs::read(canonical_result).map_err(|_| WorkerResultError::ResultPathInvalid)?;
    decode_worker_result(&bytes)
}

fn validate_changed_path(value: &str) -> Result<(), WorkerResultError> {
    validate_text(value, MAX_RESULT_PATH_BYTES, false)?;
    let path = Path::new(value);
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir
                    | Component::CurDir
                    | Component::RootDir
                    | Component::Prefix(_)
            )
        })
    {
        return Err(WorkerResultError::InvalidProposal);
    }

    let first = path
        .components()
        .next()
        .and_then(|component| match component {
            Component::Normal(value) => value.to_str(),
            _ => None,
        });
    if matches!(
        first,
        Some(".git" | ".bear-runtime" | ".bear-result" | ".bear-context.json")
    ) {
        return Err(WorkerResultError::InvalidProposal);
    }

    Ok(())
}

fn validate_text(
    value: &str,
    max_bytes: usize,
    allow_line_whitespace: bool,
) -> Result<(), WorkerResultError> {
    if value.is_empty() || value.len() > max_bytes || value.as_bytes().contains(&0) {
        return Err(WorkerResultError::InvalidProposal);
    }
    if value.chars().any(|character| {
        character.is_control()
            && !(allow_line_whitespace && matches!(character, '\n' | '\r' | '\t'))
    }) {
        return Err(WorkerResultError::InvalidProposal);
    }
    Ok(())
}

pub fn worker_result_path(workspace_root: &Path) -> PathBuf {
    workspace_root
        .join(WORKER_RESULT_DIRECTORY)
        .join(WORKER_RESULT_FILENAME)
}
