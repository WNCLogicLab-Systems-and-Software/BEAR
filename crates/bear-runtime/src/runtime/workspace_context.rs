use serde::{Deserialize, Serialize};

use crate::runtime::error::RuntimeError;

const PROJECT_MAX_CHARS: usize = 120;
const TASK_MAX_CHARS: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkspaceField {
    Project,
    Task,
}

impl WorkspaceField {
    pub fn label(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Task => "task",
        }
    }

    fn max_chars(self) -> usize {
        match self {
            Self::Project => PROJECT_MAX_CHARS,
            Self::Task => TASK_MAX_CHARS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WorkspaceContextState {
    pub active_project: Option<String>,
    pub current_task: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSuggestion {
    pub field: WorkspaceField,
    pub value: String,
}

impl WorkspaceSuggestion {
    pub fn new(field: WorkspaceField, value: impl AsRef<str>) -> Result<Self, RuntimeError> {
        Ok(Self {
            field,
            value: validate_workspace_value(field, value.as_ref())?,
        })
    }
}

pub fn validate_workspace_value(
    field: WorkspaceField,
    value: &str,
) -> Result<String, RuntimeError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "Workspace {} cannot be empty",
            field.label()
        )));
    }

    if trimmed.chars().any(char::is_control) {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "Workspace {} must be a single line without control characters",
            field.label()
        )));
    }

    let length = trimmed.chars().count();
    if length > field.max_chars() {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "Workspace {} must be at most {} characters",
            field.label(),
            field.max_chars()
        )));
    }

    Ok(trimmed.to_string())
}
