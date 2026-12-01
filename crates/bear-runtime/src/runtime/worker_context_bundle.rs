use crate::runtime::statememory_ai_context::StateMemoryContextSnapshot;
use crate::runtime::statememory_service::StateMemoryConnectionStatus;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const WORKER_CONTEXT_SCHEMA_VERSION: u16 = 1;
pub const WORKER_CONTEXT_TARGET: &str = "/workspace/.bear-context.json";
pub const MAX_WORKER_CONTEXT_BYTES: usize = 8 * 1024;
pub const MAX_WORKER_TASK_BYTES: usize = 2 * 1024;
const MAX_PROJECT_IDENTITY_BYTES: usize = 256;
const MAX_EVIDENCE_STRING_BYTES: usize = 256;
const MAX_RUNTIME_EVIDENCE: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerContextError {
    InvalidProjectIdentity,
    InvalidSourceRevision,
    InvalidTask,
    InvalidEvidence,
    ContextTooLarge,
    ProjectMismatch,
    RevisionMismatch,
    SerializationFailed,
}

pub const fn worker_context_reason_code(error: WorkerContextError) -> &'static str {
    match error {
        WorkerContextError::InvalidProjectIdentity => "worker_context_project_invalid",
        WorkerContextError::InvalidSourceRevision => "worker_context_revision_invalid",
        WorkerContextError::InvalidTask => "worker_context_task_invalid",
        WorkerContextError::InvalidEvidence => "worker_context_evidence_invalid",
        WorkerContextError::ContextTooLarge => "worker_context_too_large",
        WorkerContextError::ProjectMismatch => "worker_context_project_mismatch",
        WorkerContextError::RevisionMismatch => "worker_context_revision_mismatch",
        WorkerContextError::SerializationFailed => "worker_context_serialization_failed",
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRuntimeEvidence {
    pub name: String,
    pub version: Option<String>,
    pub manager: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerStateMemoryEvidence {
    pub connection: String,
    pub revision: u64,
    pub conflicts: usize,
    pub project_name: Option<String>,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub dirty: Option<bool>,
    pub runtimes: Vec<WorkerRuntimeEvidence>,
}

impl WorkerStateMemoryEvidence {
    pub fn from_snapshot(
        snapshot: &StateMemoryContextSnapshot,
    ) -> Result<Self, WorkerContextError> {
        let connection = match snapshot.connection {
            StateMemoryConnectionStatus::NeverConnected => "never-connected",
            StateMemoryConnectionStatus::Connected => "connected",
            StateMemoryConnectionStatus::Disconnected => "disconnected",
            StateMemoryConnectionStatus::Incompatible => "incompatible",
        }
        .to_string();

        let project_name = snapshot
            .project
            .as_ref()
            .map(|project| project.name.clone());
        let branch = snapshot
            .project
            .as_ref()
            .and_then(|project| project.branch.clone());
        let head = snapshot
            .project
            .as_ref()
            .and_then(|project| project.head.clone());
        let dirty = snapshot.project.as_ref().and_then(|project| project.dirty);

        for value in project_name.iter().chain(branch.iter()).chain(head.iter()) {
            validate_evidence_string(value)?;
        }

        let mut runtimes = Vec::new();
        for runtime in snapshot.runtimes.iter().take(MAX_RUNTIME_EVIDENCE) {
            validate_evidence_string(&runtime.name)?;
            if let Some(version) = runtime.version.as_ref() {
                validate_evidence_string(version)?;
            }
            if let Some(manager) = runtime.manager.as_ref() {
                validate_evidence_string(manager)?;
            }
            runtimes.push(WorkerRuntimeEvidence {
                name: runtime.name.clone(),
                version: runtime.version.clone(),
                manager: runtime.manager.clone(),
            });
        }

        Ok(Self {
            connection,
            revision: snapshot.revision,
            conflicts: snapshot.conflicts,
            project_name,
            branch,
            head,
            dirty,
            runtimes,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerContextBundle {
    pub schema_version: u16,
    pub project_identity: String,
    pub source_revision: String,
    pub task: Option<String>,
    pub statememory: Option<WorkerStateMemoryEvidence>,
}

impl WorkerContextBundle {
    pub fn new(
        project_identity: impl Into<String>,
        source_revision: impl Into<String>,
        task: Option<String>,
        statememory: Option<&StateMemoryContextSnapshot>,
    ) -> Result<Self, WorkerContextError> {
        let project_identity = project_identity.into();
        let source_revision = source_revision.into();
        validate_project_identity(&project_identity)?;
        validate_source_revision(&source_revision)?;
        if let Some(task) = task.as_ref() {
            validate_task(task)?;
        }

        let statememory = statememory
            .map(WorkerStateMemoryEvidence::from_snapshot)
            .transpose()?;

        let bundle = Self {
            schema_version: WORKER_CONTEXT_SCHEMA_VERSION,
            project_identity,
            source_revision,
            task,
            statememory,
        };
        bundle.validate()?;
        bundle.to_json_bytes()?;
        Ok(bundle)
    }

    pub fn validate(&self) -> Result<(), WorkerContextError> {
        if self.schema_version != WORKER_CONTEXT_SCHEMA_VERSION {
            return Err(WorkerContextError::InvalidEvidence);
        }
        validate_project_identity(&self.project_identity)?;
        validate_source_revision(&self.source_revision)?;
        if let Some(task) = self.task.as_ref() {
            validate_task(task)?;
        }
        if let Some(statememory) = self.statememory.as_ref() {
            validate_evidence_string(&statememory.connection)?;
            if let Some(value) = statememory.project_name.as_ref() {
                validate_evidence_string(value)?;
            }
            if let Some(value) = statememory.branch.as_ref() {
                validate_evidence_string(value)?;
            }
            if let Some(value) = statememory.head.as_ref() {
                validate_evidence_string(value)?;
            }
            if statememory.runtimes.len() > MAX_RUNTIME_EVIDENCE {
                return Err(WorkerContextError::InvalidEvidence);
            }
            for runtime in &statememory.runtimes {
                validate_evidence_string(&runtime.name)?;
                if let Some(value) = runtime.version.as_ref() {
                    validate_evidence_string(value)?;
                }
                if let Some(value) = runtime.manager.as_ref() {
                    validate_evidence_string(value)?;
                }
            }
        }
        Ok(())
    }

    pub fn validate_for(
        &self,
        project_identity: &str,
        source_revision: &str,
    ) -> Result<(), WorkerContextError> {
        self.validate()?;
        if self.project_identity != project_identity {
            return Err(WorkerContextError::ProjectMismatch);
        }
        if self.source_revision != source_revision {
            return Err(WorkerContextError::RevisionMismatch);
        }
        Ok(())
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, WorkerContextError> {
        self.validate()?;
        let bytes =
            serde_json::to_vec(self).map_err(|_| WorkerContextError::SerializationFailed)?;
        if bytes.is_empty() || bytes.len() > MAX_WORKER_CONTEXT_BYTES {
            return Err(WorkerContextError::ContextTooLarge);
        }
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<String, WorkerContextError> {
        Ok(to_lower_hex(&Sha256::digest(self.to_json_bytes()?)))
    }
}

fn validate_project_identity(value: &str) -> Result<(), WorkerContextError> {
    if value.is_empty()
        || value.len() > MAX_PROJECT_IDENTITY_BYTES
        || value.as_bytes().contains(&0)
        || value.chars().any(char::is_control)
    {
        return Err(WorkerContextError::InvalidProjectIdentity);
    }
    Ok(())
}

fn validate_source_revision(value: &str) -> Result<(), WorkerContextError> {
    if !matches!(value.len(), 40 | 64) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(WorkerContextError::InvalidSourceRevision);
    }
    Ok(())
}

fn validate_task(value: &str) -> Result<(), WorkerContextError> {
    if value.is_empty()
        || value.len() > MAX_WORKER_TASK_BYTES
        || value.as_bytes().contains(&0)
        || value
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(WorkerContextError::InvalidTask);
    }
    Ok(())
}

fn validate_evidence_string(value: &str) -> Result<(), WorkerContextError> {
    if value.is_empty()
        || value.len() > MAX_EVIDENCE_STRING_BYTES
        || value.as_bytes().contains(&0)
        || value.chars().any(char::is_control)
    {
        return Err(WorkerContextError::InvalidEvidence);
    }
    Ok(())
}

fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}
