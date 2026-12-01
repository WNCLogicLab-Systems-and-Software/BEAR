use sha2::{Digest, Sha256};
use std::path::PathBuf;

use crate::runtime::project_identity::ProjectRootCandidate;
use crate::runtime::project_memory::{
    ProjectIdentity, ProjectMemoryCandidate, ProjectMemoryChange, ProjectMemoryKind,
    ProjectMemoryMutation, ProjectMemoryProposal,
};
use crate::runtime::workspace_context::{WorkspaceField, WorkspaceSuggestion};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWorkerProposal {
    pub proposal_id: String,
    pub agent_kind: String,
    pub task_prompt: String,
    pub workspace_root: PathBuf,
    pub workspace_revision: String,
    pub executable_path: PathBuf,
    pub executable_digest: String,
    pub selected_model: String,
    pub memory_max_bytes: u64,
    pub cpu_quota_percent: u32,
    pub allowed_operations: Vec<String>,
    pub environment_whitelist: Vec<String>,
    pub working_directory: PathBuf,
    pub requester_uid: String,
    pub requester_instance_uid: String,
    pub runtime_epoch_uid: String,
    pub created_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub proposal_digest: String,
}

impl PendingWorkerProposal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        proposal_id: String,
        agent_kind: String,
        task_prompt: String,
        workspace_root: PathBuf,
        workspace_revision: String,
        executable_path: PathBuf,
        executable_digest: String,
        selected_model: String,
        memory_max_bytes: u64,
        cpu_quota_percent: u32,
        allowed_operations: Vec<String>,
        environment_whitelist: Vec<String>,
        working_directory: PathBuf,
        requester_uid: String,
        requester_instance_uid: String,
        runtime_epoch_uid: String,
        created_at_epoch: u64,
        expires_at_epoch: u64,
    ) -> Self {
        let mut proposal = Self {
            proposal_id,
            agent_kind,
            task_prompt,
            workspace_root,
            workspace_revision,
            executable_path,
            executable_digest,
            selected_model,
            memory_max_bytes,
            cpu_quota_percent,
            allowed_operations,
            environment_whitelist,
            working_directory,
            requester_uid,
            requester_instance_uid,
            runtime_epoch_uid,
            created_at_epoch,
            expires_at_epoch,
            proposal_digest: String::new(),
        };
        proposal.proposal_digest = proposal.compute_digest();
        proposal
    }

    pub fn compute_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.proposal_id.as_bytes());
        hasher.update(b"|");
        hasher.update(self.agent_kind.as_bytes());
        hasher.update(b"|");
        hasher.update(self.task_prompt.as_bytes());
        hasher.update(b"|");
        hasher.update(self.workspace_root.to_string_lossy().as_bytes());
        hasher.update(b"|");
        hasher.update(self.workspace_revision.as_bytes());
        hasher.update(b"|");
        hasher.update(self.executable_path.to_string_lossy().as_bytes());
        hasher.update(b"|");
        hasher.update(self.executable_digest.as_bytes());
        hasher.update(b"|");
        hasher.update(self.selected_model.as_bytes());
        hasher.update(b"|");
        hasher.update(self.memory_max_bytes.to_le_bytes());
        hasher.update(b"|");
        hasher.update(self.cpu_quota_percent.to_le_bytes());
        hasher.update(b"|");
        for op in &self.allowed_operations {
            hasher.update(op.as_bytes());
            hasher.update(b",");
        }
        hasher.update(b"|");
        for env in &self.environment_whitelist {
            hasher.update(env.as_bytes());
            hasher.update(b",");
        }
        hasher.update(b"|");
        hasher.update(self.working_directory.to_string_lossy().as_bytes());
        hasher.update(b"|");
        hasher.update(self.requester_uid.as_bytes());
        hasher.update(b"|");
        hasher.update(self.requester_instance_uid.as_bytes());
        hasher.update(b"|");
        hasher.update(self.runtime_epoch_uid.as_bytes());
        hasher.update(b"|");
        hasher.update(self.created_at_epoch.to_le_bytes());
        hasher.update(b"|");
        hasher.update(self.expires_at_epoch.to_le_bytes());
        format!("{:x}", hasher.finalize())
    }

    pub fn is_valid_digest(&self) -> bool {
        self.proposal_digest == self.compute_digest()
    }

    pub fn is_expired(&self, current_epoch: u64) -> bool {
        current_epoch >= self.expires_at_epoch
    }

    /// Revalidate all execution parameters against live machine and runtime state immediately before launch.
    pub fn validate_execution_parameters(
        &self,
        runtime: &crate::runtime::manager::RuntimeManager,
    ) -> Result<(), crate::runtime::error::RuntimeError> {
        use crate::runtime::error::RuntimeError;
        use crate::runtime::requester_identity::RequesterUid;
        use std::fs;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if !self.is_valid_digest() {
            return Err(RuntimeError::InvalidConfiguration(
                "Worker proposal digest verification failed (tampered or corrupted)".to_string(),
            ));
        }

        if self.is_expired(now) {
            return Err(RuntimeError::InvalidConfiguration(
                "Worker proposal has expired; human authorization window is 5 minutes".to_string(),
            ));
        }

        // 1. Verify runtime epoch has not changed (session restart / cross-session injection)
        let active_epoch = runtime.capsule_manager().runtime_epoch_uid();
        if self.runtime_epoch_uid != active_epoch {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "Worker proposal runtime epoch mismatch: proposal epoch '{}', active epoch '{}' (execution across sessions or restarts is rejected)",
                self.runtime_epoch_uid, active_epoch
            )));
        }

        // 2. Verify authority mode: fail-closed on lockdown
        if runtime.capability_manager().is_lockdown() {
            return Err(RuntimeError::ResourceUnavailable(
                "BEAR runtime is in global authority lockdown; worker execution blocked"
                    .to_string(),
            ));
        }

        // 3. Verify requester authority: fail-closed if quarantined
        let req_uid = RequesterUid::from_raw(&self.requester_uid);
        if runtime
            .capability_manager()
            .is_requester_quarantined(&req_uid)
        {
            return Err(RuntimeError::ResourceUnavailable(format!(
                "Requester '{}' is quarantined; worker execution blocked",
                self.requester_uid
            )));
        }

        // 4. Revalidate executable content on disk against cryptographic digest
        let binary_bytes = fs::read(&self.executable_path).map_err(|e| {
            RuntimeError::ResourceUnavailable(format!(
                "Approved worker executable '{}' is not accessible: {e}",
                self.executable_path.display()
            ))
        })?;
        let mut hasher = Sha256::new();
        hasher.update(&binary_bytes);
        let actual_digest = format!("{:x}", hasher.finalize());
        if actual_digest != self.executable_digest {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "Worker executable binary changed between approval and execution: expected SHA-256 {}, found {}",
                self.executable_digest, actual_digest
            )));
        }

        // 5. Revalidate workspace root and git revision
        if !self.workspace_root.is_dir() {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "Approved workspace root '{}' is no longer a valid directory",
                self.workspace_root.display()
            )));
        }
        let current_revision = match std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&self.workspace_root)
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
        if current_revision != self.workspace_revision {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "Workspace revision changed between approval and execution: expected {}, found {}",
                self.workspace_revision, current_revision
            )));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingProjectRootApproval {
    pub candidate: ProjectRootCandidate,
    pub follow_up_memory: Option<ProjectMemoryProposal>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingApproval {
    WorkspaceSuggestion(WorkspaceSuggestion),
    ProjectRoot(PendingProjectRootApproval),
    ProjectMemory(ProjectMemoryCandidate),
    WorkerTaskProposal(PendingWorkerProposal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    WorkspaceApplied(WorkspaceSuggestion),
    ProjectIdentityApproved(ProjectIdentity),
    ProjectMemoryChanged(ProjectMemoryChange),
    WorkerTaskApproved(PendingWorkerProposal),
}

pub fn render_pending_approval(value: &PendingApproval) -> String {
    match value {
        PendingApproval::WorkspaceSuggestion(suggestion) => format!(
            "Suggested workspace change:\nField: {}\nValue: {}\nApply this change? yes/no",
            workspace_field_title(suggestion.field),
            suggestion.value
        ),
        PendingApproval::ProjectRoot(root) => format!(
            "Project memory location:\nName: {}\nPath: {}\nApprove this project identity? yes/no",
            root.candidate.name, root.candidate.root_path
        ),
        PendingApproval::ProjectMemory(candidate) => match &candidate.mutation {
            ProjectMemoryMutation::Remember { kind, content } => format!(
                "Suggested project memory:\nType: {}\nRemember: {}\nSave this memory? yes/no",
                memory_kind_title(*kind),
                content
            ),
            ProjectMemoryMutation::Supersede {
                memory_id,
                kind,
                content,
            } => format!(
                "Suggested project memory:\nType: {}\nSupersede: {}\nRemember: {}\nSave this memory? yes/no",
                memory_kind_title(*kind),
                memory_id,
                content
            ),
            ProjectMemoryMutation::Forget { memory_id } => format!(
                "Suggested project memory change:\nForget: {}\nArchive this memory? yes/no",
                memory_id
            ),
        },
        PendingApproval::WorkerTaskProposal(proposal) => format!(
            "Worker task proposal [{}]:\n\
             Agent:      {}\n\
             Prompt:     {}\n\
             Workspace:  {} (rev {})\n\
             Executable: {} (sha256:{})\n\
             Requester:  {} ({})\n\
             Epoch:      {}\n\
             Model:      {}\n\
             Memory:     {} MiB\n\
             CPU:        {}%\n\
             Digest:     {}\n\
             Authorize background worker execution? yes/no",
            proposal.proposal_id,
            proposal.agent_kind,
            proposal.task_prompt,
            proposal.workspace_root.display(),
            &proposal.workspace_revision[..8.min(proposal.workspace_revision.len())],
            proposal.executable_path.display(),
            &proposal.executable_digest[..12.min(proposal.executable_digest.len())],
            proposal.requester_uid,
            proposal.requester_instance_uid,
            proposal.runtime_epoch_uid,
            proposal.selected_model,
            proposal.memory_max_bytes / (1024 * 1024),
            proposal.cpu_quota_percent,
            proposal.proposal_digest,
        ),
    }
}

pub fn render_approval_outcome(value: &ApprovalOutcome) -> String {
    match value {
        ApprovalOutcome::WorkspaceApplied(suggestion) => {
            format!("Applied {}: {}", suggestion.field.label(), suggestion.value)
        }
        ApprovalOutcome::ProjectIdentityApproved(identity) => format!(
            "Approved project identity: {} ({})",
            identity.name, identity.id
        ),
        ApprovalOutcome::ProjectMemoryChanged(change) => match change {
            ProjectMemoryChange::Remembered { memory_id, kind } => format!(
                "Saved project memory: {} ({})",
                memory_id,
                memory_kind_title(*kind)
            ),
            ProjectMemoryChange::Superseded {
                previous_memory_id,
                memory_id,
                kind,
            } => format!(
                "Superseded project memory {} with {} ({})",
                previous_memory_id,
                memory_id,
                memory_kind_title(*kind)
            ),
            ProjectMemoryChange::Forgotten { memory_id, kind } => format!(
                "Archived project memory: {} ({})",
                memory_id,
                memory_kind_title(*kind)
            ),
        },
        ApprovalOutcome::WorkerTaskApproved(proposal) => format!(
            "Authorized worker proposal: {} ({})",
            proposal.proposal_id, proposal.proposal_digest
        ),
    }
}

pub fn render_rejected_approval(value: &PendingApproval) -> String {
    match value {
        PendingApproval::WorkspaceSuggestion(suggestion) => format!(
            "Rejected suggested {}: {}",
            suggestion.field.label(),
            suggestion.value
        ),
        PendingApproval::ProjectRoot(root) => {
            format!("Rejected project identity: {}", root.candidate.name)
        }
        PendingApproval::ProjectMemory(candidate) => match &candidate.mutation {
            ProjectMemoryMutation::Remember { kind, content } => format!(
                "Rejected project memory: {} — {}",
                memory_kind_title(*kind),
                content
            ),
            ProjectMemoryMutation::Supersede {
                memory_id,
                kind,
                content,
            } => format!(
                "Rejected project memory supersede: {} with {} — {}",
                memory_id,
                memory_kind_title(*kind),
                content
            ),
            ProjectMemoryMutation::Forget { memory_id } => {
                format!("Rejected project memory archive: {}", memory_id)
            }
        },
        PendingApproval::WorkerTaskProposal(proposal) => {
            format!("Rejected worker task proposal: {}", proposal.proposal_id)
        }
    }
}

fn workspace_field_title(field: WorkspaceField) -> &'static str {
    match field {
        WorkspaceField::Project => "Project",
        WorkspaceField::Task => "Task",
    }
}

fn memory_kind_title(kind: ProjectMemoryKind) -> &'static str {
    match kind {
        ProjectMemoryKind::ArchitectureDecision => "Architecture decision",
        ProjectMemoryKind::CompletedMilestone => "Completed milestone",
        ProjectMemoryKind::Blocker => "Blocker",
        ProjectMemoryKind::NextTask => "Next task",
    }
}
