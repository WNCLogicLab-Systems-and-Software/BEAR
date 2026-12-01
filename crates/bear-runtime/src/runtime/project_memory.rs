use std::collections::BTreeMap;
use std::fmt::Write;

use serde::{Deserialize, Serialize};

use crate::runtime::error::RuntimeError;

pub const MAX_MEMORY_CONTENT_CHARS: usize = 400;
pub const MAX_ACTIVE_MEMORIES: usize = 64;
pub const MAX_ARCHIVED_MEMORIES: usize = 512;
pub const MAX_CONTEXT_MEMORIES: usize = 12;
pub const MAX_CONTEXT_MEMORY_CHARS: usize = 2_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ProjectMemoryKind {
    ArchitectureDecision,
    CompletedMilestone,
    Blocker,
    NextTask,
}

impl ProjectMemoryKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::ArchitectureDecision => "ARCHITECTURE",
            Self::CompletedMilestone => "MILESTONE",
            Self::Blocker => "BLOCKER",
            Self::NextTask => "NEXT TASK",
        }
    }

    fn context_priority(self) -> u8 {
        match self {
            Self::Blocker => 0,
            Self::NextTask => 1,
            Self::ArchitectureDecision => 2,
            Self::CompletedMilestone => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemorySource {
    ExplicitUserCommand,
    AiSuggestedAndApproved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectIdentity {
    pub id: String,
    pub name: String,
    pub root_path: String,
    pub approved_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMemoryEntry {
    pub id: String,
    pub kind: ProjectMemoryKind,
    pub content: String,
    pub created_at: u64,
    pub source: MemorySource,
    pub supersedes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMemory {
    pub schema_version: u32,
    pub project: ProjectIdentity,
    pub next_memory_sequence: u64,
    pub active: Vec<ProjectMemoryEntry>,
    pub archived: Vec<ProjectMemoryEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMemoryIndex {
    pub schema_version: u32,
    pub next_project_sequence: u64,
    pub projects: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectMemoryMutation {
    Remember {
        kind: ProjectMemoryKind,
        content: String,
    },
    Supersede {
        memory_id: String,
        kind: ProjectMemoryKind,
        content: String,
    },
    Forget {
        memory_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMemoryProposal {
    pub mutation: ProjectMemoryMutation,
    pub source: MemorySource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMemoryCandidate {
    pub project_id: String,
    pub mutation: ProjectMemoryMutation,
    pub source: MemorySource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectMemoryChange {
    Remembered {
        memory_id: String,
        kind: ProjectMemoryKind,
    },
    Superseded {
        previous_memory_id: String,
        memory_id: String,
        kind: ProjectMemoryKind,
    },
    Forgotten {
        memory_id: String,
        kind: ProjectMemoryKind,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMemoryContext {
    pub project_id: String,
    pub project_name: String,
    pub root_path: String,
    pub entries: Vec<ProjectMemoryEntry>,
}

impl ProjectMemory {
    pub fn apply_candidate(
        &self,
        candidate: &ProjectMemoryCandidate,
        created_at: u64,
    ) -> Result<(ProjectMemory, ProjectMemoryChange), RuntimeError> {
        if candidate.project_id != self.project.id {
            return Err(RuntimeError::PermissionDenied(format!(
                "Project memory candidate '{}' is not bound to active project '{}'",
                candidate.project_id, self.project.id
            )));
        }

        match &candidate.mutation {
            ProjectMemoryMutation::Remember { kind, content } => {
                if self.active.len() >= MAX_ACTIVE_MEMORIES {
                    return Err(RuntimeError::ResourceUnavailable(format!(
                        "Project memory already has the maximum of {MAX_ACTIVE_MEMORIES} active entries"
                    )));
                }

                let content = validate_memory_content(content)?;
                self.reject_duplicate(*kind, &content, None)?;

                let mut next = self.clone();
                let memory_id = next.allocate_memory_id();
                next.active.push(ProjectMemoryEntry {
                    id: memory_id.clone(),
                    kind: *kind,
                    content,
                    created_at,
                    source: candidate.source,
                    supersedes: None,
                });

                Ok((
                    next,
                    ProjectMemoryChange::Remembered {
                        memory_id,
                        kind: *kind,
                    },
                ))
            }
            ProjectMemoryMutation::Supersede {
                memory_id,
                kind,
                content,
            } => {
                let content = validate_memory_content(content)?;
                let position = self
                    .active
                    .iter()
                    .position(|entry| entry.id == *memory_id)
                    .ok_or_else(|| {
                        RuntimeError::InvalidConfiguration(format!(
                            "Active project memory '{memory_id}' was not found"
                        ))
                    })?;
                if self.archived.len() >= MAX_ARCHIVED_MEMORIES {
                    return Err(RuntimeError::ResourceUnavailable(format!(
                        "Project memory already has the maximum of {MAX_ARCHIVED_MEMORIES} archived entries"
                    )));
                }
                self.reject_duplicate(*kind, &content, Some(memory_id))?;

                let mut next = self.clone();
                let archived = next.active.remove(position);
                next.archived.push(archived);

                let replacement_id = next.allocate_memory_id();
                next.active.push(ProjectMemoryEntry {
                    id: replacement_id.clone(),
                    kind: *kind,
                    content,
                    created_at,
                    source: candidate.source,
                    supersedes: Some(memory_id.clone()),
                });

                Ok((
                    next,
                    ProjectMemoryChange::Superseded {
                        previous_memory_id: memory_id.clone(),
                        memory_id: replacement_id,
                        kind: *kind,
                    },
                ))
            }
            ProjectMemoryMutation::Forget { memory_id } => {
                let position = self
                    .active
                    .iter()
                    .position(|entry| entry.id == *memory_id)
                    .ok_or_else(|| {
                        RuntimeError::InvalidConfiguration(format!(
                            "Active project memory '{memory_id}' was not found"
                        ))
                    })?;
                if self.archived.len() >= MAX_ARCHIVED_MEMORIES {
                    return Err(RuntimeError::ResourceUnavailable(format!(
                        "Project memory already has the maximum of {MAX_ARCHIVED_MEMORIES} archived entries"
                    )));
                }

                let mut next = self.clone();
                let archived = next.active.remove(position);
                let kind = archived.kind;
                next.archived.push(archived);

                Ok((
                    next,
                    ProjectMemoryChange::Forgotten {
                        memory_id: memory_id.clone(),
                        kind,
                    },
                ))
            }
        }
    }

    pub fn render_active(&self) -> String {
        let entries = self.sorted_entries(&self.active);
        let mut output = String::new();
        output.push_str("PROJECT MEMORY\n");
        let _ = writeln!(output, "Project: {}", self.project.name);
        let _ = writeln!(output, "Root: {}", self.project.root_path);
        let _ = write!(output, "Active memories: {}", entries.len());
        for entry in entries {
            let _ = write!(
                output,
                "\n- [{}] {}: {}",
                entry.kind.label(),
                entry.id,
                entry.content
            );
        }
        output
    }

    pub fn render_archive(&self) -> String {
        let entries = self.sorted_entries(&self.archived);
        let mut output = String::new();
        output.push_str("PROJECT MEMORY ARCHIVE\n");
        let _ = writeln!(output, "Project: {}", self.project.name);
        let _ = writeln!(output, "Root: {}", self.project.root_path);
        let _ = write!(output, "Archived memories: {}", entries.len());
        for entry in entries {
            let _ = write!(
                output,
                "\n- [{}] {}: {}",
                entry.kind.label(),
                entry.id,
                entry.content
            );
        }
        output
    }

    pub fn context_view(&self) -> ProjectMemoryContext {
        let mut entries = Vec::new();
        let mut content_chars = 0usize;

        for entry in self.sorted_entries(&self.active) {
            if entries.len() >= MAX_CONTEXT_MEMORIES {
                break;
            }

            let entry_chars = entry.content.chars().count();
            if content_chars + entry_chars > MAX_CONTEXT_MEMORY_CHARS {
                continue;
            }

            content_chars += entry_chars;
            entries.push(entry.clone());
        }

        ProjectMemoryContext {
            project_id: self.project.id.clone(),
            project_name: self.project.name.clone(),
            root_path: self.project.root_path.clone(),
            entries,
        }
    }

    fn sorted_entries<'a>(&self, entries: &'a [ProjectMemoryEntry]) -> Vec<&'a ProjectMemoryEntry> {
        let mut sorted = entries.iter().collect::<Vec<_>>();
        sorted.sort_by(|left, right| {
            left.kind
                .context_priority()
                .cmp(&right.kind.context_priority())
                .then_with(|| right.created_at.cmp(&left.created_at))
                .then_with(|| right.id.cmp(&left.id))
        });
        sorted
    }

    fn allocate_memory_id(&mut self) -> String {
        let memory_id = format!("memory-{:06}", self.next_memory_sequence);
        self.next_memory_sequence += 1;
        memory_id
    }

    fn reject_duplicate(
        &self,
        kind: ProjectMemoryKind,
        content: &str,
        excluded_memory_id: Option<&str>,
    ) -> Result<(), RuntimeError> {
        let normalized = content.trim().to_lowercase();
        let duplicate = self.active.iter().any(|entry| {
            entry.kind == kind
                && Some(entry.id.as_str()) != excluded_memory_id
                && entry.content.trim().to_lowercase() == normalized
        });

        if duplicate {
            return Err(RuntimeError::InvalidConfiguration(
                "An active project memory with the same kind and content already exists"
                    .to_string(),
            ));
        }

        Ok(())
    }
}

pub fn parse_memory_kind(value: &str) -> Option<ProjectMemoryKind> {
    match value.trim().to_ascii_lowercase().as_str() {
        "architecture" => Some(ProjectMemoryKind::ArchitectureDecision),
        "milestone" => Some(ProjectMemoryKind::CompletedMilestone),
        "blocker" => Some(ProjectMemoryKind::Blocker),
        "next-task" => Some(ProjectMemoryKind::NextTask),
        _ => None,
    }
}

pub fn validate_memory_content(value: &str) -> Result<String, RuntimeError> {
    let trimmed = value.trim();

    if trimmed.is_empty() {
        return Err(RuntimeError::InvalidConfiguration(
            "Project memory content cannot be empty".to_string(),
        ));
    }

    if trimmed.chars().any(char::is_control) {
        return Err(RuntimeError::InvalidConfiguration(
            "Project memory content must be a single line without control characters".to_string(),
        ));
    }

    if trimmed.chars().count() > MAX_MEMORY_CONTENT_CHARS {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "Project memory content must be at most {MAX_MEMORY_CONTENT_CHARS} characters"
        )));
    }

    if looks_like_secret(trimmed) {
        return Err(RuntimeError::PermissionDenied(
            "Project memory content appears to contain a secret".to_string(),
        ));
    }

    Ok(trimmed.to_string())
}

pub fn looks_like_secret(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase();

    if normalized.contains("-----begin private key-----")
        || normalized.contains("-----begin rsa private key-----")
        || normalized.contains("-----begin openssh private key-----")
        || normalized.contains("authorization: bearer ")
    {
        return true;
    }

    const ASSIGNMENT_KEYS: &[&str] = &[
        "password",
        "passwd",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "authorization_token",
        "client_secret",
    ];

    if ASSIGNMENT_KEYS.iter().any(|key| {
        normalized.contains(&format!("{key}=")) || normalized.contains(&format!("{key}:"))
    }) {
        return true;
    }

    normalized
        .split(|character: char| {
            character.is_whitespace()
                || matches!(
                    character,
                    '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
                )
        })
        .any(|token| {
            token.starts_with("sk-")
                || token.starts_with("ghp_")
                || token.starts_with("github_pat_")
                || token.starts_with("glpat-")
                || token.starts_with("xoxb-")
                || token.starts_with("xoxp-")
        })
}
