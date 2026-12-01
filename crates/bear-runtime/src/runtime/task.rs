use std::time::{SystemTime, UNIX_EPOCH};

use crate::runtime::resource_request::ResourceAllocation;

/// Task priority level for scheduler queue ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TaskPriority {
    Background = 0,
    Low = 1,
    Normal = 2,
    High = 3,
    Critical = 4,
}

impl std::fmt::Display for TaskPriority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TaskPriority::Background => write!(f, "BACKGROUND"),
            TaskPriority::Low => write!(f, "LOW"),
            TaskPriority::Normal => write!(f, "NORMAL"),
            TaskPriority::High => write!(f, "HIGH"),
            TaskPriority::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Execution status of a runtime task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TaskStatus {
    Created,
    Queued,
    Running,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl std::fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TaskStatus::Created => write!(f, "CREATED"),
            TaskStatus::Queued => write!(f, "QUEUED"),
            TaskStatus::Running => write!(f, "RUNNING"),
            TaskStatus::Paused => write!(f, "PAUSED"),
            TaskStatus::Completed => write!(f, "COMPLETED"),
            TaskStatus::Failed => write!(f, "FAILED"),
            TaskStatus::Cancelled => write!(f, "CANCELLED"),
        }
    }
}

/// Represents a unit of work submitted to the Runtime Scheduler by a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    id: String,
    name: String,
    owner_service: String,
    priority: TaskPriority,
    status: TaskStatus,
    created_at: u64,
    resource_requirements: Vec<ResourceAllocation>,
}

impl Task {
    /// Construct a new Task.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        owner_service: impl Into<String>,
        priority: TaskPriority,
        resource_requirements: Vec<ResourceAllocation>,
    ) -> Self {
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Self {
            id: id.into(),
            name: name.into(),
            owner_service: owner_service.into(),
            priority,
            status: TaskStatus::Created,
            created_at,
            resource_requirements,
        }
    }

    /// Task unique identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Task human-readable name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Service that created/owns the task.
    pub fn owner_service(&self) -> &str {
        &self.owner_service
    }

    /// Priority level of the task.
    pub fn priority(&self) -> TaskPriority {
        self.priority
    }

    /// Current execution status.
    pub fn status(&self) -> TaskStatus {
        self.status
    }

    /// Set current execution status.
    pub fn set_status(&mut self, status: TaskStatus) {
        self.status = status;
    }

    /// Timestamp when task was created.
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Hardware resource requirements required for execution.
    pub fn resource_requirements(&self) -> &[ResourceAllocation] {
        &self.resource_requirements
    }
}

impl std::fmt::Display for Task {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Task[{}]: '{}' (Owner: {}, Priority: {}, Status: {})",
            self.id, self.name, self.owner_service, self.priority, self.status
        )
    }
}
