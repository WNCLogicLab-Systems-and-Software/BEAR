use std::collections::HashMap;

use crate::runtime::health::HealthStatus;
use crate::runtime::resources::ResourceType;

/// State record for an individual service across boots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceStateRecord {
    pub service_name: String,
    pub health_status: HealthStatus,
    pub last_start_time: u64,
    pub failure_count: u32,
}

/// Historical resource utilization metrics.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceHistory {
    pub resource_type: ResourceType,
    pub peak_usage: u64,
    pub average_usage: u64,
}

/// Historical scheduler execution metrics.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TaskHistory {
    pub total_completed: u64,
    pub total_failed: u64,
    pub last_failed_task: Option<String>,
}

/// Historical capability authorization metrics.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapabilityHistory {
    pub grants_issued: u64,
    pub denied_requests: u64,
    pub revoked_grants: u64,
}

/// Operating mode for system crash recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryMode {
    Normal,
    Recovering,
    SafeMode,
    Failed,
}

impl std::fmt::Display for RecoveryMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecoveryMode::Normal => write!(f, "NORMAL"),
            RecoveryMode::Recovering => write!(f, "RECOVERING"),
            RecoveryMode::SafeMode => write!(f, "SAFE_MODE"),
            RecoveryMode::Failed => write!(f, "FAILED"),
        }
    }
}

/// Persistent runtime state model for WorkbenchOS.
#[derive(Debug, Clone, PartialEq)]
pub struct RuntimeState {
    pub system_status: HealthStatus,
    pub last_boot_time: u64,
    pub last_shutdown_time: u64,
    pub uptime: u64,
    pub shutdown_reason: String,
    pub recovery_mode: RecoveryMode,
    pub clean_shutdown: bool,
    pub consecutive_crashes: u32,
    pub service_states: HashMap<String, ServiceStateRecord>,
    pub resource_history: HashMap<ResourceType, ResourceHistory>,
    pub task_history: TaskHistory,
    pub capability_history: CapabilityHistory,
}

impl Default for RuntimeState {
    fn default() -> Self {
        Self {
            system_status: HealthStatus::Initializing,
            last_boot_time: 0,
            last_shutdown_time: 0,
            uptime: 0,
            shutdown_reason: "Initial Boot".to_string(),
            recovery_mode: RecoveryMode::Normal,
            clean_shutdown: true,
            consecutive_crashes: 0,
            service_states: HashMap::new(),
            resource_history: HashMap::new(),
            task_history: TaskHistory::default(),
            capability_history: CapabilityHistory::default(),
        }
    }
}

impl std::fmt::Display for RuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RuntimeState(Status: {}, Recovery: {}, CleanShutdown: {}, Services: {}, TasksCompleted: {})",
            self.system_status,
            self.recovery_mode,
            self.clean_shutdown,
            self.service_states.len(),
            self.task_history.total_completed
        )
    }
}
