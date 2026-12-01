/// Health status of a Core Runtime Service.
///
/// Subsystems in WorkbenchOS report their health status to the Runtime for
/// system-wide observability, self-healing, and AI diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthStatus {
    /// Service is operating normally.
    Healthy,

    /// Service is functional but operating with reduced capabilities or performance.
    Degraded,

    /// Service has encountered a critical failure and cannot process requests.
    Failed,

    /// Service is currently undergoing initialization sequence.
    Initializing,

    /// Service is gracefully terminating and shutting down.
    ShuttingDown,
}

impl std::fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HealthStatus::Healthy => write!(f, "HEALTHY"),
            HealthStatus::Degraded => write!(f, "DEGRADED"),
            HealthStatus::Failed => write!(f, "FAILED"),
            HealthStatus::Initializing => write!(f, "INITIALIZING"),
            HealthStatus::ShuttingDown => write!(f, "SHUTTING_DOWN"),
        }
    }
}
