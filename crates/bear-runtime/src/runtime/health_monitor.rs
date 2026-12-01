use std::time::Duration;

use crate::runtime::health::HealthStatus;
use crate::runtime::registry::ServiceRegistry;

/// Health Monitor for collecting health metrics across services and computing system status.
pub struct HealthMonitor {
    interval: Duration,
}

impl Default for HealthMonitor {
    fn default() -> Self {
        Self::new(Duration::from_secs(5))
    }
}

impl HealthMonitor {
    /// Create a HealthMonitor with given polling interval.
    pub fn new(interval: Duration) -> Self {
        Self { interval }
    }

    /// Return configured health monitor check interval.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Poll all registered services in registry and compute global system health status.
    pub fn compute_system_health(&self, registry: &ServiceRegistry) -> HealthStatus {
        if registry.is_empty() {
            return HealthStatus::Healthy;
        }

        let mut has_degraded = false;
        let mut has_failed = false;
        let mut has_initializing = false;

        for entry in registry.services() {
            let current_health = entry.status;
            match current_health {
                HealthStatus::Failed => has_failed = true,
                HealthStatus::Degraded => has_degraded = true,
                HealthStatus::Initializing => has_initializing = true,
                HealthStatus::ShuttingDown => has_degraded = true,
                HealthStatus::Healthy => {}
            }
        }

        if has_failed || has_degraded {
            HealthStatus::Degraded
        } else if has_initializing {
            HealthStatus::Initializing
        } else {
            HealthStatus::Healthy
        }
    }
}
