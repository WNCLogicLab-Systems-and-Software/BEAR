use std::any::Any;

use crate::runtime::error::RuntimeError;
use crate::runtime::health::HealthStatus;
use crate::runtime::resource_request::ResourceAllocation;

/// Restart policy used by the service supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    Never,
    OnFailure,
    Always,
}

/// Core Runtime Service trait for WorkbenchOS.
///
/// All system services (Logger, Memory, EventBus, AI, Tools) implement
/// this interface to provide lifecycle management, health check diagnostics,
/// resource requirements, and subsystem naming to the Runtime.
pub trait RuntimeService: 'static {
    /// Return a type-erased view of the service for runtime downcasting.
    fn as_any(&self) -> &(dyn Any + 'static);

    /// Return a mutable type-erased view of the service for runtime downcasting.
    fn as_any_mut(&mut self) -> &mut (dyn Any + 'static);

    /// Initialize the service during system boot/startup.
    fn initialize(&mut self) -> Result<(), RuntimeError>;

    /// Shut down the service gracefully during system shutdown.
    fn shutdown(&mut self) -> Result<(), RuntimeError>;

    /// Get current operational health status of the service.
    fn health(&self) -> HealthStatus;

    /// Get static identifier for the service.
    fn name(&self) -> &'static str;

    /// Declare service dependencies by static name. Default: empty list.
    fn dependencies(&self) -> Vec<&'static str> {
        Vec::new()
    }

    /// Declare hardware/software resource requirements for service boot. Default: empty list.
    fn resources_required(&self) -> Vec<ResourceAllocation> {
        Vec::new()
    }

    /// Restart policy for the service supervisor. Default: Never.
    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::Never
    }
}
