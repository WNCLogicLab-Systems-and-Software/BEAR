use crate::runtime::error::RuntimeError;
use crate::runtime::resources::ResourceType;

/// Single resource allocation specification within a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceAllocation {
    pub resource_type: ResourceType,
    pub amount: u64,
}

impl ResourceAllocation {
    pub fn new(resource_type: ResourceType, amount: u64) -> Self {
        Self {
            resource_type,
            amount,
        }
    }
}

/// Request for hardware/software resources submitted by a RuntimeService.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRequest {
    pub service_name: String,
    pub requested_resources: Vec<ResourceAllocation>,
    pub priority: u32,
}

impl ResourceRequest {
    /// Create a new ResourceRequest with default priority (0).
    pub fn new(
        service_name: impl Into<String>,
        requested_resources: Vec<ResourceAllocation>,
    ) -> Self {
        Self {
            service_name: service_name.into(),
            requested_resources,
            priority: 0,
        }
    }

    /// Set request priority.
    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }

    /// Validate resource request specification.
    pub fn validate(&self) -> Result<(), RuntimeError> {
        if self.service_name.trim().is_empty() {
            return Err(RuntimeError::InvalidConfiguration(
                "ResourceRequest service_name cannot be empty".to_string(),
            ));
        }

        for alloc in &self.requested_resources {
            if alloc.amount == 0 {
                return Err(RuntimeError::InvalidConfiguration(format!(
                    "ResourceRequest for service '{}' specified 0 amount for {}",
                    self.service_name, alloc.resource_type
                )));
            }
        }

        Ok(())
    }
}
