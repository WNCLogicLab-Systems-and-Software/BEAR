use crate::runtime::error::RuntimeError;

/// Hardware and software resource types managed by WorkbenchOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResourceType {
    /// Processing cores/capacity (count or millicores)
    CPU,
    /// System RAM (MiB)
    Memory,
    /// GPU VRAM / processing compute (MiB)
    GPU,
    /// Storage disk capacity (MiB)
    Storage,
    /// Network bandwidth / socket capacity (Mbps)
    Network,
    /// AI Model weight memory pool (MiB)
    ModelMemory,
}

impl std::fmt::Display for ResourceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResourceType::CPU => write!(f, "CPU"),
            ResourceType::Memory => write!(f, "Memory"),
            ResourceType::GPU => write!(f, "GPU"),
            ResourceType::Storage => write!(f, "Storage"),
            ResourceType::Network => write!(f, "Network"),
            ResourceType::ModelMemory => write!(f, "ModelMemory"),
        }
    }
}

/// State tracking total capacity, allocated amount, and available amount.
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceState {
    resource_type: ResourceType,
    total_capacity: u64,
    allocated_amount: u64,
}

impl ResourceState {
    /// Create a new unallocated resource-state descriptor.
    pub fn new(resource_type: ResourceType, total_capacity: u64) -> Self {
        Self {
            resource_type,
            total_capacity,
            allocated_amount: 0,
        }
    }

    /// Rebuild a resource state while preserving already committed usage.
    ///
    /// `allocated_amount` may exceed `total_capacity` after a safe capacity
    /// reduction. In that constrained state no new allocation is possible,
    /// while releases continue to reduce usage normally.
    pub(crate) fn with_allocation(
        resource_type: ResourceType,
        total_capacity: u64,
        allocated_amount: u64,
    ) -> Self {
        Self {
            resource_type,
            total_capacity,
            allocated_amount,
        }
    }

    /// Resource type identifier.
    pub fn resource_type(&self) -> ResourceType {
        self.resource_type
    }

    /// Total approved capacity.
    pub fn total_capacity(&self) -> u64 {
        self.total_capacity
    }

    /// Total allocated amount across all active services.
    pub fn allocated_amount(&self) -> u64 {
        self.allocated_amount
    }

    /// Available unallocated amount.
    pub fn available_amount(&self) -> u64 {
        self.total_capacity.saturating_sub(self.allocated_amount)
    }

    /// Whether committed usage currently exceeds the approved capacity.
    pub fn is_constrained(&self) -> bool {
        self.allocated_amount > self.total_capacity
    }

    /// Utilization percentage (0.0 and above).
    pub fn utilization_percentage(&self) -> f64 {
        if self.total_capacity == 0 {
            if self.allocated_amount == 0 {
                0.0
            } else {
                100.0
            }
        } else {
            (self.allocated_amount as f64 / self.total_capacity as f64) * 100.0
        }
    }

    /// Attempt to allocate amount from available capacity.
    pub fn allocate(&mut self, amount: u64) -> Result<(), RuntimeError> {
        if amount > self.available_amount() {
            return Err(RuntimeError::ResourceUnavailable(format!(
                "Insufficient {} capacity: requested {} units, available {} units (total {})",
                self.resource_type,
                amount,
                self.available_amount(),
                self.total_capacity
            )));
        }
        self.allocated_amount = self.allocated_amount.checked_add(amount).ok_or_else(|| {
            RuntimeError::InvalidConfiguration(format!(
                "{} allocation accounting overflowed",
                self.resource_type
            ))
        })?;
        Ok(())
    }

    /// Release allocated amount back to available pool.
    pub fn release(&mut self, amount: u64) {
        self.allocated_amount = self.allocated_amount.saturating_sub(amount);
    }
}

impl std::fmt::Display for ResourceState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let unit = match self.resource_type {
            ResourceType::CPU => "units",
            ResourceType::Network => "Mbps",
            _ => "MiB",
        };
        write!(
            f,
            "{}: {} / {} {} ({:.1}% allocated, {} {} free{})",
            self.resource_type,
            self.allocated_amount,
            self.total_capacity,
            unit,
            self.utilization_percentage(),
            self.available_amount(),
            unit,
            if self.is_constrained() {
                ", constrained"
            } else {
                ""
            }
        )
    }
}
