use std::collections::HashMap;

use crate::runtime::error::RuntimeError;
use crate::runtime::resource_budget::ResourceCapacities;
use crate::runtime::resource_request::{ResourceAllocation, ResourceRequest};
use crate::runtime::resources::{ResourceState, ResourceType};

const MIB: u64 = 1024 * 1024;
const ALL_RESOURCE_TYPES: [ResourceType; 6] = [
    ResourceType::CPU,
    ResourceType::Memory,
    ResourceType::GPU,
    ResourceType::Storage,
    ResourceType::Network,
    ResourceType::ModelMemory,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityUpdate {
    pub constrained_resources: Vec<ResourceType>,
}

/// Centralized manager for registering approved capacities and executing atomic allocations.
pub struct ResourceManager {
    resources: HashMap<ResourceType, ResourceState>,
    service_allocations: HashMap<String, Vec<ResourceAllocation>>,
}

impl Default for ResourceManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ResourceManager {
    /// Create the production manager with zero capability-derived authority.
    pub fn new() -> Self {
        Self::empty()
    }

    /// Create a manager with every known resource registered at zero.
    pub fn empty() -> Self {
        let resources = ALL_RESOURCE_TYPES
            .into_iter()
            .map(|resource_type| (resource_type, ResourceState::new(resource_type, 0)))
            .collect();
        Self {
            resources,
            service_allocations: HashMap::new(),
        }
    }

    /// Create an explicit-capacity manager for tests or already-approved fixtures.
    pub fn with_explicit_capacities(capacities: &[(ResourceType, u64)]) -> Self {
        let mut manager = Self::empty();
        for (resource_type, capacity) in capacities {
            manager.register_resource(*resource_type, *capacity);
        }
        manager
    }

    /// Register or overwrite a capacity while preserving committed allocations.
    pub fn register_resource(&mut self, resource_type: ResourceType, capacity: u64) {
        let allocated = self
            .resources
            .get(&resource_type)
            .map(ResourceState::allocated_amount)
            .unwrap_or(0);
        self.resources.insert(
            resource_type,
            ResourceState::with_allocation(resource_type, capacity, allocated),
        );
    }

    /// Replace all capability-derived capacities as one validate-then-swap transaction.
    pub fn replace_capacities_atomically(
        &mut self,
        capacities: &ResourceCapacities,
    ) -> Result<CapacityUpdate, RuntimeError> {
        let approved = capacity_map(capacities)?;
        let mut candidate = HashMap::with_capacity(ALL_RESOURCE_TYPES.len());
        let mut constrained_resources = Vec::new();

        for resource_type in ALL_RESOURCE_TYPES {
            let total_capacity = approved.get(&resource_type).copied().unwrap_or(0);
            let allocated_amount = self
                .resources
                .get(&resource_type)
                .map(ResourceState::allocated_amount)
                .unwrap_or(0);
            let state =
                ResourceState::with_allocation(resource_type, total_capacity, allocated_amount);
            if state.is_constrained() {
                constrained_resources.push(resource_type);
            }
            candidate.insert(resource_type, state);
        }

        self.resources = candidate;
        Ok(CapacityUpdate {
            constrained_resources,
        })
    }

    /// Return the currently active machine capacities in canonical external units.
    ///
    /// Model memory is derived from memory and GPU authority and is therefore not
    /// represented as an independently restorable value.
    pub fn capacity_snapshot(&self) -> Result<ResourceCapacities, RuntimeError> {
        Ok(ResourceCapacities {
            cpu_units: self
                .resources
                .get(&ResourceType::CPU)
                .map(ResourceState::total_capacity),
            memory_bytes: state_mib_as_bytes(self.resources.get(&ResourceType::Memory))?,
            gpu_memory_bytes: state_mib_as_bytes(self.resources.get(&ResourceType::GPU))?,
            storage_bytes: state_mib_as_bytes(self.resources.get(&ResourceType::Storage))?,
            network_mbps: self
                .resources
                .get(&ResourceType::Network)
                .map(ResourceState::total_capacity),
        })
    }

    /// Atomically allocate resources for a given request.
    pub fn allocate(&mut self, request: &ResourceRequest) -> Result<(), RuntimeError> {
        request.validate()?;

        for allocation in &request.requested_resources {
            match self.resources.get(&allocation.resource_type) {
                Some(state) if allocation.amount <= state.available_amount() => {}
                Some(state) => {
                    return Err(RuntimeError::ResourceUnavailable(format!(
                        "Resource allocation failed for service '{}': requested {} units of {}, but only {} available (total {})",
                        request.service_name,
                        allocation.amount,
                        allocation.resource_type,
                        state.available_amount(),
                        state.total_capacity()
                    )));
                }
                None => {
                    return Err(RuntimeError::ResourceUnavailable(format!(
                        "Resource allocation failed for service '{}': unregistered resource type {}",
                        request.service_name, allocation.resource_type
                    )));
                }
            }
        }

        let previous_resources = self.resources.clone();
        for allocation in &request.requested_resources {
            let Some(state) = self.resources.get_mut(&allocation.resource_type) else {
                self.resources = previous_resources;
                return Err(RuntimeError::ResourceUnavailable(format!(
                    "resource type {} disappeared during allocation",
                    allocation.resource_type
                )));
            };
            if let Err(error) = state.allocate(allocation.amount) {
                self.resources = previous_resources;
                return Err(error);
            }
        }

        self.service_allocations
            .entry(request.service_name.clone())
            .or_default()
            .extend(request.requested_resources.clone());
        Ok(())
    }

    /// Release all resources allocated to a service.
    pub fn release(&mut self, service_name: &str) {
        if let Some(allocations) = self.service_allocations.remove(service_name) {
            for allocation in allocations {
                if let Some(state) = self.resources.get_mut(&allocation.resource_type) {
                    state.release(allocation.amount);
                }
            }
        }
    }

    pub fn get_state(&self, resource_type: ResourceType) -> Option<&ResourceState> {
        self.resources.get(&resource_type)
    }

    pub fn resources(&self) -> &HashMap<ResourceType, ResourceState> {
        &self.resources
    }

    pub fn get_service_allocations(&self, service_name: &str) -> Option<&[ResourceAllocation]> {
        self.service_allocations
            .get(service_name)
            .map(Vec::as_slice)
    }
}

fn capacity_map(
    capacities: &ResourceCapacities,
) -> Result<HashMap<ResourceType, u64>, RuntimeError> {
    let mut result = HashMap::with_capacity(ALL_RESOURCE_TYPES.len());
    result.insert(ResourceType::CPU, capacities.cpu_units.unwrap_or(0));
    result.insert(
        ResourceType::Memory,
        bytes_to_mib(capacities.memory_bytes.unwrap_or(0)),
    );
    result.insert(
        ResourceType::GPU,
        bytes_to_mib(capacities.gpu_memory_bytes.unwrap_or(0)),
    );
    result.insert(
        ResourceType::Storage,
        bytes_to_mib(capacities.storage_bytes.unwrap_or(0)),
    );
    result.insert(ResourceType::Network, capacities.network_mbps.unwrap_or(0));
    result.insert(
        ResourceType::ModelMemory,
        bytes_to_mib(capacities.derived_model_memory_bytes().unwrap_or(0)),
    );

    if result.values().any(|value| *value > i64::MAX as u64) {
        return Err(RuntimeError::InvalidConfiguration(
            "approved resource capacity exceeds the supported runtime range".to_string(),
        ));
    }
    Ok(result)
}

fn state_mib_as_bytes(state: Option<&ResourceState>) -> Result<Option<u64>, RuntimeError> {
    state
        .map(|state| {
            state.total_capacity().checked_mul(MIB).ok_or_else(|| {
                RuntimeError::InvalidConfiguration(
                    "runtime capacity snapshot overflowed canonical byte units".to_string(),
                )
            })
        })
        .transpose()
}

const fn bytes_to_mib(bytes: u64) -> u64 {
    bytes / MIB
}
