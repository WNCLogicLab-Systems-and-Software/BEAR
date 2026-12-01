use std::collections::HashMap;

use crate::runtime::capability::Capability;

/// Central registry storing all system capabilities available across WorkbenchOS.
#[derive(Default)]
pub struct CapabilityRegistry {
    capabilities: HashMap<String, Capability>,
}

impl CapabilityRegistry {
    /// Create an empty CapabilityRegistry.
    pub fn new() -> Self {
        Self {
            capabilities: HashMap::new(),
        }
    }

    /// Register a capability in the registry.
    pub fn register(&mut self, capability: Capability) {
        self.capabilities
            .insert(capability.id().to_string(), capability);
    }

    /// Unregister/remove a capability by ID.
    pub fn unregister(&mut self, capability_id: &str) -> Option<Capability> {
        self.capabilities.remove(capability_id)
    }

    /// Query capability reference by ID.
    pub fn get(&self, capability_id: &str) -> Option<&Capability> {
        self.capabilities.get(capability_id)
    }

    /// Query mutable capability reference by ID.
    pub fn get_mut(&mut self, capability_id: &str) -> Option<&mut Capability> {
        self.capabilities.get_mut(capability_id)
    }

    /// Check if a capability ID is registered.
    pub fn contains(&self, capability_id: &str) -> bool {
        self.capabilities.contains_key(capability_id)
    }

    /// Get all registered capabilities.
    pub fn list_all(&self) -> Vec<&Capability> {
        self.capabilities.values().collect()
    }

    /// Filter capabilities by owner service name.
    pub fn list_by_owner(&self, owner_service: &str) -> Vec<&Capability> {
        self.capabilities
            .values()
            .filter(|c| c.owner_service().eq_ignore_ascii_case(owner_service))
            .collect()
    }

    /// Count of registered capabilities.
    pub fn len(&self) -> usize {
        self.capabilities.len()
    }

    /// Check if registry is empty.
    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }
}
