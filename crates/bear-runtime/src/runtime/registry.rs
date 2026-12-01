use crate::runtime::health::HealthStatus;
use crate::runtime::service::RuntimeService;

/// Descriptor holding a registered service instance and its status.
pub struct ServiceEntry {
    pub name: String,
    pub service: Box<dyn RuntimeService>,
    pub status: HealthStatus,
}

impl ServiceEntry {
    pub fn new(service: Box<dyn RuntimeService>) -> Self {
        let name = service.name().to_string();
        let status = service.health();
        Self {
            name,
            service,
            status,
        }
    }
}

/// Service Registry storing all known subsystem instances.
#[derive(Default)]
pub struct ServiceRegistry {
    services: Vec<ServiceEntry>,
}

impl ServiceRegistry {
    /// Create an empty ServiceRegistry.
    pub fn new() -> Self {
        Self {
            services: Vec::new(),
        }
    }

    /// Register a new service instance.
    pub fn register(&mut self, service: Box<dyn RuntimeService>) {
        let entry = ServiceEntry::new(service);
        self.services.push(entry);
    }

    /// Check if a service is registered by name.
    pub fn contains(&self, name: &str) -> bool {
        self.services
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(name))
    }

    /// Retrieve an immutable reference to a registered service entry by name.
    pub fn get(&self, name: &str) -> Option<&ServiceEntry> {
        self.services
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    /// Retrieve a mutable reference to a registered service entry by name.
    pub fn get_mut(&mut self, name: &str) -> Option<&mut ServiceEntry> {
        self.services
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    /// Access slice of all registered service entries.
    pub fn services(&self) -> &[ServiceEntry] {
        &self.services
    }

    /// Access mutable slice of all registered service entries.
    pub fn services_mut(&mut self) -> &mut [ServiceEntry] {
        &mut self.services
    }

    /// Number of registered services.
    pub fn len(&self) -> usize {
        self.services.len()
    }

    /// Check if registry is empty.
    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
    }
}
