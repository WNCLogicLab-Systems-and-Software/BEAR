use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::runtime::error::RuntimeError;
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::RuntimeEvent;
use crate::runtime::health::HealthStatus;
use crate::runtime::service::{RestartPolicy, RuntimeService};

/// Runtime service lifecycle state used by the supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Initializing,
    Starting,
    Running,
    Degraded,
    Stopping,
    Stopped,
    Failed,
    Restarting,
}

impl ServiceState {
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }

    pub fn is_failed(&self) -> bool {
        matches!(self, Self::Failed)
    }
}

/// Managed service record owned by the supervisor.
pub struct ManagedService {
    name: String,
    dependencies: Vec<&'static str>,
    state: ServiceState,
    last_error: Option<String>,
    uptime_seconds: u64,
    restart_policy: RestartPolicy,
}

impl ManagedService {
    pub fn new(service: &dyn RuntimeService) -> Self {
        Self {
            name: service.name().to_string(),
            dependencies: service.dependencies(),
            state: ServiceState::Initializing,
            last_error: None,
            uptime_seconds: 0,
            restart_policy: service.restart_policy(),
        }
    }

    pub fn state(&self) -> ServiceState {
        self.state
    }

    pub fn set_state(&mut self, state: ServiceState) {
        self.state = state;
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn dependencies(&self) -> &[&'static str] {
        &self.dependencies
    }

    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    pub fn set_last_error(&mut self, error: String) {
        self.last_error = Some(error);
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.uptime_seconds
    }

    pub fn restart_policy(&self) -> RestartPolicy {
        self.restart_policy
    }
}

/// Supervisor responsible for registering, ordering, starting, stopping, and restarting runtime services.
pub struct Supervisor {
    services: HashMap<String, ManagedService>,
    event_bus: Arc<EventBus>,
    start_order: Vec<String>,
    health: Mutex<HashMap<String, HealthStatus>>,
}

impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl Supervisor {
    pub fn new() -> Self {
        Self {
            services: HashMap::new(),
            event_bus: Arc::new(EventBus::new()),
            start_order: Vec::new(),
            health: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_event_bus(event_bus: Arc<EventBus>) -> Self {
        Self {
            services: HashMap::new(),
            event_bus,
            start_order: Vec::new(),
            health: Mutex::new(HashMap::new()),
        }
    }

    pub fn register(&mut self, service: &dyn RuntimeService) {
        let name = service.name().to_string();
        self.services
            .insert(name.clone(), ManagedService::new(service));
        self.start_order.clear();
        self.event_bus
            .publish(&RuntimeEvent::ServiceRegistered { name });
    }

    pub fn unregister(&mut self, name: &str) -> bool {
        self.start_order.retain(|service_name| service_name != name);
        self.services.remove(name).is_some()
    }

    pub fn update_state(&mut self, name: &str, state: ServiceState) {
        if let Some(svc) = self.services.get_mut(name) {
            svc.set_state(state);
        }
    }

    pub fn start_all(&mut self) -> Result<(), RuntimeError> {
        self.start_order = self.resolve_start_order()?;

        for name in &self.start_order {
            let svc = self.services.get_mut(name).unwrap();
            svc.set_state(ServiceState::Starting);
            self.event_bus
                .publish(&RuntimeEvent::ServiceStarted { name: name.clone() });

            svc.set_state(ServiceState::Running);
            self.health
                .lock()
                .unwrap()
                .insert(name.clone(), HealthStatus::Healthy);
        }

        Ok(())
    }

    pub fn shutdown_all(&mut self) -> Result<(), RuntimeError> {
        for name in self.start_order.iter().rev() {
            if let Some(svc) = self.services.get_mut(name) {
                svc.set_state(ServiceState::Stopping);
                svc.set_state(ServiceState::Stopped);
                self.event_bus
                    .publish(&RuntimeEvent::ServiceStopped { name: name.clone() });
            }
        }
        Ok(())
    }

    pub fn restart(&mut self, name: &str) -> Result<(), RuntimeError> {
        if let Some(svc) = self.services.get_mut(name) {
            svc.set_state(ServiceState::Restarting);
            svc.set_state(ServiceState::Running);
            Ok(())
        } else {
            Err(RuntimeError::InvalidConfiguration(format!(
                "Service '{}' not found",
                name
            )))
        }
    }

    pub fn service(&self, name: &str) -> Option<&ManagedService> {
        self.services.get(name)
    }

    pub fn services(&self) -> Vec<&ManagedService> {
        let mut entries = self.services.values().collect::<Vec<_>>();
        entries.sort_by(|a, b| a.name().cmp(b.name()));
        entries
    }

    pub fn health_report(&self) -> String {
        let mut report = String::new();
        for name in self.services.keys() {
            let status = self
                .health
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .unwrap_or(HealthStatus::Initializing);
            report.push_str(&format!("{}: {}\n", name, status));
        }
        report
    }

    fn resolve_start_order(&self) -> Result<Vec<String>, RuntimeError> {
        let mut order = Vec::new();
        let mut visiting = Vec::new();
        let mut visited = std::collections::HashSet::new();
        let names = self.services.keys().cloned().collect::<Vec<_>>();

        for name in names {
            self.visit_service(&name, &mut order, &mut visiting, &mut visited)?;
        }

        Ok(order)
    }

    fn visit_service(
        &self,
        name: &str,
        order: &mut Vec<String>,
        visiting: &mut Vec<String>,
        visited: &mut std::collections::HashSet<String>,
    ) -> Result<(), RuntimeError> {
        if visited.contains(name) {
            return Ok(());
        }

        if visiting.iter().any(|item| item == name) {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "Circular dependency detected while resolving '{}'",
                name
            )));
        }

        visiting.push(name.to_string());
        let managed = self.services.get(name).ok_or_else(|| {
            RuntimeError::InvalidConfiguration(format!("Service '{}' not found", name))
        })?;
        let deps = managed.dependencies();
        for dep in deps {
            self.visit_service(dep, order, visiting, visited)?;
        }
        visiting.pop();
        visited.insert(name.to_string());
        order.push(name.to_string());
        Ok(())
    }
}
