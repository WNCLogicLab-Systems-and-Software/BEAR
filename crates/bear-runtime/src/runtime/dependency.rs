use std::collections::{HashMap, HashSet};

use crate::runtime::error::RuntimeError;
use crate::runtime::health::HealthStatus;
use crate::runtime::registry::ServiceRegistry;

/// Dependency System for WorkbenchOS runtime services.
pub struct DependencyResolver;

impl DependencyResolver {
    /// Verify whether all declared dependencies for a service exist and are healthy.
    pub fn check_dependencies(
        service_name: &str,
        declared_deps: &[&'static str],
        registry: &ServiceRegistry,
    ) -> Result<(), RuntimeError> {
        for &dep in declared_deps {
            match registry.get(dep) {
                Some(entry) => {
                    if entry.status == HealthStatus::Failed {
                        return Err(RuntimeError::ResourceUnavailable(format!(
                            "Service '{}' cannot start: dependency '{}' is FAILED",
                            service_name, dep
                        )));
                    }
                }
                None => {
                    return Err(RuntimeError::ResourceUnavailable(format!(
                        "Service '{}' cannot start: missing dependency '{}'",
                        service_name, dep
                    )));
                }
            }
        }
        Ok(())
    }

    /// Compute topological startup ordering based on declared service dependencies.
    /// Returns vector of service indices in safe startup order.
    pub fn resolve_boot_order(registry: &ServiceRegistry) -> Result<Vec<usize>, RuntimeError> {
        let count = registry.len();
        let mut name_to_index = HashMap::new();

        for (idx, entry) in registry.services().iter().enumerate() {
            name_to_index.insert(entry.name.to_lowercase(), idx);
        }

        // Build graph: dependency -> dependent service
        let mut adj = vec![Vec::new(); count];
        let mut in_degree = vec![0; count];

        for (idx, entry) in registry.services().iter().enumerate() {
            for dep_name in entry.service.dependencies() {
                if let Some(&dep_idx) = name_to_index.get(&dep_name.to_lowercase()) {
                    adj[dep_idx].push(idx); // dep_idx must boot before idx
                    in_degree[idx] += 1;
                }
            }
        }

        let mut queue = Vec::new();
        for (i, degree) in in_degree.iter().enumerate().take(count) {
            if *degree == 0 {
                queue.push(i);
            }
        }

        let mut order = Vec::new();
        let mut visited = HashSet::new();

        while let Some(node) = queue.pop() {
            order.push(node);
            visited.insert(node);

            for &neighbor in &adj[node] {
                in_degree[neighbor] -= 1;
                if in_degree[neighbor] == 0 {
                    queue.push(neighbor);
                }
            }
        }

        if order.len() != count {
            return Err(RuntimeError::InvalidConfiguration(
                "Circular dependency detected among registered runtime services".to_string(),
            ));
        }

        Ok(order)
    }
}
