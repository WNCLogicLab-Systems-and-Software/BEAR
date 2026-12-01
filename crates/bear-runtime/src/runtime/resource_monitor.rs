use crate::runtime::resource_manager::ResourceManager;
use crate::runtime::resources::ResourceType;

/// Resource Monitor for reporting utilization metrics and resource pressure warnings.
pub struct ResourceMonitor;

impl ResourceMonitor {
    /// Format clean console report of resource allocations, utilization %, and resource pressure.
    pub fn report(manager: &ResourceManager) -> String {
        let mut report = String::new();
        report.push_str("\nRESOURCE STATUS\n");
        report.push_str("=========================================\n");

        let types = [
            ResourceType::CPU,
            ResourceType::Memory,
            ResourceType::GPU,
            ResourceType::Storage,
            ResourceType::Network,
            ResourceType::ModelMemory,
        ];

        for r_type in types {
            if let Some(state) = manager.get_state(r_type) {
                let pressure_warning = if state.utilization_percentage() > 80.0 {
                    " [HIGH PRESSURE]"
                } else {
                    ""
                };
                report.push_str(&format!("  {}{}\n", state, pressure_warning));
            }
        }
        report.push_str("=========================================\n");
        report
    }

    /// Check if any resource is under high utilization pressure (>80%).
    pub fn is_high_pressure(manager: &ResourceManager) -> bool {
        manager
            .resources()
            .values()
            .any(|state| state.utilization_percentage() > 80.0)
    }
}
