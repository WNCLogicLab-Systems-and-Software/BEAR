#[cfg(test)]
mod tests {
    use crate::runtime::error::RuntimeError;
    use crate::runtime::health::HealthStatus;
    use crate::runtime::service::{RestartPolicy, RuntimeService};
    use crate::runtime::supervisor::{ServiceState, Supervisor};

    struct TestService {
        name: &'static str,
        deps: Vec<&'static str>,
        health: HealthStatus,
        restart_policy: RestartPolicy,
    }

    impl TestService {
        fn new(name: &'static str, deps: Vec<&'static str>) -> Self {
            Self {
                name,
                deps,
                health: HealthStatus::Initializing,
                restart_policy: RestartPolicy::OnFailure,
            }
        }
    }

    impl RuntimeService for TestService {
        fn as_any(&self) -> &(dyn std::any::Any + 'static) {
            self
        }

        fn as_any_mut(&mut self) -> &mut (dyn std::any::Any + 'static) {
            self
        }

        fn initialize(&mut self) -> Result<(), RuntimeError> {
            self.health = HealthStatus::Healthy;
            Ok(())
        }

        fn shutdown(&mut self) -> Result<(), RuntimeError> {
            self.health = HealthStatus::ShuttingDown;
            Ok(())
        }

        fn health(&self) -> HealthStatus {
            self.health
        }

        fn name(&self) -> &'static str {
            self.name
        }

        fn dependencies(&self) -> Vec<&'static str> {
            self.deps.clone()
        }

        fn restart_policy(&self) -> RestartPolicy {
            self.restart_policy
        }
    }

    #[test]
    fn supervisor_registers_and_looks_up_services() {
        let mut supervisor = Supervisor::new();
        let logger = TestService::new("Logger", vec![]);
        supervisor.register(&logger);

        assert!(supervisor.service("Logger").is_some());
        assert_eq!(supervisor.services().len(), 1);
    }

    #[test]
    fn supervisor_starts_services_in_dependency_order() {
        let mut supervisor = Supervisor::new();
        let logger = TestService::new("Logger", vec![]);
        let memory = TestService::new("Memory", vec!["Logger"]);
        let ai = TestService::new("AI", vec!["Memory"]);
        supervisor.register(&logger);
        supervisor.register(&memory);
        supervisor.register(&ai);

        assert!(supervisor.start_all().is_ok());
        assert!(supervisor.service("AI").unwrap().state().is_running());
    }

    #[test]
    fn supervisor_detects_circular_dependencies() {
        let mut supervisor = Supervisor::new();
        let service_a = TestService::new("A", vec!["B"]);
        let service_b = TestService::new("B", vec!["A"]);
        supervisor.register(&service_a);
        supervisor.register(&service_b);

        let err = supervisor.start_all().unwrap_err();
        assert!(err.to_string().to_lowercase().contains("circular"));
    }

    #[test]
    fn supervisor_rejects_missing_dependencies() {
        let mut supervisor = Supervisor::new();
        let ai = TestService::new("AI", vec!["Memory"]);
        supervisor.register(&ai);

        let err = supervisor.start_all().unwrap_err();
        assert!(err.to_string().contains("Memory"));
    }

    #[test]
    fn supervisor_tracks_runtime_failure_updates() {
        let mut supervisor = Supervisor::new();
        let service = TestService::new("Broken", vec![]);
        supervisor.register(&service);

        supervisor.update_state("Broken", ServiceState::Failed);

        assert!(supervisor.service("Broken").unwrap().state().is_failed());
    }

    #[test]
    fn supervisor_reports_health() {
        let mut supervisor = Supervisor::new();
        let logger = TestService::new("Logger", vec![]);
        supervisor.register(&logger);
        supervisor.start_all().unwrap();

        let report = supervisor.health_report();
        assert!(report.contains("Logger"));
        assert!(report.contains("HEALTHY"));
    }
}
