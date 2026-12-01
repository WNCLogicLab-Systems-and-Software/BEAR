#[cfg(test)]
mod tests {
    use crate::runtime::configuration::RuntimeConfiguration;
    use crate::runtime::database::{StateStorage, TestStateStorage};
    use crate::runtime::error::RuntimeError;
    use crate::runtime::events::{EventListener, RuntimeEvent};
    use crate::runtime::health::HealthStatus;
    use crate::runtime::lifecycle::LifecycleState;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::service::RuntimeService;
    use crate::runtime::state::RuntimeState;
    use crate::runtime::supervisor::ServiceState;
    use std::sync::{Arc, Mutex};

    struct TestService {
        name: &'static str,
        deps: Vec<&'static str>,
        health: HealthStatus,
        should_fail_init: bool,
        should_fail_shutdown: bool,
    }

    impl TestService {
        fn new(name: &'static str, deps: Vec<&'static str>) -> Self {
            Self {
                name,
                deps,
                health: HealthStatus::Initializing,
                should_fail_init: false,
                should_fail_shutdown: false,
            }
        }

        fn failing(name: &'static str) -> Self {
            Self {
                name,
                deps: Vec::new(),
                health: HealthStatus::Initializing,
                should_fail_init: true,
                should_fail_shutdown: false,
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
            if self.should_fail_init {
                self.health = HealthStatus::Failed;
                Err(RuntimeError::InitializationFailed(format!(
                    "{} failed to initialize",
                    self.name
                )))
            } else {
                self.health = HealthStatus::Healthy;
                Ok(())
            }
        }

        fn shutdown(&mut self) -> Result<(), RuntimeError> {
            if self.should_fail_shutdown {
                return Err(RuntimeError::IOError(
                    "injected service shutdown failure".into(),
                ));
            }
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
    }

    #[derive(Default)]
    struct MockEventListener {
        events: Arc<Mutex<Vec<RuntimeEvent>>>,
    }

    impl EventListener for MockEventListener {
        fn on_event(&self, event: &RuntimeEvent) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    struct FaultStorage {
        inner: TestStateStorage,
        writes: Arc<Mutex<usize>>,
        fail_write: Option<usize>,
        fail_config: bool,
    }

    impl StateStorage for FaultStorage {
        fn save_state(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
            let mut writes = self.writes.lock().unwrap();
            *writes += 1;
            if self.fail_write == Some(*writes) {
                return Err(RuntimeError::IOError("injected state write failure".into()));
            }
            self.inner.save_state(state)
        }

        fn load_state(&self) -> Result<Option<RuntimeState>, RuntimeError> {
            self.inner.load_state()
        }

        fn save_configuration(&self, config: &RuntimeConfiguration) -> Result<(), RuntimeError> {
            if self.fail_config {
                return Err(RuntimeError::IOError(
                    "injected config write failure".into(),
                ));
            }
            self.inner.save_configuration(config)
        }

        fn load_configuration(&self) -> Result<Option<RuntimeConfiguration>, RuntimeError> {
            self.inner.load_configuration()
        }

        fn clear_state(&self) -> Result<(), RuntimeError> {
            self.inner.clear_state()
        }
    }

    fn fault_runtime(fail_write: Option<usize>, fail_config: bool) -> RuntimeManager {
        RuntimeManager::with_storage(Box::new(FaultStorage {
            inner: TestStateStorage::default(),
            writes: Arc::new(Mutex::new(0)),
            fail_write,
            fail_config,
        }))
    }

    #[test]
    fn ready_checkpoint_failure_rolls_back_services_without_clean_marker() {
        let mut runtime = fault_runtime(Some(2), false);
        runtime.register(Box::new(TestService::new("Logger", vec![])));
        runtime.start_all();
        assert_eq!(runtime.lifecycle_state(), LifecycleState::Failed);
        assert_eq!(runtime.system_status(), HealthStatus::Failed);
        assert_eq!(runtime.capability_manager().registry().len(), 0);
        assert_eq!(
            runtime.registry().get("Logger").unwrap().status,
            HealthStatus::ShuttingDown
        );
        assert!(
            !runtime
                .state_manager()
                .load_state()
                .unwrap()
                .unwrap()
                .clean_shutdown
        );
        runtime.stop_all();
        assert!(
            !runtime
                .state_manager()
                .load_state()
                .unwrap()
                .unwrap()
                .clean_shutdown
        );
    }

    #[test]
    fn shutdown_persistence_failures_do_not_publish_clean_marker() {
        for (fail_write, fail_config) in [(Some(3), false), (None, true)] {
            let mut runtime = fault_runtime(fail_write, fail_config);
            runtime.start_all();
            assert_eq!(runtime.lifecycle_state(), LifecycleState::Running);
            runtime.stop_all();
            assert_eq!(runtime.lifecycle_state(), LifecycleState::Failed);
            assert!(!runtime.state_manager().state().clean_shutdown);
            assert!(
                !runtime
                    .state_manager()
                    .load_state()
                    .unwrap()
                    .unwrap()
                    .clean_shutdown
            );
        }
    }

    #[test]
    fn service_shutdown_failure_preserves_unclean_marker_and_continues_teardown() {
        let mut runtime = fault_runtime(None, false);
        runtime.register(Box::new(TestService::new("Logger", vec![])));
        let mut broken = TestService::new("Broken", vec!["Logger"]);
        broken.should_fail_shutdown = true;
        runtime.register(Box::new(broken));
        runtime.start_all();
        runtime.stop_all();
        assert_eq!(runtime.lifecycle_state(), LifecycleState::Failed);
        assert_eq!(
            runtime.registry().get("Logger").unwrap().status,
            HealthStatus::ShuttingDown
        );
        assert_eq!(
            runtime.registry().get("Broken").unwrap().status,
            HealthStatus::Failed
        );
        assert!(
            !runtime
                .state_manager()
                .load_state()
                .unwrap()
                .unwrap()
                .clean_shutdown
        );
    }

    #[test]
    fn test_service_registration_and_lookup() {
        let mut manager = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        manager.register(Box::new(TestService::new("Logger", vec![])));

        assert!(manager.registry().contains("Logger"));
        assert_eq!(manager.registry().get("Logger").unwrap().name, "Logger");
    }

    #[test]
    fn test_successful_boot_and_shutdown() {
        let mut manager = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        manager.register(Box::new(TestService::new("Logger", vec![])));
        manager.register(Box::new(TestService::new("Memory", vec!["Logger"])));
        manager.register(Box::new(TestService::new("AI", vec!["Memory"])));

        manager.start_all();
        assert_eq!(manager.system_status(), HealthStatus::Healthy);

        // Starting an already running manager must not synthesize a crash.
        manager.start_all();
        assert_eq!(manager.state_manager().consecutive_crashes(), 0);
        assert_eq!(manager.system_status(), HealthStatus::Healthy);

        manager.stop_all();
        assert_eq!(manager.system_status(), HealthStatus::ShuttingDown);
    }

    #[test]
    fn test_failed_service_boot_resilience() {
        let mut manager = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        manager.register(Box::new(TestService::new("Logger", vec![])));
        manager.register(Box::new(TestService::failing("BrokenService")));
        manager.register(Box::new(TestService::new("Memory", vec!["Logger"])));

        manager.start_all();

        // System must not crash, but status is DEGRADED because BrokenService failed
        assert_eq!(manager.system_status(), HealthStatus::Degraded);
        assert_eq!(
            manager.registry().get("BrokenService").unwrap().status,
            HealthStatus::Failed
        );
        assert_eq!(
            manager.registry().get("Logger").unwrap().status,
            HealthStatus::Healthy
        );
    }

    #[test]
    fn test_missing_dependency_blocks_service() {
        let mut manager = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        manager.register(Box::new(TestService::new("AI", vec!["NonExistentService"])));

        manager.start_all();

        assert_eq!(manager.system_status(), HealthStatus::Degraded);
        assert_eq!(
            manager.registry().get("AI").unwrap().status,
            HealthStatus::Failed
        );
    }

    #[test]
    fn test_runtime_events_emission() {
        let mut manager = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        let events = Arc::new(Mutex::new(Vec::new()));
        let listener = MockEventListener {
            events: events.clone(),
        };

        manager.add_event_listener(Box::new(listener));
        manager.register(Box::new(TestService::new("Logger", vec![])));
        manager.start_all();

        let recorded = events.lock().unwrap();
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, RuntimeEvent::ServiceRegistered { name } if name == "Logger"))
        );
        assert!(
            recorded
                .iter()
                .any(|e| matches!(e, RuntimeEvent::ServiceStarted { name } if name == "Logger"))
        );
    }

    #[test]
    fn test_supervisor_state_tracking_for_booted_services() {
        let mut manager = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        manager.register(Box::new(TestService::new("Logger", vec![])));
        manager.start_all();

        let entry = manager.registry().get("Logger").unwrap();
        assert_eq!(entry.status, HealthStatus::Healthy);
        assert_eq!(
            manager.lifecycle_state(),
            crate::runtime::lifecycle::LifecycleState::Running
        );

        let supervisor = manager.supervisor();
        let managed = supervisor.service("Logger").unwrap();
        assert_eq!(managed.state(), ServiceState::Running);
    }
}
