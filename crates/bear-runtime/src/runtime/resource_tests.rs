#[cfg(test)]
mod tests {
    use crate::runtime::error::RuntimeError;
    use crate::runtime::health::HealthStatus;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::resource_budget::ResourceCapacities;
    use crate::runtime::resource_manager::ResourceManager;
    use crate::runtime::resource_request::{ResourceAllocation, ResourceRequest};
    use crate::runtime::resources::ResourceType;
    use crate::runtime::service::RuntimeService;

    const GIB: u64 = 1024 * 1024 * 1024;

    struct ResourceHeavyService {
        name: &'static str,
        resources: Vec<ResourceAllocation>,
        health: HealthStatus,
        should_fail_init: bool,
    }

    impl ResourceHeavyService {
        fn new(name: &'static str, resources: Vec<ResourceAllocation>) -> Self {
            Self {
                name,
                resources,
                health: HealthStatus::Initializing,
                should_fail_init: false,
            }
        }

        fn failing(name: &'static str, resources: Vec<ResourceAllocation>) -> Self {
            Self {
                name,
                resources,
                health: HealthStatus::Initializing,
                should_fail_init: true,
            }
        }
    }

    impl RuntimeService for ResourceHeavyService {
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
                    "{} failed during init",
                    self.name
                )))
            } else {
                self.health = HealthStatus::Healthy;
                Ok(())
            }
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

        fn resources_required(&self) -> Vec<ResourceAllocation> {
            self.resources.clone()
        }
    }

    #[test]
    fn production_default_has_zero_capability_derived_authority() {
        let manager = ResourceManager::new();

        for resource in [
            ResourceType::CPU,
            ResourceType::Memory,
            ResourceType::GPU,
            ResourceType::Storage,
            ResourceType::Network,
            ResourceType::ModelMemory,
        ] {
            assert_eq!(manager.get_state(resource).unwrap().total_capacity(), 0);
        }
    }

    #[test]
    fn resource_registration_test() {
        let mut manager = ResourceManager::new();
        manager.register_resource(ResourceType::GPU, 8192);

        let state = manager.get_state(ResourceType::GPU).unwrap();
        assert_eq!(state.total_capacity(), 8192);
        assert_eq!(state.available_amount(), 8192);
        assert_eq!(state.allocated_amount(), 0);
    }

    #[test]
    fn resource_allocation_test() {
        let mut manager = ResourceManager::new();
        manager.register_resource(ResourceType::GPU, 8192);

        let request = ResourceRequest::new(
            "AIService",
            vec![ResourceAllocation::new(ResourceType::GPU, 4096)],
        );

        assert!(manager.allocate(&request).is_ok());

        let state = manager.get_state(ResourceType::GPU).unwrap();
        assert_eq!(state.allocated_amount(), 4096);
        assert_eq!(state.available_amount(), 4096);
    }

    #[test]
    fn resource_release_test() {
        let mut manager = ResourceManager::new();
        manager.register_resource(ResourceType::Memory, 16384);

        let request = ResourceRequest::new(
            "MemoryService",
            vec![ResourceAllocation::new(ResourceType::Memory, 4096)],
        );

        manager.allocate(&request).unwrap();
        assert_eq!(
            manager
                .get_state(ResourceType::Memory)
                .unwrap()
                .allocated_amount(),
            4096
        );

        manager.release("MemoryService");
        assert_eq!(
            manager
                .get_state(ResourceType::Memory)
                .unwrap()
                .allocated_amount(),
            0
        );
    }

    #[test]
    fn resource_overallocation_test() {
        let mut manager = ResourceManager::new();
        manager.register_resource(ResourceType::GPU, 4096);

        let request = ResourceRequest::new(
            "ExcessiveAIService",
            vec![ResourceAllocation::new(ResourceType::GPU, 8192)],
        );

        let result = manager.allocate(&request);
        assert!(result.is_err());
        assert_eq!(
            manager
                .get_state(ResourceType::GPU)
                .unwrap()
                .allocated_amount(),
            0
        );
    }

    #[test]
    fn approved_capacity_replacement_converts_bytes_to_mib() {
        let mut manager = ResourceManager::new();
        let capacities = ResourceCapacities {
            cpu_units: Some(6),
            memory_bytes: Some(8 * GIB),
            gpu_memory_bytes: Some(4 * GIB),
            storage_bytes: Some(50 * GIB),
            network_mbps: Some(750),
        };

        manager.replace_capacities_atomically(&capacities).unwrap();

        assert_eq!(
            manager
                .get_state(ResourceType::CPU)
                .unwrap()
                .total_capacity(),
            6
        );
        assert_eq!(
            manager
                .get_state(ResourceType::Memory)
                .unwrap()
                .total_capacity(),
            8 * 1024
        );
        assert_eq!(
            manager
                .get_state(ResourceType::GPU)
                .unwrap()
                .total_capacity(),
            4 * 1024
        );
        assert_eq!(
            manager
                .get_state(ResourceType::ModelMemory)
                .unwrap()
                .total_capacity(),
            4 * 1024
        );
    }

    #[test]
    fn reduction_below_current_allocation_enters_constrained_state() {
        let mut manager =
            ResourceManager::with_explicit_capacities(&[(ResourceType::Memory, 8192)]);
        manager
            .allocate(&ResourceRequest::new(
                "existing",
                vec![ResourceAllocation::new(ResourceType::Memory, 6144)],
            ))
            .unwrap();

        let update = manager
            .replace_capacities_atomically(&ResourceCapacities {
                memory_bytes: Some(4 * GIB),
                ..ResourceCapacities::default()
            })
            .unwrap();

        assert!(update.constrained_resources.contains(&ResourceType::Memory));
        let state = manager.get_state(ResourceType::Memory).unwrap();
        assert_eq!(state.allocated_amount(), 6144);
        assert_eq!(state.total_capacity(), 4096);
        assert!(state.is_constrained());
        assert!(
            manager
                .allocate(&ResourceRequest::new(
                    "new",
                    vec![ResourceAllocation::new(ResourceType::Memory, 1)],
                ))
                .is_err()
        );

        manager.release("existing");
        assert!(
            !manager
                .get_state(ResourceType::Memory)
                .unwrap()
                .is_constrained()
        );
    }

    #[test]
    fn rejected_capacity_update_preserves_previous_map() {
        let mut manager = ResourceManager::with_explicit_capacities(&[
            (ResourceType::CPU, 4),
            (ResourceType::Memory, 8192),
        ]);
        let before_cpu = manager
            .get_state(ResourceType::CPU)
            .unwrap()
            .total_capacity();
        let before_memory = manager
            .get_state(ResourceType::Memory)
            .unwrap()
            .total_capacity();

        let result = manager.replace_capacities_atomically(&ResourceCapacities {
            cpu_units: Some(i64::MAX as u64 + 1),
            ..ResourceCapacities::default()
        });

        assert!(result.is_err());
        assert_eq!(
            manager
                .get_state(ResourceType::CPU)
                .unwrap()
                .total_capacity(),
            before_cpu
        );
        assert_eq!(
            manager
                .get_state(ResourceType::Memory)
                .unwrap()
                .total_capacity(),
            before_memory
        );
    }

    #[test]
    fn service_resource_boot_test() {
        let mut runtime = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        runtime
            .resource_manager_mut()
            .register_resource(ResourceType::Memory, 8192);

        runtime.register(Box::new(ResourceHeavyService::new(
            "MemorySubsystem",
            vec![ResourceAllocation::new(ResourceType::Memory, 2048)],
        )));

        runtime.start_all();
        assert_eq!(runtime.system_status(), HealthStatus::Healthy);
        assert_eq!(
            runtime
                .resource_manager()
                .get_state(ResourceType::Memory)
                .unwrap()
                .allocated_amount(),
            2048
        );

        runtime.stop_all();
        assert_eq!(
            runtime
                .resource_manager()
                .get_state(ResourceType::Memory)
                .unwrap()
                .allocated_amount(),
            0
        );
    }

    #[test]
    fn resource_failure_degradation_test() {
        let mut runtime = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        runtime
            .resource_manager_mut()
            .register_resource(ResourceType::GPU, 2048);

        runtime.register(Box::new(ResourceHeavyService::new(
            "HeavyAIEngine",
            vec![ResourceAllocation::new(ResourceType::GPU, 8192)],
        )));

        runtime.start_all();

        assert_eq!(runtime.system_status(), HealthStatus::Degraded);
        assert_eq!(
            runtime.registry().get("HeavyAIEngine").unwrap().status,
            HealthStatus::Failed
        );
    }

    #[test]
    fn initialization_failure_releases_allocated_resources() {
        let mut runtime = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        runtime
            .resource_manager_mut()
            .register_resource(ResourceType::Memory, 8192);
        runtime.register(Box::new(ResourceHeavyService::failing(
            "FailingMemorySubsystem",
            vec![ResourceAllocation::new(ResourceType::Memory, 2048)],
        )));

        runtime.start_all();

        assert_eq!(
            runtime
                .resource_manager()
                .get_state(ResourceType::Memory)
                .unwrap()
                .allocated_amount(),
            0
        );
    }
}
