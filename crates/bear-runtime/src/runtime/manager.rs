use crate::ai::request::AIRequest;
use crate::ai::response::AIResponse;
use crate::ai::service::AIService;
use crate::runtime::capability::Capability;
use crate::runtime::capability_manager::CapabilityManager;
use crate::runtime::capsule_manager::CapsuleManager;
use crate::runtime::clock::{Clock, SystemMonotonicClock};
use crate::runtime::configuration::RuntimeConfiguration;
use crate::runtime::database::{FileStateStorage, StateStorage};
use crate::runtime::dependency::DependencyResolver;
use crate::runtime::error::RuntimeError;
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::{EventListener, RuntimeEvent};
use crate::runtime::health::HealthStatus;
use crate::runtime::health_monitor::HealthMonitor;
use crate::runtime::lifecycle::{LifecycleManager, LifecycleState};
use crate::runtime::permission::{Permission, PermissionSet};
use crate::runtime::persistence_surface::PersistenceSurfaceClassifier;
use crate::runtime::plan::Plan;
use crate::runtime::registry::ServiceRegistry;
use crate::runtime::resource_manager::ResourceManager;
use crate::runtime::resource_request::{ResourceAllocation, ResourceRequest};
use crate::runtime::resources::ResourceType;
use crate::runtime::scheduler::Scheduler;
use crate::runtime::service::RuntimeService;
use crate::runtime::state::RecoveryMode;
use crate::runtime::state_manager::StateManager;
use crate::runtime::storage_root::default_state_storage_root;
use crate::runtime::supervisor::{ServiceState, Supervisor};

/// Core Runtime Manager acting as the OS service supervisor.
///
/// Owns all subsystem managers and orchestrates the full boot,
/// runtime, and shutdown lifecycle for WorkbenchOS.
pub struct RuntimeManager {
    registry: ServiceRegistry,
    lifecycle: LifecycleManager,
    health_monitor: HealthMonitor,
    resource_manager: ResourceManager,
    scheduler: Scheduler,
    capability_manager: CapabilityManager,
    capsule_manager: CapsuleManager,
    state_manager: StateManager,
    event_bus: std::sync::Arc<EventBus>,
    supervisor: Supervisor,
    pub(super) active_plan: Option<Plan>,
    pub(super) next_plan_id: u64,
    system_status: HealthStatus,
    startup_blocked: bool,
    ownership_denied: bool,
}

impl Default for RuntimeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeManager {
    /// Create a default runtime; production construction fails closed on ownership denial.
    pub fn new() -> Self {
        let state_root = default_state_storage_root();
        #[cfg(test)]
        {
            Self::with_storage(Box::new(FileStateStorage::new(&state_root)))
        }
        #[cfg(not(test))]
        {
            match Self::try_new_owned(&state_root) {
                Ok((runtime, _)) => runtime,
                Err(error) => {
                    eprintln!("Runtime construction blocked: {error}");
                    let mut runtime = Self::from_parts(
                        Box::new(FileStateStorage::new(&state_root)),
                        CapabilityManager::new(),
                    );
                    runtime.ownership_denied = true;
                    runtime.block_startup();
                    runtime
                }
            }
        }
    }

    /// Acquire ownership before reading signing material or constructing persistent services.
    /// The returned path is valid only while the runtime retains its storage descriptor.
    pub(crate) fn try_new_owned(
        state_root: &std::path::Path,
    ) -> Result<(Self, std::path::PathBuf), RuntimeError> {
        let mut storage = FileStateStorage::new(state_root);
        storage.acquire_runtime_ownership()?;
        let owned_root = storage.record_root()?;
        let clock: std::sync::Arc<dyn Clock> = std::sync::Arc::new(SystemMonotonicClock::new());
        let capability_manager = CapabilityManager::with_trust_root_path(
            clock,
            PersistenceSurfaceClassifier::new(
                std::env::var_os("HOME")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| std::path::PathBuf::from("/")),
            ),
            owned_root.join("bear-trust-root.bin"),
        );
        Ok((
            Self::from_parts(Box::new(storage), capability_manager),
            owned_root,
        ))
    }

    pub fn bootstrap_trust_root(
        state_root: &std::path::Path,
    ) -> Result<(), crate::runtime::crypto_identity::CryptoIdentityError> {
        use crate::runtime::crypto_identity::CryptoIdentityError;

        let mut storage = FileStateStorage::new(state_root);
        storage
            .acquire_runtime_ownership()
            .map_err(|_| CryptoIdentityError::ProviderFailure)?;
        let owned_root = storage
            .record_root()
            .map_err(|_| CryptoIdentityError::ProviderFailure)?;
        CapabilityManager::bootstrap_trust_root(owned_root.join("bear-trust-root.bin"))
    }

    /// Create a RuntimeManager with a custom StateStorage backend for isolated tests.
    /// This uses an isolated in-memory test backend for containment and never connects
    /// to the live user systemd bus.
    #[cfg(test)]
    pub fn with_storage(storage: Box<dyn StateStorage>) -> Self {
        Self::with_storage_isolated_for_test(storage)
    }

    /// Explicit isolated constructor for test suites and benchmarks.
    #[cfg(test)]
    pub fn with_storage_isolated_for_test(storage: Box<dyn StateStorage>) -> Self {
        Self::from_parts_with_capsule_builder(storage, CapabilityManager::new(), |bus| {
            CapsuleManager::for_test(bus)
        })
    }

    /// Explicit isolated constructor with an injected unit backend for testing launch boundaries.
    #[cfg(test)]
    pub fn with_storage_and_backend_isolated_for_test(
        storage: Box<dyn StateStorage>,
        backend: Box<dyn crate::runtime::systemd_capsule_backend::CapsuleUnitBackend>,
    ) -> Self {
        Self::from_parts_with_capsule_builder(storage, CapabilityManager::new(), |bus| {
            CapsuleManager::for_test_with_backend(bus, backend)
        })
    }

    fn from_parts(storage: Box<dyn StateStorage>, capability_manager: CapabilityManager) -> Self {
        Self::from_parts_with_capsule_builder(storage, capability_manager, |bus| {
            CapsuleManager::for_runtime(bus)
        })
    }

    fn from_parts_with_capsule_builder<F>(
        storage: Box<dyn StateStorage>,
        mut capability_manager: CapabilityManager,
        capsule_builder: F,
    ) -> Self
    where
        F: FnOnce(std::sync::Arc<EventBus>) -> CapsuleManager,
    {
        let event_bus = std::sync::Arc::new(EventBus::new());
        let mut scheduler = Scheduler::new();
        scheduler.set_event_bus(event_bus.clone());
        capability_manager.set_event_bus(event_bus.clone());
        let capsule_manager = capsule_builder(event_bus.clone());
        let supervisor = Supervisor::with_event_bus(event_bus.clone());

        Self {
            registry: ServiceRegistry::new(),
            lifecycle: LifecycleManager::new(),
            health_monitor: HealthMonitor::default(),
            resource_manager: ResourceManager::new(),
            scheduler,
            capability_manager,
            capsule_manager,
            state_manager: StateManager::new(storage),
            event_bus: event_bus.clone(),
            supervisor,
            active_plan: None,
            next_plan_id: 1,
            system_status: HealthStatus::Initializing,
            startup_blocked: false,
            ownership_denied: false,
        }
    }

    /// Access resource manager instance.
    pub fn resource_manager(&self) -> &ResourceManager {
        &self.resource_manager
    }

    /// Access mutable resource manager instance.
    pub fn resource_manager_mut(&mut self) -> &mut ResourceManager {
        &mut self.resource_manager
    }

    /// Access scheduler instance.
    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    /// Access mutable scheduler instance.
    pub fn scheduler_mut(&mut self) -> &mut Scheduler {
        &mut self.scheduler
    }

    /// Access capability manager instance.
    pub fn capability_manager(&self) -> &CapabilityManager {
        &self.capability_manager
    }

    /// Access mutable capability manager instance.
    pub fn capability_manager_mut(&mut self) -> &mut CapabilityManager {
        &mut self.capability_manager
    }

    /// Access the worker capsule lifecycle manager.
    pub fn capsule_manager(&self) -> &CapsuleManager {
        &self.capsule_manager
    }

    /// Access the worker capsule lifecycle manager mutably.
    pub fn capsule_manager_mut(&mut self) -> &mut CapsuleManager {
        &mut self.capsule_manager
    }

    /// Quarantine logical requester authority and physically terminate every
    /// managed capsule owned by that requester.
    pub fn quarantine_requester(
        &mut self,
        requester_uid: &crate::runtime::requester_identity::RequesterUid,
    ) -> Result<(), crate::runtime::containment::ContainmentError> {
        self.capability_manager.quarantine_requester(requester_uid);
        self.capsule_manager.quarantine_requester(requester_uid)
    }

    /// Enter global BEAR authority lockdown and terminate all managed worker
    /// capsules. Logical authority is revoked before physical teardown begins.
    pub fn enter_authority_lockdown(
        &mut self,
    ) -> Result<(), crate::runtime::containment::ContainmentError> {
        self.capability_manager.enter_lockdown();
        self.capsule_manager.enter_lockdown()
    }

    /// Return or register the canonical authenticated operator requester identity for this session.
    pub fn operator_requester_identity(
        &mut self,
    ) -> Result<
        crate::runtime::requester_identity::RequesterIdentity,
        crate::runtime::error::RuntimeError,
    > {
        const OPERATOR_DISPLAY_NAME: &str = "bear-operator-session";
        if let Some(identity) = self
            .capability_manager
            .service_requester_identity(OPERATOR_DISPLAY_NAME)
        {
            return Ok(identity);
        }
        self.capability_manager
            .register_service_requester(OPERATOR_DISPLAY_NAME)
            .map_err(|e| {
                crate::runtime::error::RuntimeError::ResourceUnavailable(format!(
                    "Failed to register operator requester identity: {e:?}"
                ))
            })
    }

    #[cfg(test)]
    pub(crate) fn set_capsule_manager_for_test(&mut self, capsule_manager: CapsuleManager) {
        self.capsule_manager = capsule_manager;
    }

    /// Access state manager instance.
    pub fn state_manager(&self) -> &StateManager {
        &self.state_manager
    }

    /// Access mutable state manager instance.
    pub fn state_manager_mut(&mut self) -> &mut StateManager {
        &mut self.state_manager
    }

    /// Access current configuration.
    pub fn configuration(&self) -> &RuntimeConfiguration {
        self.state_manager.configuration()
    }

    /// Register a service with the supervisor.
    pub fn register(&mut self, service: Box<dyn RuntimeService>) {
        let name = service.name().to_string();
        if self
            .capability_manager
            .service_requester_identity(&name)
            .is_none()
        {
            let _ = self.capability_manager.register_service_requester(&name);
        }
        self.registry.register(service);
        let entry = self.registry.get_mut(&name).unwrap();
        if let Some(ai_service) = entry.service.as_any_mut().downcast_mut::<AIService>() {
            ai_service.set_event_bus(self.event_bus.clone());
        }
        if let Some(statememory_service) =
            entry
                .service
                .as_any_mut()
                .downcast_mut::<crate::runtime::statememory_service::StateMemoryRuntimeService>()
        {
            statememory_service.set_event_bus(self.event_bus.clone());
        }
        self.supervisor.register(entry.service.as_ref());
    }

    /// Submit an AI request through the runtime-owned service registry.
    pub fn submit_ai_request(
        &mut self,
        request: AIRequest,
    ) -> Result<AIResponse, crate::runtime::error::RuntimeError> {
        let entry = self.registry.get_mut("AISystemService").ok_or_else(|| {
            crate::runtime::error::RuntimeError::ResourceUnavailable(
                "AI service is not registered".to_string(),
            )
        })?;

        let service = entry
            .service
            .as_any_mut()
            .downcast_mut::<AIService>()
            .ok_or_else(|| {
                crate::runtime::error::RuntimeError::InvalidConfiguration(
                    "Registered AI service has an unexpected type".to_string(),
                )
            })?;

        service.process_request(request)
    }

    /// Add an event listener to observe supervisor lifecycle, scheduler, capability, and persistence events.
    pub fn add_event_listener(&mut self, listener: Box<dyn EventListener>) {
        let listener = std::sync::Arc::from(listener);
        self.event_bus.subscribe(listener);
    }

    /// Notify all registered event listeners.
    fn notify_event(&self, event: &RuntimeEvent) {
        self.event_bus.publish(event);
    }

    /// Register default OS system capabilities.
    fn initialize_default_capabilities(&mut self) {
        let default_caps = vec![
            Capability::new(
                "filesystem.read",
                "Filesystem Read",
                "Read files from workspace directory",
                "StorageService",
                PermissionSet::from_slice(&[Permission::Read]),
                vec![],
            ),
            Capability::new(
                "filesystem.write",
                "Filesystem Write",
                "Write and modify files in workspace directory",
                "StorageService",
                PermissionSet::from_slice(&[Permission::Write]),
                vec![],
            ),
            Capability::new(
                "terminal.execute",
                "Terminal Execution",
                "Execute system shell commands",
                "ToolsService",
                PermissionSet::from_slice(&[Permission::Execute]),
                vec![],
            ),
            Capability::new(
                "python.execute",
                "Python Script Execution",
                "Run isolated Python scripts",
                "ToolsService",
                PermissionSet::from_slice(&[Permission::Execute]),
                vec![],
            ),
            Capability::new(
                "gpu.compute",
                "GPU Compute Acceleration",
                "Dispatch parallel CUDA/GPU compute workloads",
                "HardwareService",
                PermissionSet::from_slice(&[Permission::Hardware]),
                vec![ResourceAllocation::new(ResourceType::GPU, 1024)],
            ),
            Capability::new(
                "model.load",
                "AI Model Weight Loading",
                "Load LLM/neural network weights into VRAM/RAM",
                "AIService",
                PermissionSet::from_slice(&[Permission::ModelAccess]),
                vec![ResourceAllocation::new(ResourceType::ModelMemory, 2048)],
            ),
            Capability::new(
                "research.search",
                "Scientific Literature Search",
                "Query PubMed, ArXiv, and OpenAlex scholarly databases",
                "AIService",
                PermissionSet::from_slice(&[Permission::Research]),
                vec![],
            ),
            Capability::new(
                "network.access",
                "Network Socket Access",
                "Initiate outbound HTTP and socket connections",
                "NetworkService",
                PermissionSet::from_slice(&[Permission::Network]),
                vec![],
            ),
            Capability::new(
                "storage.manage",
                "Storage Pool Administration",
                "Mount/unmount volumes and partition storage pools",
                "StorageService",
                PermissionSet::from_slice(&[Permission::Administrative]),
                vec![],
            ),
        ];

        for cap in default_caps {
            self.capability_manager.register_capability(cap);
        }
    }

    /// Start all registered services, start Scheduler, and initialize Capability System.
    ///
    /// Boot sequence:
    ///  1. Initialize Runtime
    ///  2. Load persistent state
    ///  3. Load configuration
    ///  4. Register services (already done via register())
    ///  5. Resolve dependencies
    ///  6. Allocate resources
    ///  7. Initialize services
    ///  8. Start scheduler
    ///  9. Initialize capabilities
    /// 10. Mark system READY
    pub fn start_all(&mut self) {
        if self.startup_blocked {
            println!("Boot blocked: construct a new runtime after operator recovery.");
            return;
        }
        if self.lifecycle.state() != LifecycleState::Stopped {
            return;
        }
        println!("\n[BOOT]");
        println!("Runtime Manager Starting");

        self.lifecycle.set_state(LifecycleState::Starting);
        if let Err(error) = self.state_manager.acquire_runtime_ownership() {
            println!("Boot blocked: {error}");
            self.ownership_denied = true;
            self.block_startup();
            return;
        }
        self.capability_manager.emit_trust_root_status();

        if let Err(error) = self.capsule_manager.reconcile_stale_units() {
            println!(
                "Containment reconciliation ..... UNAVAILABLE ({})",
                crate::runtime::containment::containment_reason_code(error)
            );
        }

        // ── Step 2 & 3: Load persistent state and configuration ──────
        let recovery_mode = match self.state_manager.initialize() {
            Ok(mode) => mode,
            Err(err) => {
                println!("Boot blocked: persistent state initialization failed: {err}");
                self.block_startup();
                return;
            }
        };

        match recovery_mode {
            RecoveryMode::Normal => {
                self.notify_event(&RuntimeEvent::StateLoaded);
                self.notify_event(&RuntimeEvent::ConfigurationLoaded);
                println!("\nPersistent State ............. LOADED");
                println!("Configuration ................ LOADED");
            }
            RecoveryMode::Recovering => {
                let crashes = self.state_manager.consecutive_crashes();
                self.notify_event(&RuntimeEvent::CrashDetected {
                    consecutive_crashes: crashes,
                });
                self.notify_event(&RuntimeEvent::RecoveryStarted {
                    mode: RecoveryMode::Recovering,
                    reason: "Unexpected shutdown detected".to_string(),
                });
                println!("\n!! CRASH DETECTED !!");
                println!("Previous shutdown: UNCLEAN");
                println!("Consecutive crashes: {}", crashes);
                println!("Recovery mode: RECOVERING");
                println!("Restoring previous session state...");
                self.notify_event(&RuntimeEvent::RecoveryCompleted {
                    mode: RecoveryMode::Recovering,
                });
            }
            RecoveryMode::SafeMode => {
                let crashes = self.state_manager.consecutive_crashes();
                if crashes > 0 {
                    self.notify_event(&RuntimeEvent::CrashDetected {
                        consecutive_crashes: crashes,
                    });
                }
                let reason = if crashes >= crate::runtime::state_manager::MAX_CRASH_THRESHOLD {
                    format!("Repeated crashes detected ({} consecutive)", crashes)
                } else {
                    "Safe mode explicitly configured by operator policy".to_string()
                };
                self.notify_event(&RuntimeEvent::RecoveryStarted {
                    mode: RecoveryMode::SafeMode,
                    reason,
                });
                println!("\n!! ENTERING SAFE MODE !!");
                if crashes > 0 {
                    println!("Previous shutdown: CRASH");
                    println!("Consecutive crashes: {}", crashes);
                } else {
                    println!("Trigger: EXPLICIT OPERATOR CONFIGURATION");
                }
                println!("Recovery mode: SAFE_MODE");
                println!("Normal startup disabled; operator recovery required.");
                self.block_startup();
                return;
            }
            RecoveryMode::Failed => {
                println!("\n!! RECOVERY FAILED !!");
                println!("System state may be corrupted.");
                self.block_startup();
                return;
            }
        }

        println!("\nLoading Services:\n");

        // ── Step 5: Resolve dependencies ─────────────────────────────
        let boot_indices = match DependencyResolver::resolve_boot_order(&self.registry) {
            Ok(indices) => indices,
            Err(err) => {
                println!("Boot Failed: {}", err);
                self.block_startup();
                return;
            }
        };

        let mut failed_count = 0;
        let mut attempted_services = Vec::new();

        for &idx in &boot_indices {
            let (name, deps, req_resources) = {
                let entry = &self.registry.services()[idx];
                (
                    entry.name.clone(),
                    entry.service.dependencies(),
                    entry.service.resources_required(),
                )
            };

            println!("{}", name);

            // 6. Format requested resources string
            if req_resources.is_empty() {
                println!("  Resources: none");
            } else {
                let res_strs: Vec<String> = req_resources
                    .iter()
                    .map(|r| format!("{} {}", r.resource_type, r.amount))
                    .collect();
                println!("  Resources: {}", res_strs.join(", "));
            }

            // Check dependency health
            if let Err(dep_err) =
                DependencyResolver::check_dependencies(&name, &deps, &self.registry)
            {
                println!("  Status: FAILED ({})", dep_err);
                if let Some(entry) = self.registry.get_mut(&name) {
                    entry.status = HealthStatus::Failed;
                }
                self.supervisor.update_state(&name, ServiceState::Failed);
                failed_count += 1;
                self.state_manager.record_failure(&name);
                self.notify_event(&RuntimeEvent::ServiceFailed {
                    name: name.clone(),
                    error: dep_err.to_string(),
                });
                println!();
                continue;
            }

            // 6. Request & allocate hardware resources
            if !req_resources.is_empty() {
                let request = ResourceRequest::new(&name, req_resources.clone());
                if let Err(res_err) = self.resource_manager.allocate(&request) {
                    println!("  Status: FAILED ({})", res_err);
                    if let Some(entry) = self.registry.get_mut(&name) {
                        entry.status = HealthStatus::Failed;
                    }
                    self.supervisor.update_state(&name, ServiceState::Failed);
                    failed_count += 1;
                    self.state_manager.record_failure(&name);
                    self.notify_event(&RuntimeEvent::ServiceFailed {
                        name: name.clone(),
                        error: res_err.to_string(),
                    });
                    println!();
                    continue;
                }
            }

            // 7. Attempt service initialization
            attempted_services.push(idx);
            let init_result = self.registry.services_mut()[idx].service.initialize();
            match init_result {
                Ok(()) => {
                    let new_status = self.registry.services()[idx].service.health();
                    self.registry.services_mut()[idx].status = new_status;
                    self.supervisor.update_state(&name, ServiceState::Running);
                    println!("  Status: OK");
                    self.notify_event(&RuntimeEvent::ServiceStarted { name });
                }
                Err(err) => {
                    self.resource_manager.release(&name);
                    self.registry.services_mut()[idx].status = HealthStatus::Failed;
                    self.supervisor.update_state(&name, ServiceState::Failed);
                    println!("  Status: FAILED ({})", err);
                    failed_count += 1;
                    self.state_manager.record_failure(&name);
                    self.notify_event(&RuntimeEvent::ServiceFailed {
                        name: name.clone(),
                        error: err.to_string(),
                    });
                }
            }
            println!();
        }

        // Publish the initial checkpoint before scheduling or exposing default capabilities.
        self.system_status = self.health_monitor.compute_system_health(&self.registry);
        if failed_count != 0 && self.system_status == HealthStatus::Healthy {
            self.system_status = HealthStatus::Degraded;
        }
        if let Err(error) = self.state_manager.checkpoint(self.system_status) {
            println!("Boot blocked: initial checkpoint failed: {error}");
            self.block_startup();
            self.stop_all();
            self.scheduler.shutdown(&mut self.resource_manager);
            self.shutdown_services(&attempted_services);
            return;
        }

        println!("Runtime Scheduler ............ ONLINE");
        self.scheduler.schedule(&mut self.resource_manager);
        self.initialize_default_capabilities();
        println!(
            "Capability Registry .......... ONLINE ({} capabilities registered)\n",
            self.capability_manager.registry().len()
        );
        self.lifecycle.set_state(LifecycleState::Running);

        println!("SYSTEM STATUS:\n{}\n", self.system_status);
        self.notify_event(&RuntimeEvent::SystemHealthChanged {
            status: self.system_status,
        });
    }

    /// Reject boot before opening the normal runtime or publishing a clean checkpoint.
    fn block_startup(&mut self) {
        self.startup_blocked = true;
        self.capability_manager.set_accepting_requests(false);
        self.capability_manager.revoke_all();
        self.lifecycle.set_state(LifecycleState::Failed);
        self.system_status = HealthStatus::Failed;
        self.notify_event(&RuntimeEvent::SystemHealthChanged {
            status: HealthStatus::Failed,
        });
    }

    /// Gracefully shut down capabilities, tasks, and services in reverse dependency order.
    ///
    /// Shutdown sequence:
    ///  1. Stop accepting tasks
    ///  2. Shutdown scheduler
    ///  3. Stop services
    ///  4. Collect health status
    ///  5. Save runtime state
    ///  6. Save configuration
    ///  7. Complete shutdown
    pub fn stop_all(&mut self) {
        if self.ownership_denied {
            // A competing runtime must never reconcile, stop, or persist another owner's state.
            return;
        }
        println!("\n[SHUTDOWN]");
        println!("Runtime Manager Stopping Capabilities, Scheduler, & Services...\n");

        if !self.startup_blocked {
            self.lifecycle.set_state(LifecycleState::Stopping);
        }

        // Managed workers are physically stopped and their process bindings
        // invalidated before final capability authority shutdown.
        let mut shutdown_failed = false;
        if let Err(error) = self.capsule_manager.shutdown_all() {
            shutdown_failed = true;
            println!(
                "Capsule Manager ............... SHUTDOWN ERROR ({})",
                crate::runtime::containment::containment_reason_code(error)
            );
        } else {
            println!("Capsule Manager ............... STOPPED");
        }

        // 1. Disable new capability requests and revoke active grants
        self.capability_manager.set_accepting_requests(false);
        self.capability_manager.revoke_all();
        println!("Capability Manager .......... STOPPED (Grants Revoked)");

        if self.startup_blocked {
            // Containment cleanup remains available, but no ordinary services were started.
            // Preserve the failed lifecycle, crash count, and damaged state evidence.
            return;
        }

        // 2. Stop scheduler and cancel active/queued tasks
        self.scheduler.shutdown(&mut self.resource_manager);
        println!("Runtime Scheduler ............ STOPPED");

        let boot_indices = DependencyResolver::resolve_boot_order(&self.registry)
            .unwrap_or_else(|_| (0..self.registry.len()).collect());

        shutdown_failed |= !self.shutdown_services(&boot_indices);

        // Only publish a clean shutdown after containment, service teardown and persistence succeed.
        if !shutdown_failed && self.state_manager.is_initialized() {
            match self.state_manager.shutdown("Normal shutdown") {
                Ok(()) => {
                    println!("\nPersistent State ............. SAVED");
                    println!("Configuration ................ SAVED");
                    self.notify_event(&RuntimeEvent::StateSaved);
                }
                Err(err) => {
                    println!("\nState save error: {err}");
                    shutdown_failed = true;
                }
            }
        }

        if shutdown_failed {
            self.block_startup();
            self.system_status = HealthStatus::Degraded;
            self.notify_event(&RuntimeEvent::SystemHealthChanged {
                status: HealthStatus::Degraded,
            });
            println!("\nSYSTEM SHUTDOWN INCOMPLETE");
            return;
        }
        self.lifecycle.set_state(LifecycleState::Stopped);
        self.system_status = HealthStatus::ShuttingDown;
        println!("\nSYSTEM SHUTDOWN COMPLETE");
    }

    /// Attempt every requested service shutdown in reverse boot order.
    fn shutdown_services(&mut self, indices: &[usize]) -> bool {
        let mut failed = false;
        for &idx in indices.iter().rev() {
            let name = self.registry.services()[idx].name.clone();
            let shutdown_res = self.registry.services_mut()[idx].service.shutdown();

            match shutdown_res {
                Ok(()) => {
                    self.resource_manager.release(&name);
                    self.registry.services_mut()[idx].status = HealthStatus::ShuttingDown;
                    self.supervisor.update_state(&name, ServiceState::Stopping);
                    self.supervisor.update_state(&name, ServiceState::Stopped);
                    println!("{:18} ............ STOPPED (Resources Released)", name);
                    self.notify_event(&RuntimeEvent::ServiceStopped { name });
                }
                Err(err) => {
                    failed = true;
                    self.registry.services_mut()[idx].status = HealthStatus::Failed;
                    self.supervisor.update_state(&name, ServiceState::Failed);
                    self.resource_manager.release(&name);
                    println!("{:18} ............ SHUTDOWN ERROR: {}", name, err);
                }
            }
        }

        !failed
    }

    /// Get current aggregate system status.
    pub fn system_status(&self) -> HealthStatus {
        self.system_status
    }

    /// Access service registry.
    pub fn registry(&self) -> &ServiceRegistry {
        &self.registry
    }

    /// Access mutable service registry.
    pub fn registry_mut(&mut self) -> &mut ServiceRegistry {
        &mut self.registry
    }

    /// Access the shared runtime event bus.
    pub fn event_bus(&self) -> std::sync::Arc<EventBus> {
        self.event_bus.clone()
    }

    /// Access current lifecycle state.
    pub fn lifecycle_state(&self) -> LifecycleState {
        self.lifecycle.state()
    }

    /// Access the service supervisor.
    pub fn supervisor(&self) -> &Supervisor {
        &self.supervisor
    }

    /// Access the configured runtime AI provider, if registered.
    pub fn ai_provider(&self) -> Option<crate::ai::provider::SharedAIProvider> {
        let entry = self.registry.get("AISystemService")?;
        let ai_service = entry
            .service
            .as_any()
            .downcast_ref::<crate::ai::AIService>()?;
        Some(ai_service.provider().clone())
    }

    /// Access the registered StateMemoryRuntimeService, if registered.
    pub fn statememory_service(
        &self,
    ) -> Option<&crate::runtime::statememory_service::StateMemoryRuntimeService> {
        let entry = self
            .registry
            .get(crate::runtime::statememory_service::STATEMEMORY_SERVICE_NAME)?;
        entry
            .service
            .as_any()
            .downcast_ref::<crate::runtime::statememory_service::StateMemoryRuntimeService>()
    }
}
