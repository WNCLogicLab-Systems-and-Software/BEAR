use std::any::Any;
use std::path::PathBuf;

use crate::runtime::database::FileStateStorage;
use crate::runtime::error::RuntimeError;
use crate::runtime::health::HealthStatus;
use crate::runtime::lifecycle::LifecycleState;
use crate::runtime::manager::RuntimeManager;
use crate::runtime::service::RuntimeService;
use crate::runtime::statememory_service::{STATEMEMORY_SERVICE_NAME, StateMemoryRuntimeService};
use crate::runtime::statememory_transport::StateMemoryPaths;

struct IndependentService {
    health: HealthStatus,
}

impl IndependentService {
    fn new() -> Self {
        Self {
            health: HealthStatus::Initializing,
        }
    }
}

impl RuntimeService for IndependentService {
    fn as_any(&self) -> &(dyn Any + 'static) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + 'static) {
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
        "IndependentService"
    }
}

#[test]
fn statememory_startup_is_nonfatal_when_snapshot_and_sockets_are_absent() {
    let base = unique_missing_root("statememory-startup-missing");
    let paths = StateMemoryPaths::from_roots(base.join("state"), base.join("runtime"));
    assert!(!paths.snapshot.exists());
    assert!(!paths.live_socket.exists());
    assert!(!paths.provenance_socket.exists());

    let storage = Box::new(FileStateStorage::new(base.join("bear-state")));
    let mut runtime = RuntimeManager::with_storage(storage);
    runtime.register(Box::new(StateMemoryRuntimeService::with_paths(paths)));
    runtime.register(Box::new(IndependentService::new()));

    runtime.start_all();

    assert_eq!(
        runtime.lifecycle_state(),
        LifecycleState::Running,
        "optional StateMemory absence must not prevent BEAR from reaching running state"
    );
    assert_eq!(
        runtime.system_status(),
        HealthStatus::Degraded,
        "optional StateMemory unavailability should remain visible in aggregate health"
    );
    assert_eq!(
        runtime
            .registry()
            .get(STATEMEMORY_SERVICE_NAME)
            .expect("StateMemory registered")
            .status,
        HealthStatus::Degraded,
        "missing StateMemory must degrade only the optional evidence service"
    );
    assert_eq!(
        runtime
            .registry()
            .get("IndependentService")
            .expect("independent service registered")
            .status,
        HealthStatus::Healthy,
        "independent BEAR services must still initialize"
    );

    runtime.stop_all();
    let _ = std::fs::remove_dir_all(base);
}

fn unique_missing_root(label: &str) -> PathBuf {
    let unique = format!(
        "workbenchos-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos()
    );
    std::env::temp_dir().join(unique)
}
