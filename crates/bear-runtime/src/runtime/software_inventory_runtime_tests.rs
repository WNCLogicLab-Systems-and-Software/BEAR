use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::error::RuntimeError;
use super::health::HealthStatus;
use super::manager::RuntimeManager;
use super::service::RuntimeService;
use super::software_inventory::{
    PackageManagerInventory, PackageManagerKind, SOFTWARE_INVENTORY_SCHEMA_VERSION,
    SoftwareInventory, SoftwareSection, SoftwareTool, SoftwareToolId,
};
use super::software_inventory_runtime::{
    SOFTWARE_INVENTORY_SERVICE_NAME, SoftwareInventoryAccess, SoftwareInventoryRuntimeService,
};
use super::software_inventory_service::{SoftwareClock, SoftwareInventoryService, SoftwareProbe};
use super::software_inventory_store::SoftwareInventoryStore;

struct ScriptedProbe {
    results: Arc<Mutex<VecDeque<Result<SoftwareInventory, RuntimeError>>>>,
}

impl SoftwareProbe for ScriptedProbe {
    fn probe(&self, _captured_at_unix_seconds: u64) -> Result<SoftwareInventory, RuntimeError> {
        self.results
            .lock()
            .unwrap()
            .pop_front()
            .expect("a scripted inventory result must be configured")
    }
}

#[derive(Default)]
struct MemoryStore {
    inventory: Arc<Mutex<Option<SoftwareInventory>>>,
}

impl SoftwareInventoryStore for MemoryStore {
    fn load(&self) -> Result<Option<SoftwareInventory>, RuntimeError> {
        Ok(self.inventory.lock().unwrap().clone())
    }

    fn save(&self, inventory: &SoftwareInventory) -> Result<(), RuntimeError> {
        *self.inventory.lock().unwrap() = Some(inventory.clone());
        Ok(())
    }
}

struct FixedClock(u64);

impl SoftwareClock for FixedClock {
    fn now_unix_seconds(&self) -> u64 {
        self.0
    }
}

fn inventory(git_version: &str) -> SoftwareInventory {
    SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: 100,
        package_managers: SoftwareSection::available(vec![PackageManagerInventory {
            kind: PackageManagerKind::Dpkg,
            manager_version: Some("1.22.15".into()),
            installed_count: 0,
            packages: Vec::new(),
            truncated: false,
        }]),
        tools: SoftwareSection::available(vec![
            SoftwareTool::new(SoftwareToolId::Git, "Git", Some(git_version), true).unwrap(),
        ]),
        proton: SoftwareSection::unavailable("Steam compatibility roots are unavailable"),
    }
}

fn degraded_inventory() -> SoftwareInventory {
    SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: 100,
        package_managers: SoftwareSection::available(vec![PackageManagerInventory {
            kind: PackageManagerKind::Dpkg,
            manager_version: None,
            installed_count: 0,
            packages: Vec::new(),
            truncated: false,
        }]),
        tools: SoftwareSection::failed("tool version probes failed"),
        proton: SoftwareSection::unavailable("Steam compatibility roots are unavailable"),
    }
}

fn service(
    results: Vec<Result<SoftwareInventory, RuntimeError>>,
) -> SoftwareInventoryRuntimeService {
    let inner = SoftwareInventoryService::new(
        Box::new(ScriptedProbe {
            results: Arc::new(Mutex::new(results.into())),
        }),
        Box::new(MemoryStore::default()),
        Box::new(FixedClock(100)),
    );
    SoftwareInventoryRuntimeService::with_service(inner)
}

#[test]
fn runtime_access_rejects_missing_software_inventory_service() {
    let runtime = RuntimeManager::new();

    let error = runtime.software_inventory_status().unwrap_err();

    assert!(
        error
            .to_string()
            .contains("Software inventory service is not registered")
    );
}

#[test]
fn registered_service_initializes_and_exposes_authoritative_reads() {
    let mut software = service(vec![Ok(inventory("2.45.2"))]);
    software.initialize().expect("software service initializes");
    assert_eq!(software.name(), SOFTWARE_INVENTORY_SERVICE_NAME);
    assert_eq!(software.health(), HealthStatus::Healthy);

    let mut runtime = RuntimeManager::new();
    runtime.register(Box::new(software));

    let status = runtime.software_inventory_status().unwrap();
    let details = runtime.software_inventory_show().unwrap();

    assert!(status.starts_with("SOFTWARE INVENTORY STATUS\n"));
    assert!(details.starts_with("SOFTWARE INVENTORY\n"));
    assert!(details.contains("Git: 2.45.2"));
    assert_eq!(
        runtime
            .software_inventory_active()
            .unwrap()
            .captured_at_unix_seconds,
        100
    );
}

#[test]
fn partial_inventory_maps_to_degraded_health() {
    let mut software = service(vec![Ok(degraded_inventory())]);

    software
        .initialize()
        .expect("partial inventory remains usable");

    assert_eq!(software.health(), HealthStatus::Degraded);
}

#[test]
fn initialization_without_active_inventory_maps_to_failed_health() {
    let mut software = service(vec![Err(RuntimeError::ResourceUnavailable(
        "probe unavailable".into(),
    ))]);

    let error = software.initialize().unwrap_err();

    assert!(error.to_string().contains("probe unavailable"));
    assert_eq!(software.health(), HealthStatus::Failed);
}

#[test]
fn exact_refresh_replaces_authority_and_returns_real_outcome() {
    let mut software = service(vec![Ok(inventory("2.45.2")), Ok(inventory("2.46.0"))]);
    software.initialize().expect("software service initializes");

    let mut runtime = RuntimeManager::new();
    runtime.register(Box::new(software));

    assert_eq!(
        runtime.refresh_software_inventory().unwrap(),
        "refreshed on request"
    );
    assert!(
        runtime
            .software_inventory_show()
            .unwrap()
            .contains("Git: 2.46.0")
    );
}

#[test]
fn shutdown_moves_service_to_shutting_down_health() {
    let mut software = service(vec![Ok(inventory("2.45.2"))]);
    software.initialize().expect("software service initializes");

    software.shutdown().unwrap();

    assert_eq!(software.health(), HealthStatus::ShuttingDown);
}
