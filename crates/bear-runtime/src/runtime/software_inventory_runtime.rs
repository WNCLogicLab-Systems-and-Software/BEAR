use std::any::Any;

use super::error::RuntimeError;
use super::health::HealthStatus;
use super::linux_software_probe::LinuxSoftwareProbe;
use super::manager::RuntimeManager;
use super::service::{RestartPolicy, RuntimeService};
use super::software_inventory::{SoftwareInventory, SoftwareSection};
use super::software_inventory_service::{SoftwareInventoryService, SystemSoftwareClock};
use super::software_inventory_store::FileSoftwareInventoryStore;
use super::storage_root::default_state_storage_root;

pub const SOFTWARE_INVENTORY_SERVICE_NAME: &str = "SoftwareInventoryService";

pub struct SoftwareInventoryRuntimeService {
    service: SoftwareInventoryService,
    health: HealthStatus,
}

impl SoftwareInventoryRuntimeService {
    pub fn new_default() -> Self {
        Self::with_state_root(&default_state_storage_root())
    }

    pub(crate) fn with_state_root(storage_root: &std::path::Path) -> Self {
        let store = FileSoftwareInventoryStore::from_state_directory(storage_root);
        let service = SoftwareInventoryService::new(
            Box::new(LinuxSoftwareProbe::new()),
            Box::new(store),
            Box::new(SystemSoftwareClock),
        );
        Self::with_service(service)
    }

    pub fn with_service(service: SoftwareInventoryService) -> Self {
        Self {
            service,
            health: HealthStatus::Initializing,
        }
    }

    pub fn inventory_service(&self) -> &SoftwareInventoryService {
        &self.service
    }

    pub fn inventory_service_mut(&mut self) -> &mut SoftwareInventoryService {
        &mut self.service
    }

    fn sync_health(&mut self) {
        self.health = match self.service.active() {
            Ok(inventory) => {
                let package_managers_ready = matches!(
                    &inventory.package_managers,
                    SoftwareSection::Available { .. }
                );
                let tools_ready = matches!(&inventory.tools, SoftwareSection::Available { .. });
                let any_failed =
                    matches!(&inventory.package_managers, SoftwareSection::Failed { .. })
                        || matches!(&inventory.tools, SoftwareSection::Failed { .. })
                        || matches!(&inventory.proton, SoftwareSection::Failed { .. });

                if package_managers_ready && tools_ready && !any_failed {
                    HealthStatus::Healthy
                } else {
                    HealthStatus::Degraded
                }
            }
            Err(_) => HealthStatus::Failed,
        };
    }
}

impl Default for SoftwareInventoryRuntimeService {
    fn default() -> Self {
        Self::new_default()
    }
}

impl RuntimeService for SoftwareInventoryRuntimeService {
    fn as_any(&self) -> &(dyn Any + 'static) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + 'static) {
        self
    }

    fn initialize(&mut self) -> Result<(), RuntimeError> {
        match self.service.initialize() {
            Ok(_) => {
                self.sync_health();
                Ok(())
            }
            Err(error) => {
                self.health = HealthStatus::Failed;
                Err(error)
            }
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
        SOFTWARE_INVENTORY_SERVICE_NAME
    }

    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::OnFailure
    }
}

pub trait SoftwareInventoryAccess {
    fn software_inventory_status(&self) -> Result<String, RuntimeError>;
    fn software_inventory_show(&self) -> Result<String, RuntimeError>;
    fn software_inventory_active(&self) -> Result<&SoftwareInventory, RuntimeError>;
    fn software_inventory_warning(&self) -> Result<bool, RuntimeError>;
    fn refresh_software_inventory(&mut self) -> Result<String, RuntimeError>;
}

impl SoftwareInventoryAccess for RuntimeManager {
    fn software_inventory_status(&self) -> Result<String, RuntimeError> {
        runtime_service(self)?.inventory_service().render_status()
    }

    fn software_inventory_show(&self) -> Result<String, RuntimeError> {
        runtime_service(self)?
            .inventory_service()
            .render_inventory()
    }

    fn software_inventory_active(&self) -> Result<&SoftwareInventory, RuntimeError> {
        runtime_service(self)?.inventory_service().active()
    }

    fn software_inventory_warning(&self) -> Result<bool, RuntimeError> {
        Ok(runtime_service(self)?
            .inventory_service()
            .warning()
            .is_some())
    }

    fn refresh_software_inventory(&mut self) -> Result<String, RuntimeError> {
        let service = runtime_service_mut(self)?;
        let refresh = service.inventory_service_mut().refresh()?;
        service.sync_health();
        Ok(refresh.label().to_string())
    }
}

fn runtime_service(
    runtime: &RuntimeManager,
) -> Result<&SoftwareInventoryRuntimeService, RuntimeError> {
    let entry = runtime
        .registry()
        .get(SOFTWARE_INVENTORY_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "Software inventory service is not registered".to_string(),
            )
        })?;

    entry
        .service
        .as_any()
        .downcast_ref::<SoftwareInventoryRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "Registered software inventory service has an unexpected type".to_string(),
            )
        })
}

fn runtime_service_mut(
    runtime: &mut RuntimeManager,
) -> Result<&mut SoftwareInventoryRuntimeService, RuntimeError> {
    let entry = runtime
        .registry_mut()
        .get_mut(SOFTWARE_INVENTORY_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "Software inventory service is not registered".to_string(),
            )
        })?;

    entry
        .service
        .as_any_mut()
        .downcast_mut::<SoftwareInventoryRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "Registered software inventory service has an unexpected type".to_string(),
            )
        })
}
