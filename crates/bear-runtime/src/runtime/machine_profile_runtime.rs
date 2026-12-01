use std::any::Any;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::runtime::error::RuntimeError;
use crate::runtime::health::HealthStatus;
use crate::runtime::linux_system_probe::LinuxSystemProbe;
use crate::runtime::machine_profile::MachineProfile;
use crate::runtime::machine_profile_service::{
    FileMachineProfileStore, MachineProfileRefresh, MachineProfileService,
    PendingMachineProfileUpdate,
};
use crate::runtime::manager::RuntimeManager;
use crate::runtime::service::{RestartPolicy, RuntimeService};
use crate::runtime::storage_root::default_state_storage_root;

pub const MACHINE_PROFILE_SERVICE_NAME: &str = "MachineProfileService";

pub struct MachineProfileRuntimeService {
    service: MachineProfileService,
    health: HealthStatus,
}

impl MachineProfileRuntimeService {
    pub fn new_default() -> Self {
        Self::with_state_root(&default_state_storage_root())
    }

    pub(crate) fn with_state_root(storage_root: &std::path::Path) -> Self {
        let service = MachineProfileService::new(
            Box::new(LinuxSystemProbe::new()),
            Box::new(FileMachineProfileStore::new(storage_root)),
        );
        Self::with_service(service)
    }

    pub fn with_service(service: MachineProfileService) -> Self {
        Self {
            service,
            health: HealthStatus::Initializing,
        }
    }

    pub fn profile_service(&self) -> &MachineProfileService {
        &self.service
    }

    pub fn profile_service_mut(&mut self) -> &mut MachineProfileService {
        &mut self.service
    }

    fn sync_health(&mut self) {
        self.health = match self.service.active_profile() {
            Some(profile) if profile.available_section_count() >= 3 => HealthStatus::Healthy,
            Some(_) => HealthStatus::Degraded,
            None => HealthStatus::Failed,
        };
    }
}

impl Default for MachineProfileRuntimeService {
    fn default() -> Self {
        Self::new_default()
    }
}

impl RuntimeService for MachineProfileRuntimeService {
    fn as_any(&self) -> &(dyn Any + 'static) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + 'static) {
        self
    }

    fn initialize(&mut self) -> Result<(), RuntimeError> {
        match self.service.initialize(current_epoch()) {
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
        MACHINE_PROFILE_SERVICE_NAME
    }

    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::OnFailure
    }
}

pub trait MachineProfileAccess {
    fn machine_profile_status(&self) -> Result<String, RuntimeError>;
    fn machine_profile_show(&self) -> Result<String, RuntimeError>;
    fn machine_profile_active(&self) -> Result<Option<&MachineProfile>, RuntimeError>;
    fn machine_profile_pending(&self)
    -> Result<Option<&PendingMachineProfileUpdate>, RuntimeError>;
    fn refresh_machine_profile(&mut self) -> Result<MachineProfileRefresh, RuntimeError>;
    fn machine_profile_pending_diff(&self) -> Result<String, RuntimeError>;
    fn approve_machine_profile_change(&mut self) -> Result<Option<MachineProfile>, RuntimeError>;
    fn reject_machine_profile_change(
        &mut self,
    ) -> Result<Option<PendingMachineProfileUpdate>, RuntimeError>;
}

impl MachineProfileAccess for RuntimeManager {
    fn machine_profile_status(&self) -> Result<String, RuntimeError> {
        Ok(runtime_service(self)?
            .profile_service()
            .render_status(current_epoch()))
    }

    fn machine_profile_show(&self) -> Result<String, RuntimeError> {
        Ok(runtime_service(self)?
            .profile_service()
            .render_active_profile())
    }

    fn machine_profile_active(&self) -> Result<Option<&MachineProfile>, RuntimeError> {
        Ok(runtime_service(self)?.profile_service().active_profile())
    }

    fn machine_profile_pending(
        &self,
    ) -> Result<Option<&PendingMachineProfileUpdate>, RuntimeError> {
        Ok(runtime_service(self)?.profile_service().pending_update())
    }

    fn refresh_machine_profile(&mut self) -> Result<MachineProfileRefresh, RuntimeError> {
        let service = runtime_service_mut(self)?;
        let result = service.profile_service_mut().refresh(current_epoch());
        if result.is_ok() {
            service.sync_health();
        }
        result
    }

    fn machine_profile_pending_diff(&self) -> Result<String, RuntimeError> {
        runtime_service(self)?
            .profile_service()
            .render_pending_diff()
            .ok_or_else(|| {
                RuntimeError::ResourceUnavailable(
                    "No hardware profile change is pending approval".to_string(),
                )
            })
    }

    fn approve_machine_profile_change(&mut self) -> Result<Option<MachineProfile>, RuntimeError> {
        let service = runtime_service_mut(self)?;
        let result = service.profile_service_mut().approve_pending();
        if result.is_ok() {
            service.sync_health();
        }
        result
    }

    fn reject_machine_profile_change(
        &mut self,
    ) -> Result<Option<PendingMachineProfileUpdate>, RuntimeError> {
        Ok(runtime_service_mut(self)?
            .profile_service_mut()
            .reject_pending())
    }
}

fn runtime_service(
    runtime: &RuntimeManager,
) -> Result<&MachineProfileRuntimeService, RuntimeError> {
    let entry = runtime
        .registry()
        .get(MACHINE_PROFILE_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "Machine profile service is not registered".to_string(),
            )
        })?;
    entry
        .service
        .as_any()
        .downcast_ref::<MachineProfileRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "Registered machine profile service has an unexpected type".to_string(),
            )
        })
}

fn runtime_service_mut(
    runtime: &mut RuntimeManager,
) -> Result<&mut MachineProfileRuntimeService, RuntimeError> {
    let entry = runtime
        .registry_mut()
        .get_mut(MACHINE_PROFILE_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "Machine profile service is not registered".to_string(),
            )
        })?;
    entry
        .service
        .as_any_mut()
        .downcast_mut::<MachineProfileRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "Registered machine profile service has an unexpected type".to_string(),
            )
        })
}

fn current_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
