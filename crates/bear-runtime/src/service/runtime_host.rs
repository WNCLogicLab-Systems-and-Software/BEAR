use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::sync::Arc;

use crate::ai::{AIProvider, AIService, provider_from_env};
use crate::logger::{Logger, StdoutSink};
use crate::runtime::capability_store::FileAutomationSettingsStore;
use crate::runtime::storage_root::default_state_storage_root;
use crate::runtime::{
    ConsumerCapabilityRuntimeService, FileApprovedBudgetStore, FileCapabilityProfileStore,
    HardwareCapabilityRuntimeService, MachineProfileRuntimeService, ProfileRuntimeService,
    RuntimeError, RuntimeManager, SoftwareInventoryRuntimeService, StateMemoryPaths,
    StateMemoryRuntimeService,
};

#[cfg(test)]
use crate::runtime::FileStateStorage;

pub struct RuntimeHost {
    runtime: RuntimeManager,
    intent_provider: Arc<dyn AIProvider>,
}

impl RuntimeHost {
    /// Production host: acquire one state-root owner before loading authority or services.
    pub fn new_default() -> Result<Self, RuntimeError> {
        let ai_provider = provider_from_env()?;
        let state_root = default_state_storage_root();
        let statememory_paths = StateMemoryPaths::default();

        let (mut runtime, owned_root) = RuntimeManager::try_new_owned(&state_root)?;
        register_current_runtime_services(
            &mut runtime,
            &owned_root,
            statememory_paths,
            ai_provider.clone(),
        );

        Ok(Self {
            runtime,
            intent_provider: ai_provider,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        config: RuntimeHostConfig,
        ai_provider: Arc<dyn AIProvider>,
    ) -> Result<Self, RuntimeError> {
        prepare_configured_paths(&config)?;

        // Test-only isolation. Injected isolated containment backend; never connects to systemd.
        let mut runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(
            FileStateStorage::new(&config.state_root),
        ));

        register_current_runtime_services(
            &mut runtime,
            &config.state_root,
            config.statememory_paths,
            ai_provider.clone(),
        );

        Ok(Self {
            runtime,
            intent_provider: ai_provider,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_backend(
        config: RuntimeHostConfig,
        ai_provider: Arc<dyn AIProvider>,
        backend: Box<dyn crate::runtime::systemd_capsule_backend::CapsuleUnitBackend>,
    ) -> Result<Self, RuntimeError> {
        prepare_configured_paths(&config)?;

        let mut runtime = RuntimeManager::with_storage_and_backend_isolated_for_test(
            Box::new(FileStateStorage::new(&config.state_root)),
            backend,
        );

        register_current_runtime_services(
            &mut runtime,
            &config.state_root,
            config.statememory_paths,
            ai_provider.clone(),
        );

        Ok(Self {
            runtime,
            intent_provider: ai_provider,
        })
    }

    pub fn start(&mut self) -> Result<(), RuntimeError> {
        self.runtime.start_all();
        if self.runtime.lifecycle_state() != crate::runtime::LifecycleState::Running {
            return Err(RuntimeError::InitializationFailed(
                "runtime boot blocked; inspect recovery diagnostics".to_string(),
            ));
        }
        Ok(())
    }

    pub fn stop(&mut self) {
        self.runtime.stop_all();
    }

    pub fn runtime(&self) -> &RuntimeManager {
        &self.runtime
    }

    pub fn runtime_mut(&mut self) -> &mut RuntimeManager {
        &mut self.runtime
    }

    pub fn intent_provider_handle(&self) -> Arc<dyn AIProvider> {
        self.intent_provider.clone()
    }
}

fn register_current_runtime_services(
    runtime: &mut RuntimeManager,
    state_root: &Path,
    statememory_paths: StateMemoryPaths,
    ai_provider: Arc<dyn AIProvider>,
) {
    let event_bus = runtime.event_bus();

    runtime.register(Box::new(Logger::new(vec![Box::new(StdoutSink::new())])));
    runtime.register(Box::new(MachineProfileRuntimeService::with_state_root(
        state_root,
    )));
    runtime.register(Box::new(SoftwareInventoryRuntimeService::with_state_root(
        state_root,
    )));
    runtime.register(Box::new(
        ConsumerCapabilityRuntimeService::new_default_with_event_bus(Some(event_bus.clone())),
    ));
    runtime.register(Box::new(HardwareCapabilityRuntimeService::new(
        Box::new(FileCapabilityProfileStore::from_state_directory(state_root)),
        Box::new(FileApprovedBudgetStore::from_state_directory(state_root)),
        Some(event_bus.clone()),
    )));
    runtime.register(Box::new(ProfileRuntimeService::new(
        Box::new(FileAutomationSettingsStore::from_state_directory(
            state_root,
        )),
        Some(event_bus),
    )));
    runtime.register(Box::new(StateMemoryRuntimeService::with_paths(
        statememory_paths,
    )));
    runtime.register(Box::new(AIService::new(ai_provider)));
}

#[cfg(test)]
pub(crate) struct RuntimeHostConfig {
    pub state_root: PathBuf,
    pub statememory_paths: StateMemoryPaths,
}

#[cfg(test)]
fn prepare_configured_paths(config: &RuntimeHostConfig) -> Result<(), RuntimeError> {
    create_directory(&config.state_root, "BEAR state root")?;
    create_parent_directory(&config.statememory_paths.snapshot, "StateMemory snapshot")?;
    create_parent_directory(
        &config.statememory_paths.live_socket,
        "StateMemory live socket",
    )?;
    create_parent_directory(
        &config.statememory_paths.provenance_socket,
        "StateMemory provenance socket",
    )?;
    Ok(())
}

#[cfg(test)]
fn create_parent_directory(path: &Path, label: &str) -> Result<(), RuntimeError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        create_directory(parent, label)?;
    }
    Ok(())
}

#[cfg(test)]
fn create_directory(path: &Path, label: &str) -> Result<(), RuntimeError> {
    std::fs::create_dir_all(path).map_err(|error| {
        RuntimeError::IOError(format!(
            "unable to create configured {label} '{}': {error}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}
