use std::any::Any;
use std::sync::Arc;

use super::RuntimeError;
use super::event_bus::EventBus;
use super::events::RuntimeEvent;
use super::health::HealthStatus;
use super::known_application::{
    ApplicationPresence, KnownApplication, known_application_status, resolve_known_application,
};
use super::linux_steam_adapter::{
    LaunchOutcome, SteamMetadataScanner, SteamScanResult, TrustedSteamLauncher,
};
use super::manager::RuntimeManager;
use super::operation_registry::OperationId;
use super::service::{RestartPolicy, RuntimeService};
use super::software_inventory_runtime::{SOFTWARE_INVENTORY_SERVICE_NAME, SoftwareInventoryAccess};
use super::steam_inventory::{GameLookupResult, LaunchableSteamGame};
use super::user_action_authority::AuthorizedUserAction;

pub const CONSUMER_CAPABILITY_SERVICE_NAME: &str = "ConsumerCapabilityService";
const EXPLICIT_USER_AUTHORITY: &str = "explicit-user-request";

pub trait SteamInventoryProvider: Send + Sync {
    fn scan(&self) -> SteamScanResult;
}

impl SteamInventoryProvider for SteamMetadataScanner {
    fn scan(&self) -> SteamScanResult {
        SteamMetadataScanner::scan(self)
    }
}

pub trait ConsumerLauncher: Send + Sync {
    fn launch_application(
        &self,
        application: KnownApplication,
    ) -> Result<LaunchOutcome, RuntimeError>;
    fn launch_game(&self, game: &LaunchableSteamGame) -> Result<LaunchOutcome, RuntimeError>;
}

impl ConsumerLauncher for TrustedSteamLauncher {
    fn launch_application(
        &self,
        application: KnownApplication,
    ) -> Result<LaunchOutcome, RuntimeError> {
        TrustedSteamLauncher::launch_application(self, application)
    }

    fn launch_game(&self, game: &LaunchableSteamGame) -> Result<LaunchOutcome, RuntimeError> {
        TrustedSteamLauncher::launch_game(self, game)
    }
}

pub struct ConsumerCapabilityRuntimeService {
    scanner: Box<dyn SteamInventoryProvider>,
    launcher: Box<dyn ConsumerLauncher>,
    event_bus: Option<Arc<EventBus>>,
    health: HealthStatus,
}

impl ConsumerCapabilityRuntimeService {
    pub fn new_default() -> Self {
        Self::new_default_with_event_bus(None)
    }

    pub fn new_default_with_event_bus(event_bus: Option<Arc<EventBus>>) -> Self {
        Self::with_sources_and_event_bus(
            Box::new(SteamMetadataScanner::new()),
            Box::new(TrustedSteamLauncher::new()),
            event_bus,
        )
    }

    pub fn with_sources(
        scanner: Box<dyn SteamInventoryProvider>,
        launcher: Box<dyn ConsumerLauncher>,
    ) -> Self {
        Self::with_sources_and_event_bus(scanner, launcher, None)
    }

    pub fn with_sources_and_event_bus(
        scanner: Box<dyn SteamInventoryProvider>,
        launcher: Box<dyn ConsumerLauncher>,
        event_bus: Option<Arc<EventBus>>,
    ) -> Self {
        Self {
            scanner,
            launcher,
            event_bus,
            health: HealthStatus::Initializing,
        }
    }

    fn scan(&self) -> SteamScanResult {
        self.scanner.scan()
    }

    fn launch_application(
        &self,
        application: KnownApplication,
    ) -> Result<LaunchOutcome, RuntimeError> {
        let outcome = self.launcher.launch_application(application)?;
        if let Some(event_bus) = &self.event_bus {
            event_bus.publish(&RuntimeEvent::ApplicationLaunchSucceeded {
                application: application.label().to_ascii_lowercase(),
                authority: EXPLICIT_USER_AUTHORITY.to_string(),
            });
        }
        Ok(outcome)
    }

    fn launch_game(&self, game: &LaunchableSteamGame) -> Result<LaunchOutcome, RuntimeError> {
        let outcome = self.launcher.launch_game(game)?;
        if let Some(event_bus) = &self.event_bus {
            event_bus.publish(&RuntimeEvent::GameLaunchSucceeded {
                game: game.name().to_string(),
                source: "steam".to_string(),
                app_id: game.app_id(),
                authority: EXPLICIT_USER_AUTHORITY.to_string(),
            });
        }
        Ok(outcome)
    }
}

impl Default for ConsumerCapabilityRuntimeService {
    fn default() -> Self {
        Self::new_default()
    }
}

impl RuntimeService for ConsumerCapabilityRuntimeService {
    fn as_any(&self) -> &(dyn Any + 'static) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + 'static) {
        self
    }

    fn initialize(&mut self) -> Result<(), RuntimeError> {
        // Startup is intentionally side-effect free: no Steam scan and no process launch.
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
        CONSUMER_CAPABILITY_SERVICE_NAME
    }

    fn dependencies(&self) -> Vec<&'static str> {
        vec![SOFTWARE_INVENTORY_SERVICE_NAME]
    }

    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::OnFailure
    }
}

pub trait ConsumerCapabilityAccess {
    fn application_status(&self, target: &str) -> Result<String, RuntimeError>;
    fn steam_status(&self) -> Result<String, RuntimeError>;
    fn steam_libraries(&self) -> Result<String, RuntimeError>;
    fn game_status(&self, target: &str) -> Result<String, RuntimeError>;
    fn application_launch(&mut self, action: AuthorizedUserAction) -> Result<String, RuntimeError>;
    fn game_launch(&mut self, action: AuthorizedUserAction) -> Result<String, RuntimeError>;
}

impl ConsumerCapabilityAccess for RuntimeManager {
    fn application_status(&self, target: &str) -> Result<String, RuntimeError> {
        let application = resolve_known_application(target).ok_or_else(|| {
            RuntimeError::PermissionDenied(
                "application target is not in the trusted known-application registry".to_string(),
            )
        })?;
        let inventory = self.software_inventory_active()?;
        Ok(known_application_status(inventory, application).render())
    }

    fn steam_status(&self) -> Result<String, RuntimeError> {
        Ok(consumer_service(self)?.scan().render_status())
    }

    fn steam_libraries(&self) -> Result<String, RuntimeError> {
        Ok(consumer_service(self)?.scan().render_libraries())
    }

    fn game_status(&self, target: &str) -> Result<String, RuntimeError> {
        let scan = consumer_service(self)?.scan();
        Ok(render_game_lookup(
            target,
            scan.inventory.lookup_game(target),
        ))
    }

    fn application_launch(&mut self, action: AuthorizedUserAction) -> Result<String, RuntimeError> {
        if action.operation != OperationId::ApplicationLaunch {
            return Err(RuntimeError::PermissionDenied(
                "authorized action does not permit application.launch".to_string(),
            ));
        }
        let application = resolve_known_application(&action.target).ok_or_else(|| {
            RuntimeError::PermissionDenied(
                "application target is not in the trusted known-application registry".to_string(),
            )
        })?;
        let inventory = self.software_inventory_active()?.clone();
        let status = known_application_status(&inventory, application);
        if status.presence != ApplicationPresence::Available {
            return Err(RuntimeError::PermissionDenied(
                "trusted software inventory does not confirm the application is available"
                    .to_string(),
            ));
        }

        let outcome = consumer_service_mut(self)?.launch_application(application)?;
        Ok(format!(
            "APPLICATION LAUNCH\nLaunch requested: {}\nOutcome: succeeded\nProcess: {}",
            application.label(),
            outcome.process_id
        ))
    }

    fn game_launch(&mut self, action: AuthorizedUserAction) -> Result<String, RuntimeError> {
        if action.operation != OperationId::GameLaunch {
            return Err(RuntimeError::PermissionDenied(
                "authorized action does not permit game.launch".to_string(),
            ));
        }

        let scan = consumer_service(self)?.scan();
        let Some(game) = scan.inventory.resolve_launchable_game(&action.target) else {
            return Err(RuntimeError::PermissionDenied(game_launch_denial(
                &action.target,
                scan.inventory.lookup_game(&action.target),
            )));
        };
        let outcome = consumer_service_mut(self)?.launch_game(&game)?;
        Ok(format!(
            "GAME LAUNCH\nGame: {}\nSource: Steam\nOutcome: succeeded\nProcess: {}",
            game.name(),
            outcome.process_id
        ))
    }
}

fn render_game_lookup(target: &str, result: GameLookupResult) -> String {
    match result {
        GameLookupResult::Found(record) => format!(
            "GAME STATUS\nGame: {}\nStatus: {}\nSource: Steam appmanifest",
            record.name(),
            record.state().label()
        ),
        GameLookupResult::NotInstalled => format!(
            "GAME STATUS\nGame: {}\nStatus: not installed\nSource: complete Steam inventory",
            target.trim()
        ),
        GameLookupResult::Incomplete => format!(
            "GAME STATUS\nGame: {}\nStatus: unknown / inventory incomplete\nSource: Steam inventory",
            target.trim()
        ),
        GameLookupResult::Ambiguous(candidates) => {
            let names = candidates
                .iter()
                .map(|candidate| candidate.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "GAME STATUS\nGame: {}\nStatus: ambiguous\nCandidates: {}\nSource: Steam inventory",
                target.trim(),
                names
            )
        }
    }
}

fn game_launch_denial(target: &str, result: GameLookupResult) -> String {
    match result {
        GameLookupResult::Found(record) => format!(
            "Steam record '{}' is not in a trusted launchable state ({})",
            record.name(),
            record.state().label()
        ),
        GameLookupResult::NotInstalled => format!(
            "no installed Steam game matches '{}' in the complete inventory",
            target.trim()
        ),
        GameLookupResult::Incomplete => {
            "Steam inventory is incomplete, so BEAR cannot establish unique launch authority"
                .to_string()
        }
        GameLookupResult::Ambiguous(_) => format!(
            "Steam game target '{}' is ambiguous; BEAR will not guess an edition",
            target.trim()
        ),
    }
}

fn consumer_service(
    runtime: &RuntimeManager,
) -> Result<&ConsumerCapabilityRuntimeService, RuntimeError> {
    let entry = runtime
        .registry()
        .get(CONSUMER_CAPABILITY_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "consumer capability service is not registered".to_string(),
            )
        })?;
    entry
        .service
        .as_any()
        .downcast_ref::<ConsumerCapabilityRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "registered consumer capability service has an unexpected type".to_string(),
            )
        })
}

fn consumer_service_mut(
    runtime: &mut RuntimeManager,
) -> Result<&mut ConsumerCapabilityRuntimeService, RuntimeError> {
    let entry = runtime
        .registry_mut()
        .get_mut(CONSUMER_CAPABILITY_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "consumer capability service is not registered".to_string(),
            )
        })?;
    entry
        .service
        .as_any_mut()
        .downcast_mut::<ConsumerCapabilityRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "registered consumer capability service has an unexpected type".to_string(),
            )
        })
}
