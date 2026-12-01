use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::RuntimeError;
use super::consumer_capability_runtime::{
    ConsumerCapabilityAccess, ConsumerCapabilityRuntimeService, ConsumerLauncher,
    SteamInventoryProvider,
};
use super::event_bus::EventBus;
use super::events::{EventListener, RuntimeEvent};
use super::known_application::KnownApplication;
use super::linux_steam_adapter::{LaunchOutcome, SteamIntegrationState, SteamScanResult};
use super::manager::RuntimeManager;
use super::operation_registry::OperationId;
use super::service::RuntimeService;
use super::software_inventory::{
    SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection, SoftwareTool,
    SoftwareToolId,
};
use super::software_inventory_runtime::SoftwareInventoryRuntimeService;
use super::software_inventory_service::{SoftwareClock, SoftwareInventoryService, SoftwareProbe};
use super::software_inventory_store::SoftwareInventoryStore;
use super::steam_inventory::{
    LaunchableSteamGame, SteamInventory, SteamInventoryCompleteness, parse_steam_app_manifest,
};
use super::user_action_authority::authorize_user_action;

const SKYRIM: &[u8] = include_bytes!("../../testdata/steam/appmanifest-skyrim-installed.acf");

#[test]
fn statememory_offline_does_not_block_otherwise_authorized_application_launch() {
    let launches = Arc::new(Mutex::new(Vec::new()));
    let mut runtime = runtime_with_consumer(None, launches.clone(), false);
    register_software_inventory(&mut runtime);
    let action = authorize_user_action(
        OperationId::ApplicationLaunch,
        "Steam",
        "Open Steam for me.",
    )
    .unwrap();

    let result = runtime.application_launch(action).unwrap();

    assert!(result.contains("Outcome: succeeded"));
    assert_eq!(launches.lock().unwrap().as_slice(), &["application:Steam"]);
}

#[test]
fn statememory_offline_does_not_block_otherwise_authorized_game_launch() {
    let launches = Arc::new(Mutex::new(Vec::new()));
    let mut runtime = runtime_with_consumer(None, launches.clone(), false);
    let action = authorize_user_action(
        OperationId::GameLaunch,
        "The Elder Scrolls V: Skyrim Special Edition",
        "Launch The Elder Scrolls V: Skyrim Special Edition",
    )
    .unwrap();

    let result = runtime.game_launch(action).unwrap();

    assert!(result.contains("Outcome: succeeded"));
    assert_eq!(launches.lock().unwrap().as_slice(), &["game:489830"]);
}

#[test]
fn successful_launch_emits_curated_runtime_event_only_after_spawn_succeeds() {
    let bus = Arc::new(EventBus::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    bus.subscribe(Arc::new(RecordingListener {
        events: events.clone(),
    }));
    let launches = Arc::new(Mutex::new(Vec::new()));
    let mut runtime = runtime_with_consumer(Some(bus), launches, false);
    register_software_inventory(&mut runtime);
    let action = authorize_user_action(
        OperationId::ApplicationLaunch,
        "Steam",
        "Open Steam for me.",
    )
    .unwrap();

    runtime.application_launch(action).unwrap();

    let events = events.lock().unwrap();
    assert!(events.iter().any(|event| matches!(
        event,
        RuntimeEvent::ApplicationLaunchSucceeded {
            application,
            authority
        } if application == "steam" && authority == "explicit-user-request"
    )));
}

#[test]
fn failed_spawn_emits_no_success_provenance_event() {
    let bus = Arc::new(EventBus::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    bus.subscribe(Arc::new(RecordingListener {
        events: events.clone(),
    }));
    let launches = Arc::new(Mutex::new(Vec::new()));
    let mut runtime = runtime_with_consumer(Some(bus), launches, true);
    register_software_inventory(&mut runtime);
    let action = authorize_user_action(
        OperationId::ApplicationLaunch,
        "Steam",
        "Open Steam for me.",
    )
    .unwrap();

    assert!(runtime.application_launch(action).is_err());

    assert!(!events.lock().unwrap().iter().any(|event| matches!(
        event,
        RuntimeEvent::ApplicationLaunchSucceeded { .. } | RuntimeEvent::GameLaunchSucceeded { .. }
    )));
}

#[test]
fn game_success_event_appid_originates_from_launchable_record() {
    let bus = Arc::new(EventBus::new());
    let events = Arc::new(Mutex::new(Vec::new()));
    bus.subscribe(Arc::new(RecordingListener {
        events: events.clone(),
    }));
    let launches = Arc::new(Mutex::new(Vec::new()));
    let mut runtime = runtime_with_consumer(Some(bus), launches, false);
    let action = authorize_user_action(
        OperationId::GameLaunch,
        "The Elder Scrolls V: Skyrim Special Edition",
        "Launch The Elder Scrolls V: Skyrim Special Edition",
    )
    .unwrap();

    runtime.game_launch(action).unwrap();

    assert!(events.lock().unwrap().iter().any(|event| matches!(
        event,
        RuntimeEvent::GameLaunchSucceeded {
            app_id: 489830,
            source,
            authority,
            ..
        } if source == "steam" && authority == "explicit-user-request"
    )));
}

#[derive(Clone)]
struct RecordingListener {
    events: Arc<Mutex<Vec<RuntimeEvent>>>,
}

impl EventListener for RecordingListener {
    fn on_event(&self, event: &RuntimeEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

struct StaticScanner;
impl SteamInventoryProvider for StaticScanner {
    fn scan(&self) -> SteamScanResult {
        let game = parse_steam_app_manifest(SKYRIM, 489830, true).unwrap();
        SteamScanResult {
            integration_state: SteamIntegrationState::Ready,
            library_count: 1,
            readable_library_count: 1,
            inventory: SteamInventory::new(SteamInventoryCompleteness::Complete, vec![game]),
        }
    }
}

struct FakeLauncher {
    launches: Arc<Mutex<Vec<String>>>,
    fail: bool,
}

impl ConsumerLauncher for FakeLauncher {
    fn launch_application(
        &self,
        application: KnownApplication,
    ) -> Result<LaunchOutcome, RuntimeError> {
        if self.fail {
            return Err(RuntimeError::ResourceUnavailable(
                "synthetic launch failure".to_string(),
            ));
        }
        self.launches
            .lock()
            .unwrap()
            .push(format!("application:{}", application.label()));
        Ok(LaunchOutcome { process_id: 101 })
    }

    fn launch_game(&self, game: &LaunchableSteamGame) -> Result<LaunchOutcome, RuntimeError> {
        if self.fail {
            return Err(RuntimeError::ResourceUnavailable(
                "synthetic launch failure".to_string(),
            ));
        }
        self.launches
            .lock()
            .unwrap()
            .push(format!("game:{}", game.app_id()));
        Ok(LaunchOutcome { process_id: 202 })
    }
}

fn runtime_with_consumer(
    event_bus: Option<Arc<EventBus>>,
    launches: Arc<Mutex<Vec<String>>>,
    fail: bool,
) -> RuntimeManager {
    let mut runtime = RuntimeManager::new();
    let mut consumer = ConsumerCapabilityRuntimeService::with_sources_and_event_bus(
        Box::new(StaticScanner),
        Box::new(FakeLauncher { launches, fail }),
        event_bus,
    );
    consumer.initialize().unwrap();
    runtime.register(Box::new(consumer));
    runtime
}

struct StaticProbe(Arc<Mutex<VecDeque<Result<SoftwareInventory, RuntimeError>>>>);
impl SoftwareProbe for StaticProbe {
    fn probe(&self, _captured_at_unix_seconds: u64) -> Result<SoftwareInventory, RuntimeError> {
        self.0.lock().unwrap().pop_front().unwrap()
    }
}

#[derive(Default)]
struct MemoryStore(Arc<Mutex<Option<SoftwareInventory>>>);
impl SoftwareInventoryStore for MemoryStore {
    fn load(&self) -> Result<Option<SoftwareInventory>, RuntimeError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save(&self, inventory: &SoftwareInventory) -> Result<(), RuntimeError> {
        *self.0.lock().unwrap() = Some(inventory.clone());
        Ok(())
    }
}

struct FixedClock;
impl SoftwareClock for FixedClock {
    fn now_unix_seconds(&self) -> u64 {
        100
    }
}

fn register_software_inventory(runtime: &mut RuntimeManager) {
    let inventory = SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: 100,
        package_managers: SoftwareSection::unavailable("not needed"),
        tools: SoftwareSection::available(vec![
            SoftwareTool::new(SoftwareToolId::Steam, "Steam", Some("available"), true).unwrap(),
        ]),
        proton: SoftwareSection::unavailable("not needed"),
    };
    let service = SoftwareInventoryService::new(
        Box::new(StaticProbe(Arc::new(Mutex::new(
            vec![Ok(inventory)].into(),
        )))),
        Box::new(MemoryStore::default()),
        Box::new(FixedClock),
    );
    let mut service = SoftwareInventoryRuntimeService::with_service(service);
    service.initialize().unwrap();
    runtime.register(Box::new(service));
}
