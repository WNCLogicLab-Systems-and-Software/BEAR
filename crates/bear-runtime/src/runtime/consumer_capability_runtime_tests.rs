use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::RuntimeError;
use super::consumer_capability_runtime::{
    CONSUMER_CAPABILITY_SERVICE_NAME, ConsumerCapabilityAccess, ConsumerCapabilityRuntimeService,
    ConsumerLauncher, SteamInventoryProvider,
};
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
const SKYRIM_VR: &[u8] = include_bytes!("../../testdata/steam/appmanifest-skyrim-vr-installed.acf");

#[test]
fn consumer_service_initializes_without_scanning_or_launching() {
    let scans = Arc::new(Mutex::new(0usize));
    let launches = Arc::new(Mutex::new(Vec::new()));
    let mut service = ConsumerCapabilityRuntimeService::with_sources(
        Box::new(FakeInventoryProvider::new(ready_scan(), scans.clone())),
        Box::new(FakeLauncher {
            launches: launches.clone(),
        }),
    );

    service.initialize().unwrap();

    assert_eq!(service.name(), CONSUMER_CAPABILITY_SERVICE_NAME);
    assert_eq!(*scans.lock().unwrap(), 0);
    assert!(launches.lock().unwrap().is_empty());
}

#[test]
fn application_status_reuses_registered_software_inventory() {
    let mut runtime = runtime_with_consumer(ready_scan());
    register_software_inventory(&mut runtime, software_inventory(true));

    let rendered = runtime.application_status("Steam").unwrap();

    assert!(rendered.contains("Application: Steam"));
    assert!(rendered.contains("Status: available"));
    assert!(rendered.contains("BEAR software inventory"));
}

#[test]
fn missing_or_unknown_application_does_not_fall_back_to_path_execution() {
    let mut runtime = runtime_with_consumer(ready_scan());
    register_software_inventory(&mut runtime, software_inventory(true));

    for target in ["bash", "/tmp/evil", "/usr/bin/steam"] {
        let error = runtime.application_status(target).unwrap_err();
        assert!(matches!(error, RuntimeError::PermissionDenied(_)));
    }
}

#[test]
fn steam_status_and_libraries_are_metadata_integration_reads() {
    let runtime = runtime_with_consumer(ready_scan());

    let status = runtime.steam_status().unwrap();
    let libraries = runtime.steam_libraries().unwrap();

    assert!(status.contains("STEAM INTEGRATION STATUS"));
    assert!(status.contains("Inventory: complete"));
    assert!(libraries.contains("Paths: hidden"));
}

#[test]
fn game_status_renders_installed_without_exposing_path_or_model_execution_material() {
    let runtime = runtime_with_consumer(ready_scan());
    let rendered = runtime
        .game_status("The Elder Scrolls V: Skyrim Special Edition")
        .unwrap();

    assert!(rendered.contains("Status: installed"));
    assert!(rendered.contains("The Elder Scrolls V: Skyrim Special Edition"));
    assert!(!rendered.contains("/home/"));
    assert!(!rendered.contains("/mnt/"));
    assert!(!rendered.contains("-applaunch"));
}

#[test]
fn ambiguous_game_status_is_explicit_and_never_guessed() {
    let runtime = runtime_with_consumer(ready_scan());
    let rendered = runtime.game_status("Skyrim").unwrap();

    assert!(rendered.contains("Status: ambiguous"));
    assert!(rendered.contains("Skyrim Special Edition"));
    assert!(rendered.contains("Skyrim VR"));
}

#[test]
fn incomplete_inventory_renders_unknown_not_not_installed() {
    let runtime = runtime_with_consumer(incomplete_scan());
    let rendered = runtime.game_status("Fallout 4").unwrap();

    assert!(rendered.contains("Status: unknown / inventory incomplete"));
    assert!(!rendered.contains("Status: not installed"));
}

#[test]
fn application_launch_requires_authorized_user_action_and_available_software_record() {
    let launches = Arc::new(Mutex::new(Vec::new()));
    let mut runtime = runtime_with_consumer_and_launcher(ready_scan(), launches.clone());
    register_software_inventory(&mut runtime, software_inventory(true));
    let action = authorize_user_action(
        OperationId::ApplicationLaunch,
        "Steam",
        "Open Steam for me.",
    )
    .unwrap();

    let rendered = runtime.application_launch(action).unwrap();

    assert!(rendered.contains("Launch requested: Steam"));
    assert_eq!(launches.lock().unwrap().as_slice(), &["application:Steam"]);
}

#[test]
fn unavailable_steam_software_record_blocks_application_launch() {
    let launches = Arc::new(Mutex::new(Vec::new()));
    let mut runtime = runtime_with_consumer_and_launcher(ready_scan(), launches.clone());
    register_software_inventory(&mut runtime, software_inventory(false));
    let action = authorize_user_action(
        OperationId::ApplicationLaunch,
        "Steam",
        "Open Steam for me.",
    )
    .unwrap();

    let error = runtime.application_launch(action).unwrap_err();

    assert!(matches!(error, RuntimeError::PermissionDenied(_)));
    assert!(launches.lock().unwrap().is_empty());
}

#[test]
fn game_launch_requires_complete_unique_launchable_record() {
    let launches = Arc::new(Mutex::new(Vec::new()));
    let mut runtime = runtime_with_consumer_and_launcher(ready_scan(), launches.clone());
    let action = authorize_user_action(
        OperationId::GameLaunch,
        "The Elder Scrolls V: Skyrim Special Edition",
        "Launch The Elder Scrolls V: Skyrim Special Edition",
    )
    .unwrap();

    runtime.game_launch(action).unwrap();

    assert_eq!(launches.lock().unwrap().as_slice(), &["game:489830"]);
}

#[test]
fn ambiguous_or_incomplete_game_never_reaches_launcher() {
    for (scan, target, turn) in [
        (ready_scan(), "Skyrim", "Launch Skyrim"),
        (incomplete_scan(), "Fallout 4", "Launch Fallout 4"),
    ] {
        let launches = Arc::new(Mutex::new(Vec::new()));
        let mut runtime = runtime_with_consumer_and_launcher(scan, launches.clone());
        let action = authorize_user_action(OperationId::GameLaunch, target, turn).unwrap();
        let error = runtime.game_launch(action).unwrap_err();
        assert!(matches!(error, RuntimeError::PermissionDenied(_)));
        assert!(launches.lock().unwrap().is_empty());
    }
}

struct FakeInventoryProvider {
    scan: SteamScanResult,
    scans: Arc<Mutex<usize>>,
}

impl FakeInventoryProvider {
    fn new(scan: SteamScanResult, scans: Arc<Mutex<usize>>) -> Self {
        Self { scan, scans }
    }
}

impl SteamInventoryProvider for FakeInventoryProvider {
    fn scan(&self) -> SteamScanResult {
        *self.scans.lock().unwrap() += 1;
        self.scan.clone()
    }
}

struct FakeLauncher {
    launches: Arc<Mutex<Vec<String>>>,
}

impl ConsumerLauncher for FakeLauncher {
    fn launch_application(
        &self,
        application: KnownApplication,
    ) -> Result<LaunchOutcome, RuntimeError> {
        self.launches
            .lock()
            .unwrap()
            .push(format!("application:{}", application.label()));
        Ok(LaunchOutcome { process_id: 101 })
    }

    fn launch_game(&self, game: &LaunchableSteamGame) -> Result<LaunchOutcome, RuntimeError> {
        self.launches
            .lock()
            .unwrap()
            .push(format!("game:{}", game.app_id()));
        Ok(LaunchOutcome { process_id: 202 })
    }
}

fn runtime_with_consumer(scan: SteamScanResult) -> RuntimeManager {
    runtime_with_consumer_and_launcher(scan, Arc::new(Mutex::new(Vec::new())))
}

fn runtime_with_consumer_and_launcher(
    scan: SteamScanResult,
    launches: Arc<Mutex<Vec<String>>>,
) -> RuntimeManager {
    let mut runtime = RuntimeManager::new();
    let mut consumer = ConsumerCapabilityRuntimeService::with_sources(
        Box::new(FakeInventoryProvider::new(scan, Arc::new(Mutex::new(0)))),
        Box::new(FakeLauncher { launches }),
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

fn register_software_inventory(runtime: &mut RuntimeManager, inventory: SoftwareInventory) {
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

fn software_inventory(steam_available: bool) -> SoftwareInventory {
    SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: 100,
        package_managers: SoftwareSection::unavailable("not needed"),
        tools: SoftwareSection::available(vec![
            SoftwareTool::new(
                SoftwareToolId::Steam,
                "Steam",
                if steam_available {
                    Some("available")
                } else {
                    None
                },
                steam_available,
            )
            .unwrap(),
        ]),
        proton: SoftwareSection::unavailable("not needed"),
    }
}

fn ready_scan() -> SteamScanResult {
    let special = parse_steam_app_manifest(SKYRIM, 489830, true).unwrap();
    let vr = parse_steam_app_manifest(SKYRIM_VR, 611670, true).unwrap();
    SteamScanResult {
        integration_state: SteamIntegrationState::Ready,
        library_count: 2,
        readable_library_count: 2,
        inventory: SteamInventory::new(SteamInventoryCompleteness::Complete, vec![special, vr]),
    }
}

fn incomplete_scan() -> SteamScanResult {
    SteamScanResult {
        integration_state: SteamIntegrationState::Incomplete,
        library_count: 2,
        readable_library_count: 1,
        inventory: SteamInventory::new(SteamInventoryCompleteness::Incomplete, vec![]),
    }
}
