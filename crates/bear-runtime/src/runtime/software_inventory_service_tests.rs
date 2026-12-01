use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::error::RuntimeError;
use super::software_inventory::{
    InstalledPackage, PackageManagerInventory, PackageManagerKind, ProtonInstallation,
    SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection, SoftwareTool,
    SoftwareToolId,
};
use super::software_inventory_service::{
    SOFTWARE_INVENTORY_MAX_AGE_SECONDS, SoftwareClock, SoftwareInventoryRefresh,
    SoftwareInventoryService, SoftwareProbe,
};
use super::software_inventory_store::SoftwareInventoryStore;

#[derive(Default)]
struct ProbeState {
    calls: usize,
    results: VecDeque<Result<SoftwareInventory, RuntimeError>>,
}

struct FakeProbe {
    state: Arc<Mutex<ProbeState>>,
}

impl SoftwareProbe for FakeProbe {
    fn probe(&self, _captured_at_unix_seconds: u64) -> Result<SoftwareInventory, RuntimeError> {
        let mut state = self.state.lock().unwrap();
        state.calls += 1;
        state
            .results
            .pop_front()
            .expect("a fake probe result must be configured")
    }
}

#[derive(Default)]
struct StoreState {
    cached: Option<SoftwareInventory>,
    load_error: Option<RuntimeError>,
    save_error: Option<RuntimeError>,
    load_calls: usize,
    save_calls: usize,
}

struct FakeStore {
    state: Arc<Mutex<StoreState>>,
}

impl SoftwareInventoryStore for FakeStore {
    fn load(&self) -> Result<Option<SoftwareInventory>, RuntimeError> {
        let mut state = self.state.lock().unwrap();
        state.load_calls += 1;
        if let Some(error) = state.load_error.clone() {
            return Err(error);
        }
        Ok(state.cached.clone())
    }

    fn save(&self, inventory: &SoftwareInventory) -> Result<(), RuntimeError> {
        let mut state = self.state.lock().unwrap();
        state.save_calls += 1;
        if let Some(error) = state.save_error.clone() {
            return Err(error);
        }
        state.cached = Some(inventory.clone());
        Ok(())
    }
}

struct FakeClock {
    now: u64,
}

impl SoftwareClock for FakeClock {
    fn now_unix_seconds(&self) -> u64 {
        self.now
    }
}

fn inventory(captured_at: u64, git_version: &str) -> SoftwareInventory {
    SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: captured_at,
        package_managers: SoftwareSection::available(vec![PackageManagerInventory {
            kind: PackageManagerKind::Dpkg,
            manager_version: Some("1.22.15".into()),
            installed_count: 2,
            packages: vec![
                InstalledPackage::new("git", Some(git_version)).unwrap(),
                InstalledPackage::new("private-research-tool", Some("1.0")).unwrap(),
            ],
            truncated: false,
        }]),
        tools: SoftwareSection::available(vec![
            SoftwareTool::new(SoftwareToolId::Git, "Git", Some(git_version), true).unwrap(),
            SoftwareTool::new(SoftwareToolId::Ollama, "Ollama", Some("0.32.5"), true).unwrap(),
        ]),
        proton: SoftwareSection::available(vec![ProtonInstallation::new("Proton 9.0").unwrap()]),
    }
}

fn failed_inventory(captured_at: u64) -> SoftwareInventory {
    SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: captured_at,
        package_managers: SoftwareSection::failed("dpkg unavailable"),
        tools: SoftwareSection::failed("tool scan unavailable"),
        proton: SoftwareSection::failed("Steam roots unavailable"),
    }
}

fn partial_inventory(captured_at: u64) -> SoftwareInventory {
    SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: captured_at,
        package_managers: SoftwareSection::available(vec![PackageManagerInventory {
            kind: PackageManagerKind::Dpkg,
            manager_version: None,
            installed_count: 0,
            packages: Vec::new(),
            truncated: false,
        }]),
        tools: SoftwareSection::failed("version probes timed out"),
        proton: SoftwareSection::unavailable("Steam not installed"),
    }
}

fn service(
    now: u64,
    cached: Option<SoftwareInventory>,
    probe_results: Vec<Result<SoftwareInventory, RuntimeError>>,
) -> (
    SoftwareInventoryService,
    Arc<Mutex<ProbeState>>,
    Arc<Mutex<StoreState>>,
) {
    let probe_state = Arc::new(Mutex::new(ProbeState {
        calls: 0,
        results: probe_results.into(),
    }));
    let store_state = Arc::new(Mutex::new(StoreState {
        cached,
        ..StoreState::default()
    }));

    let service = SoftwareInventoryService::new(
        Box::new(FakeProbe {
            state: Arc::clone(&probe_state),
        }),
        Box::new(FakeStore {
            state: Arc::clone(&store_state),
        }),
        Box::new(FakeClock { now }),
    );

    (service, probe_state, store_state)
}

#[test]
fn first_boot_probes_saves_and_installs_initial_inventory() {
    let expected = inventory(10_000, "2.45.2");
    let (mut service, probe, store) = service(10_000, None, vec![Ok(expected.clone())]);

    assert_eq!(
        service.initialize().unwrap(),
        SoftwareInventoryRefresh::CreatedInitialInventory
    );
    assert_eq!(service.active().unwrap(), &expected);
    assert_eq!(probe.lock().unwrap().calls, 1);
    assert_eq!(store.lock().unwrap().save_calls, 1);
    assert_eq!(store.lock().unwrap().cached, Some(expected));
}

#[test]
fn invalid_cache_load_falls_back_to_probe_and_keeps_warning() {
    let expected = inventory(50_000, "2.45.2");
    let (mut service, probe, store) = service(50_000, None, vec![Ok(expected.clone())]);
    store.lock().unwrap().load_error = Some(RuntimeError::IOError(
        "invalid software inventory cache".into(),
    ));

    assert_eq!(
        service.initialize().unwrap(),
        SoftwareInventoryRefresh::CreatedInitialInventory
    );
    assert_eq!(service.active().unwrap(), &expected);
    assert!(
        service
            .warning()
            .unwrap()
            .contains("invalid software inventory cache")
    );
    assert_eq!(probe.lock().unwrap().calls, 1);
    assert_eq!(store.lock().unwrap().save_calls, 1);
}

#[test]
fn cache_younger_than_twenty_four_hours_is_reused_without_probing() {
    let now = 100_000;
    let cached = inventory(now - SOFTWARE_INVENTORY_MAX_AGE_SECONDS + 1, "2.45.2");
    let (mut service, probe, store) = service(now, Some(cached.clone()), Vec::new());

    assert_eq!(
        service.initialize().unwrap(),
        SoftwareInventoryRefresh::ReusedFreshCache
    );
    assert_eq!(service.active().unwrap(), &cached);
    assert_eq!(probe.lock().unwrap().calls, 0);
    assert_eq!(store.lock().unwrap().save_calls, 0);
}

#[test]
fn cache_at_exact_twenty_four_hour_boundary_is_refreshed() {
    let now = 200_000;
    let cached = inventory(now - SOFTWARE_INVENTORY_MAX_AGE_SECONDS, "2.45.2");
    let replacement = inventory(now, "2.46.0");
    let (mut service, probe, store) = service(now, Some(cached), vec![Ok(replacement.clone())]);

    assert_eq!(
        service.initialize().unwrap(),
        SoftwareInventoryRefresh::RefreshedStaleCache
    );
    assert_eq!(service.active().unwrap(), &replacement);
    assert_eq!(probe.lock().unwrap().calls, 1);
    assert_eq!(store.lock().unwrap().save_calls, 1);
}

#[test]
fn manual_refresh_always_probes_and_replaces_after_save() {
    let now = 300_000;
    let cached = inventory(now - 10, "2.45.2");
    let replacement = inventory(now, "2.46.0");
    let (mut service, probe, store) = service(now, Some(cached), vec![Ok(replacement.clone())]);

    assert_eq!(
        service.initialize().unwrap(),
        SoftwareInventoryRefresh::ReusedFreshCache
    );
    assert_eq!(
        service.refresh().unwrap(),
        SoftwareInventoryRefresh::RefreshedOnRequest
    );
    assert_eq!(service.active().unwrap(), &replacement);
    assert_eq!(probe.lock().unwrap().calls, 1);
    assert_eq!(store.lock().unwrap().save_calls, 1);
}

#[test]
fn stale_startup_probe_failure_retains_cached_authority_with_warning() {
    let now = 400_000;
    let cached = inventory(now - SOFTWARE_INVENTORY_MAX_AGE_SECONDS, "2.45.2");
    let (mut service, probe, store) = service(
        now,
        Some(cached.clone()),
        vec![Err(RuntimeError::ResourceUnavailable(
            "package commands timed out".into(),
        ))],
    );

    assert_eq!(
        service.initialize().unwrap(),
        SoftwareInventoryRefresh::ReusedCacheAfterRefreshFailure
    );
    assert_eq!(service.active().unwrap(), &cached);
    assert!(service.warning().unwrap().contains("timed out"));
    assert_eq!(probe.lock().unwrap().calls, 1);
    assert_eq!(store.lock().unwrap().save_calls, 0);
}

#[test]
fn stale_startup_save_failure_retains_cached_authority_with_warning() {
    let now = 500_000;
    let cached = inventory(now - SOFTWARE_INVENTORY_MAX_AGE_SECONDS, "2.45.2");
    let replacement = inventory(now, "2.46.0");
    let (mut service, probe, store) = service(now, Some(cached.clone()), vec![Ok(replacement)]);
    store.lock().unwrap().save_error =
        Some(RuntimeError::IOError("cache device is read-only".into()));

    assert_eq!(
        service.initialize().unwrap(),
        SoftwareInventoryRefresh::ReusedCacheAfterRefreshFailure
    );
    assert_eq!(service.active().unwrap(), &cached);
    assert!(service.warning().unwrap().contains("read-only"));
    assert_eq!(probe.lock().unwrap().calls, 1);
    assert_eq!(store.lock().unwrap().save_calls, 1);
}

#[test]
fn failed_manual_refresh_returns_real_error_and_preserves_authority() {
    let now = 600_000;
    let cached = inventory(now - 10, "2.45.2");
    let (mut service, probe, store) = service(
        now,
        Some(cached.clone()),
        vec![Err(RuntimeError::ResourceUnavailable(
            "dpkg-query failed".into(),
        ))],
    );

    service.initialize().unwrap();
    let error = service.refresh().unwrap_err();

    assert!(error.to_string().contains("dpkg-query failed"));
    assert_eq!(service.active().unwrap(), &cached);
    assert_eq!(
        service.last_refresh(),
        Some(SoftwareInventoryRefresh::ReusedFreshCache)
    );
    assert!(service.warning().unwrap().contains("dpkg-query failed"));
    assert_eq!(probe.lock().unwrap().calls, 1);
    assert_eq!(store.lock().unwrap().save_calls, 0);
}

#[test]
fn first_boot_with_no_useful_sections_returns_real_failure() {
    let now = 700_000;
    let (mut service, probe, store) = service(now, None, vec![Ok(failed_inventory(now))]);

    let error = service.initialize().unwrap_err();

    assert!(error.to_string().contains("no useful sections"));
    assert!(service.active().is_err());
    assert_eq!(probe.lock().unwrap().calls, 1);
    assert_eq!(store.lock().unwrap().save_calls, 0);
}

#[test]
fn first_boot_accepts_partial_inventory_and_preserves_section_states() {
    let now = 800_000;
    let expected = partial_inventory(now);
    let (mut service, probe, store) = service(now, None, vec![Ok(expected.clone())]);

    service.initialize().unwrap();

    assert_eq!(service.active().unwrap(), &expected);
    assert_eq!(service.active().unwrap().available_section_count(), 1);
    assert_eq!(probe.lock().unwrap().calls, 1);
    assert_eq!(store.lock().unwrap().save_calls, 1);
}

#[test]
fn renderers_are_bounded_and_do_not_expose_full_package_names() {
    let now = 900_000;
    let cached = inventory(now - 30, "2.45.2");
    let (mut service, _, _) = service(now, Some(cached), Vec::new());
    service.initialize().unwrap();

    let status = service.render_status().unwrap();
    let inventory = service.render_inventory().unwrap();

    assert!(status.contains("SOFTWARE INVENTORY STATUS"));
    assert!(status.contains("reused fresh cache"));
    assert!(inventory.contains("Dpkg"));
    assert!(inventory.contains("Git"));
    assert!(inventory.contains("2.45.2"));
    assert!(inventory.contains("Proton 9.0"));
    assert!(!inventory.contains("private-research-tool"));
    assert!(status.len() <= 16_384);
    assert!(inventory.len() <= 16_384);
}
