use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use crate::runtime::capability_store::{
    ApprovedBudgetStore, AutomationSettingsStore, CapabilityProfileStore, FileApprovedBudgetStore,
    FileAutomationSettingsStore, FileCapabilityProfileStore, MAX_CAPABILITY_RECORD_BYTES,
};
use crate::runtime::hardware_capability::{
    CapabilityTier, HardwareCapabilityProfile, ResourceCapability,
};
use crate::runtime::operating_profile::OperatingProfile;
use crate::runtime::profile_automation::{ProfileAutomationSettings, ProfileAutonomy};
use crate::runtime::resource_budget::{
    ApprovedResourceBudget, RESOURCE_BUDGET_RULESET_VERSION, RESOURCE_BUDGET_SCHEMA_VERSION,
    ResourceCapacities,
};

fn isolated_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "workbenchos-capability-store-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}

fn resource(tier: CapabilityTier) -> ResourceCapability {
    ResourceCapability {
        tier,
        proven: Vec::new(),
        missing: Vec::new(),
        explanation: "fixture".to_string(),
        ruleset_version: 1,
    }
}

fn capability() -> HardwareCapabilityProfile {
    HardwareCapabilityProfile {
        schema_version: 1,
        source_fingerprint: "fixture-fingerprint".to_string(),
        source_captured_at_unix_seconds: 10,
        cpu: resource(CapabilityTier::Capable),
        memory: resource(CapabilityTier::Capable),
        gpu: resource(CapabilityTier::Strong),
        storage: resource(CapabilityTier::Capable),
        network: resource(CapabilityTier::Basic),
    }
}

fn approved() -> ApprovedResourceBudget {
    let capacities = ResourceCapacities {
        cpu_units: Some(6),
        memory_bytes: Some(8 * 1024 * 1024 * 1024),
        gpu_memory_bytes: Some(6 * 1024 * 1024 * 1024),
        storage_bytes: Some(50 * 1024 * 1024 * 1024),
        network_mbps: Some(750),
    };
    ApprovedResourceBudget {
        schema_version: RESOURCE_BUDGET_SCHEMA_VERSION,
        ruleset_version: RESOURCE_BUDGET_RULESET_VERSION,
        source_fingerprint: "fixture-fingerprint".to_string(),
        source_captured_at_unix_seconds: 10,
        recommended: capacities.clone(),
        approved: capacities,
        overridden: Default::default(),
        approved_at_unix_seconds: 20,
        evidence: "fixture".to_string(),
    }
}

#[test]
fn missing_records_load_as_none() {
    let root = isolated_root("missing");

    assert_eq!(
        FileCapabilityProfileStore::from_state_directory(&root)
            .load()
            .unwrap(),
        None
    );
    assert_eq!(
        FileApprovedBudgetStore::from_state_directory(&root)
            .load()
            .unwrap(),
        None
    );
    assert_eq!(
        FileAutomationSettingsStore::from_state_directory(&root)
            .load()
            .unwrap(),
        None
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn all_three_records_round_trip_independently() {
    let root = isolated_root("round-trip");
    let capability_store = FileCapabilityProfileStore::from_state_directory(&root);
    let approved_store = FileApprovedBudgetStore::from_state_directory(&root);
    let automation_store = FileAutomationSettingsStore::from_state_directory(&root);
    let settings = ProfileAutomationSettings {
        autonomy: ProfileAutonomy::Automatic,
        active_profile: OperatingProfile::Research,
        ..ProfileAutomationSettings::default()
    };

    capability_store.save(&capability()).unwrap();
    approved_store.save(&approved()).unwrap();
    automation_store.save(&settings).unwrap();

    assert_eq!(capability_store.load().unwrap(), Some(capability()));
    assert_eq!(approved_store.load().unwrap(), Some(approved()));
    assert_eq!(automation_store.load().unwrap(), Some(settings));

    #[cfg(unix)]
    for name in [
        "capability_profile.json",
        "approved_resource_budget.json",
        "profile_automation_settings.json",
    ] {
        assert_eq!(
            fs::metadata(root.join(name)).unwrap().permissions().mode() & 0o077,
            0
        );
    }

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn oversized_record_is_rejected_before_parsing() {
    let root = isolated_root("oversized");
    fs::write(
        root.join("capability_profile.json"),
        vec![b'x'; MAX_CAPABILITY_RECORD_BYTES + 1],
    )
    .unwrap();

    let error = FileCapabilityProfileStore::from_state_directory(&root)
        .load()
        .unwrap_err();
    assert!(error.to_string().contains("exceeds"));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn invalid_utf8_and_json_are_rejected() {
    let root = isolated_root("invalid");
    let path = root.join("approved_resource_budget.json");
    let store = FileApprovedBudgetStore::from_state_directory(&root);

    fs::write(&path, [0xff, 0xfe]).unwrap();
    assert!(store.load().unwrap_err().to_string().contains("UTF-8"));

    fs::write(&path, "not-json").unwrap();
    assert!(store.load().unwrap_err().to_string().contains("invalid"));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unsupported_schema_is_rejected() {
    let root = isolated_root("schema");
    let path = root.join("capability_profile.json");
    let store = FileCapabilityProfileStore::from_state_directory(&root);
    let mut value = capability();
    value.schema_version = 999;
    fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();

    assert!(
        store
            .load()
            .unwrap_err()
            .to_string()
            .contains("unsupported hardware capability schema")
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_validation_preserves_previous_complete_record() {
    let root = isolated_root("preserve");
    let store = FileApprovedBudgetStore::from_state_directory(&root);
    let original = approved();
    store.save(&original).unwrap();

    let mut invalid = approved();
    invalid.schema_version = 999;
    assert!(store.save(&invalid).is_err());
    assert_eq!(store.load().unwrap(), Some(original));

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn capability_store_rejects_linked_and_nonregular_records() {
    let root = isolated_root("unsafe-record");
    let target = root.join("target.json");
    let path = root.join("approved_resource_budget.json");
    let store = FileApprovedBudgetStore::from_state_directory(&root);
    fs::write(&target, serde_json::to_vec(&approved()).unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert!(store.load().is_err());
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(store.load().is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn legacy_temporary_name_is_not_deleted_or_reused() {
    let root = isolated_root("temporary-name");
    let legacy = root.join(format!(
        ".approved_resource_budget.json.{}.tmp",
        std::process::id()
    ));
    fs::write(&legacy, b"unrelated evidence").unwrap();
    let store = FileApprovedBudgetStore::from_state_directory(&root);
    store.save(&approved()).unwrap();
    assert_eq!(store.load().unwrap(), Some(approved()));
    assert_eq!(fs::read(legacy).unwrap(), b"unrelated evidence");
    fs::remove_dir_all(root).unwrap();
}
