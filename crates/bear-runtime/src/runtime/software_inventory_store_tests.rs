use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use super::software_inventory::{
    InstalledPackage, MAX_SOFTWARE_CACHE_BYTES, PackageManagerInventory, PackageManagerKind,
    ProtonInstallation, SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection,
    SoftwareTool, SoftwareToolId,
};
use super::software_inventory_store::{FileSoftwareInventoryStore, SoftwareInventoryStore};

fn isolated_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after Unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "workbenchos-software-inventory-store-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&root).expect("temporary store root should be created");
    root
}

fn inventory(captured_at_unix_seconds: u64, git_version: &str) -> SoftwareInventory {
    SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds,
        package_managers: SoftwareSection::available(vec![PackageManagerInventory {
            kind: PackageManagerKind::Dpkg,
            manager_version: Some("1.22.15".into()),
            installed_count: 1,
            packages: vec![InstalledPackage::new("git", Some(git_version)).unwrap()],
            truncated: false,
        }]),
        tools: SoftwareSection::available(vec![
            SoftwareTool::new(SoftwareToolId::Git, "Git", Some(git_version), true).unwrap(),
        ]),
        proton: SoftwareSection::available(vec![ProtonInstallation::new("Proton 9.0").unwrap()]),
    }
}

#[test]
fn missing_cache_loads_as_none() {
    let root = isolated_root("missing");
    let store = FileSoftwareInventoryStore::from_state_directory(&root);

    assert_eq!(store.load().unwrap(), None);

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn inventory_round_trip_uses_dedicated_owner_only_cache() {
    let root = isolated_root("round-trip");
    let store = FileSoftwareInventoryStore::from_state_directory(&root);
    let expected = inventory(1_000, "2.45.2");

    store.save(&expected).unwrap();

    let cache_path = root.join("software_inventory.json");
    assert_eq!(store.load().unwrap(), Some(expected));
    assert!(cache_path.is_file());
    assert!(!root.join("software_inventory.json.tmp").exists());

    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&cache_path).unwrap().permissions().mode() & 0o077,
        0,
        "software inventory cache must not be group- or world-accessible"
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn oversized_cache_is_rejected_before_json_parsing() {
    let root = isolated_root("oversized");
    fs::write(
        root.join("software_inventory.json"),
        vec![b'x'; usize::try_from(MAX_SOFTWARE_CACHE_BYTES).unwrap() + 1],
    )
    .unwrap();
    let store = FileSoftwareInventoryStore::from_state_directory(&root);

    let error = store.load().unwrap_err();

    assert!(error.to_string().contains("exceeds"));
    assert!(error.to_string().contains("cache limit"));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn invalid_json_and_invalid_utf8_are_rejected() {
    let root = isolated_root("invalid-content");
    let cache_path = root.join("software_inventory.json");
    let store = FileSoftwareInventoryStore::from_state_directory(&root);

    fs::write(&cache_path, "not-json").unwrap();
    assert!(
        store
            .load()
            .unwrap_err()
            .to_string()
            .contains("invalid software inventory cache")
    );

    fs::write(&cache_path, [0xff, 0xfe, 0xfd]).unwrap();
    assert!(
        store
            .load()
            .unwrap_err()
            .to_string()
            .contains("not valid UTF-8")
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unsupported_schema_and_noncanonical_cache_are_rejected() {
    let root = isolated_root("validation");
    let cache_path = root.join("software_inventory.json");
    let store = FileSoftwareInventoryStore::from_state_directory(&root);

    let mut unsupported = inventory(1_000, "2.45.2");
    unsupported.schema_version = 999;
    fs::write(&cache_path, serde_json::to_vec(&unsupported).unwrap()).unwrap();
    assert!(
        store
            .load()
            .unwrap_err()
            .to_string()
            .contains("unsupported software inventory schema")
    );

    let mut noncanonical = inventory(1_000, "2.45.2");
    noncanonical.package_managers.value_mut().unwrap().insert(
        0,
        PackageManagerInventory {
            kind: PackageManagerKind::Snap,
            manager_version: Some("2.71".into()),
            installed_count: 0,
            packages: Vec::new(),
            truncated: false,
        },
    );
    fs::write(&cache_path, serde_json::to_vec(&noncanonical).unwrap()).unwrap();
    assert!(
        store
            .load()
            .unwrap_err()
            .to_string()
            .contains("not in canonical form")
    );

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn invalid_save_preserves_previous_complete_cache() {
    let root = isolated_root("invalid-save");
    let store = FileSoftwareInventoryStore::from_state_directory(&root);
    let original = inventory(1_000, "2.45.2");
    store.save(&original).unwrap();

    let mut invalid = inventory(2_000, "2.46.0");
    invalid.schema_version = 999;

    assert!(store.save(&invalid).is_err());
    assert_eq!(store.load().unwrap(), Some(original));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn obsolete_temporary_path_does_not_block_or_remove_existing_data() {
    let root = isolated_root("blocked-temporary");
    let store = FileSoftwareInventoryStore::from_state_directory(&root);
    let original = inventory(1_000, "2.45.2");
    let replacement = inventory(2_000, "2.46.0");
    store.save(&original).unwrap();

    let temporary_path = root.join("software_inventory.json.tmp");
    fs::create_dir(&temporary_path).unwrap();

    store.save(&replacement).unwrap();
    assert!(temporary_path.is_dir());
    assert_eq!(store.load().unwrap(), Some(replacement));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn successful_save_atomically_replaces_previous_cache() {
    let root = isolated_root("replacement");
    let store = FileSoftwareInventoryStore::from_state_directory(&root);
    let original = inventory(1_000, "2.45.2");
    let replacement = inventory(2_000, "2.46.0");

    store.save(&original).unwrap();
    store.save(&replacement).unwrap();

    assert_eq!(store.load().unwrap(), Some(replacement));
    assert!(!root.join("software_inventory.json.tmp").exists());

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn software_cache_rejects_links_and_nonregular_files() {
    let root = isolated_root("linked");
    let cache = root.join("software_inventory.json");
    let target = root.join("target");
    fs::write(
        &target,
        serde_json::to_vec(&inventory(1, "2.45.2")).unwrap(),
    )
    .unwrap();
    std::os::unix::fs::symlink(&target, &cache).unwrap();
    let store = FileSoftwareInventoryStore::from_state_directory(&root);
    assert!(store.load().is_err());
    fs::remove_file(&cache).unwrap();
    fs::create_dir(&cache).unwrap();
    assert!(store.load().is_err());
    fs::remove_dir_all(root).unwrap();
}
