use super::software_inventory::{
    InstalledPackage, MAX_INSTALLED_PACKAGES, MAX_PROTON_INSTALLATIONS, MAX_SOFTWARE_TEXT_BYTES,
    PackageManagerInventory, PackageManagerKind, ProtonInstallation,
    SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection, SoftwareTool,
    SoftwareToolId,
};

fn sample_inventory() -> SoftwareInventory {
    SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: 1_785_793_615,
        package_managers: SoftwareSection::available(vec![PackageManagerInventory {
            kind: PackageManagerKind::Dpkg,
            manager_version: Some("1.22.15".into()),
            installed_count: 1,
            packages: vec![InstalledPackage::new("git", Some("2.45.2")).unwrap()],
            truncated: false,
        }]),
        tools: SoftwareSection::available(vec![
            SoftwareTool::new(SoftwareToolId::Git, "Git", Some("2.45.2"), true).unwrap(),
        ]),
        proton: SoftwareSection::available(vec![ProtonInstallation::new("Proton 9.0").unwrap()]),
    }
}

#[test]
fn inventory_round_trip_is_deterministic() {
    let inventory = sample_inventory();

    inventory.validate().unwrap();
    let encoded = serde_json::to_string(&inventory).unwrap();
    let decoded: SoftwareInventory = serde_json::from_str(&encoded).unwrap();

    assert_eq!(decoded, inventory);
    assert_eq!(serde_json::to_string(&decoded).unwrap(), encoded);
}

#[test]
fn package_names_reject_paths_controls_and_multiline_text() {
    assert!(InstalledPackage::new("/home/bear/tool", Some("1")).is_err());
    assert!(InstalledPackage::new("folder/tool", Some("1")).is_err());
    assert!(InstalledPackage::new("bad\nname", Some("1")).is_err());
    assert!(InstalledPackage::new("bad\0name", Some("1")).is_err());
    assert!(InstalledPackage::new("   ", Some("1")).is_err());
}

#[test]
fn normalization_sorts_every_collection_deterministically() {
    let mut inventory = SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: 42,
        package_managers: SoftwareSection::available(vec![
            PackageManagerInventory {
                kind: PackageManagerKind::Snap,
                manager_version: Some("2.71".into()),
                installed_count: 1,
                packages: vec![InstalledPackage::new("code", Some("1.102.0")).unwrap()],
                truncated: false,
            },
            PackageManagerInventory {
                kind: PackageManagerKind::Dpkg,
                manager_version: Some("1.22.15".into()),
                installed_count: 2,
                packages: vec![
                    InstalledPackage::new("ollama", Some("0.32.5")).unwrap(),
                    InstalledPackage::new("git", Some("2.45.2")).unwrap(),
                ],
                truncated: false,
            },
        ]),
        tools: SoftwareSection::available(vec![
            SoftwareTool::new(SoftwareToolId::Ollama, "Ollama", Some("0.32.5"), true).unwrap(),
            SoftwareTool::new(SoftwareToolId::Git, "Git", Some("2.45.2"), true).unwrap(),
        ]),
        proton: SoftwareSection::available(vec![
            ProtonInstallation::new("Proton 9.0").unwrap(),
            ProtonInstallation::new("GE-Proton10-10").unwrap(),
        ]),
    };

    inventory.normalize().unwrap();

    let managers = inventory.package_managers.value().unwrap();
    assert_eq!(managers[0].kind, PackageManagerKind::Dpkg);
    assert_eq!(managers[1].kind, PackageManagerKind::Snap);
    assert_eq!(managers[0].packages[0].name, "git");
    assert_eq!(managers[0].packages[1].name, "ollama");

    let tools = inventory.tools.value().unwrap();
    assert_eq!(tools[0].id, SoftwareToolId::Git);
    assert_eq!(tools[1].id, SoftwareToolId::Ollama);

    let proton = inventory.proton.value().unwrap();
    assert_eq!(proton[0].label, "GE-Proton10-10");
    assert_eq!(proton[1].label, "Proton 9.0");
}

#[test]
fn duplicate_package_names_are_rejected() {
    let mut inventory = sample_inventory();
    let managers = inventory.package_managers.value_mut().unwrap();
    managers[0]
        .packages
        .push(InstalledPackage::new("git", Some("different")).unwrap());
    managers[0].installed_count = 2;

    assert!(inventory.normalize().is_err());
}

#[test]
fn duplicate_manager_and_tool_ids_are_rejected() {
    let mut inventory = sample_inventory();
    let manager = inventory.package_managers.value().unwrap()[0].clone();
    inventory
        .package_managers
        .value_mut()
        .unwrap()
        .push(manager);

    assert!(inventory.normalize().is_err());

    let mut inventory = sample_inventory();
    let tool = inventory.tools.value().unwrap()[0].clone();
    inventory.tools.value_mut().unwrap().push(tool);

    assert!(inventory.normalize().is_err());
}

#[test]
fn future_schema_is_rejected() {
    let mut inventory = sample_inventory();
    inventory.schema_version = SOFTWARE_INVENTORY_SCHEMA_VERSION + 1;

    assert!(inventory.validate().is_err());
}

#[test]
fn combined_package_limit_is_enforced() {
    let mut inventory = sample_inventory();
    let packages = (0..=MAX_INSTALLED_PACKAGES)
        .map(|index| InstalledPackage::new(format!("package-{index}"), Some("1")).unwrap())
        .collect::<Vec<_>>();
    let manager = &mut inventory.package_managers.value_mut().unwrap()[0];
    manager.installed_count = u32::try_from(packages.len()).unwrap();
    manager.packages = packages;
    manager.truncated = true;

    assert!(inventory.normalize().is_err());
}

#[test]
fn proton_limit_is_enforced() {
    let mut inventory = sample_inventory();
    inventory.proton = SoftwareSection::available(
        (0..=MAX_PROTON_INSTALLATIONS)
            .map(|index| ProtonInstallation::new(format!("Proton-{index}")))
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
    );

    assert!(inventory.normalize().is_err());
}

#[test]
fn text_bounds_preserve_utf8_boundaries() {
    let long_version = "é".repeat(MAX_SOFTWARE_TEXT_BYTES);
    let package = InstalledPackage::new("git", Some(long_version)).unwrap();
    let version = package.version.unwrap();

    assert!(version.len() <= MAX_SOFTWARE_TEXT_BYTES);
    assert!(std::str::from_utf8(version.as_bytes()).is_ok());
    assert!(!version.is_empty());
}

#[test]
fn unavailable_and_failed_messages_are_bounded() {
    let long_message = "x".repeat(MAX_SOFTWARE_TEXT_BYTES * 2);
    let unavailable: SoftwareSection<Vec<SoftwareTool>> =
        SoftwareSection::unavailable(&long_message);
    let failed: SoftwareSection<Vec<SoftwareTool>> = SoftwareSection::failed(&long_message);

    match unavailable {
        SoftwareSection::Unavailable { reason } => {
            assert!(reason.len() <= MAX_SOFTWARE_TEXT_BYTES)
        }
        other => panic!("expected unavailable section, got {other:?}"),
    }

    match failed {
        SoftwareSection::Failed { error } => assert!(error.len() <= MAX_SOFTWARE_TEXT_BYTES),
        other => panic!("expected failed section, got {other:?}"),
    }
}

#[test]
fn non_truncated_manager_count_must_match_package_records() {
    let mut inventory = sample_inventory();
    inventory.package_managers.value_mut().unwrap()[0].installed_count = 2;

    assert!(inventory.validate().is_err());
}

#[test]
fn unavailable_tools_cannot_claim_a_version() {
    let mut inventory = sample_inventory();
    inventory.tools = SoftwareSection::available(vec![
        SoftwareTool::new(SoftwareToolId::Steam, "Steam", Some("1.0"), false).unwrap(),
    ]);

    assert!(inventory.validate().is_err());
}
