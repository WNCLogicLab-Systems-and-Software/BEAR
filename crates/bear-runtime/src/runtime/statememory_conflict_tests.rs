use super::software_inventory::{
    SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection, SoftwareTool,
    SoftwareToolId,
};
use super::statememory_conflict::detect_software_conflicts;
use super::statememory_protocol::parse_snapshot;

const SNAPSHOT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");

#[test]
fn statememory_conflict_keeps_bear_node_as_operational_truth() {
    let mut snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    snapshot.states.runtimes[0].state.version = Some("22.23.2".to_string());
    snapshot.states.runtimes[0].observed_at = "2026-08-19T18:55:00Z".to_string();

    let native = native_inventory_with_node("22.24.0");
    let native_before = native.clone();
    let conflicts = detect_software_conflicts(&native, &snapshot);

    assert_eq!(native, native_before, "conflict detection is read-only");
    assert_eq!(conflicts.len(), 1);
    let conflict = &conflicts[0];
    assert_eq!(conflict.field, "version");
    assert_eq!(conflict.bear_value, "22.24.0");
    assert_eq!(conflict.statememory_value, "22.23.2");
    assert_eq!(conflict.statememory_observed_at, "2026-08-19T18:55:00Z");
}

#[test]
fn statememory_conflict_is_empty_when_native_and_external_versions_agree() {
    let snapshot = parse_snapshot(SNAPSHOT_VALID).expect("fixture snapshot");
    let native = native_inventory_with_node("22.24.0");

    assert!(detect_software_conflicts(&native, &snapshot).is_empty());
}

fn native_inventory_with_node(version: &str) -> SoftwareInventory {
    SoftwareInventory {
        schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
        captured_at_unix_seconds: 1_787_166_600,
        package_managers: SoftwareSection::available(Vec::new()),
        tools: SoftwareSection::available(vec![
            SoftwareTool::new(SoftwareToolId::Node, "Node.js", Some(version), true)
                .expect("valid native Node tool"),
        ]),
        proton: SoftwareSection::available(Vec::new()),
    }
}
