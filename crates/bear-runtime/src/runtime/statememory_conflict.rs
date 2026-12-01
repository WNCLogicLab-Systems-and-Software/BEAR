use super::software_inventory::{SoftwareInventory, SoftwareToolId};
use super::statememory_protocol::StateMemorySnapshot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMemoryConflict {
    pub subject: String,
    pub field: String,
    pub bear_value: String,
    pub statememory_value: String,
    pub statememory_observed_at: String,
}

pub fn detect_software_conflicts(
    native: &SoftwareInventory,
    statememory: &StateMemorySnapshot,
) -> Vec<StateMemoryConflict> {
    let native_node = native.tools.value().and_then(|tools| {
        tools.iter().find(|tool| {
            tool.id == SoftwareToolId::Node && tool.available && tool.version.is_some()
        })
    });
    let Some(native_node) = native_node else {
        return Vec::new();
    };
    let Some(native_version) = native_node.version.as_deref() else {
        return Vec::new();
    };

    let mut conflicts = Vec::new();
    for record in &statememory.states.runtimes {
        if !record.state.name.eq_ignore_ascii_case("node") {
            continue;
        }
        let Some(statememory_version) = record.state.version.as_deref() else {
            continue;
        };
        if statememory_version == native_version {
            continue;
        }
        conflicts.push(StateMemoryConflict {
            subject: record.subject.clone(),
            field: "version".to_string(),
            bear_value: native_version.to_string(),
            statememory_value: statememory_version.to_string(),
            statememory_observed_at: record.observed_at.clone(),
        });
    }
    conflicts
}
