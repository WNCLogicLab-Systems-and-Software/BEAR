use std::fs;

use crate::cli::CliInput;
use crate::runtime::manager::RuntimeManager;
use crate::runtime::statememory_service::STATEMEMORY_SERVICE_NAME;
use crate::runtime::statememory_transport::StateMemoryPaths;
use crate::{dispatch_statememory_cli, register_statememory_runtime};

const SNAPSHOT_VALID: &[u8] =
    include_bytes!("../../../../tests/fixtures/statememory-bear-v1/snapshot-valid.json");

#[test]
fn main_composition_registers_statememory_and_dispatches_read_only_cli() {
    let base = unique_root("statememory-main-composition");
    let state_root = base.join("state");
    let runtime_root = base.join("runtime");
    fs::create_dir_all(state_root.join("export")).expect("create StateMemory export root");
    fs::create_dir_all(&runtime_root).expect("create StateMemory runtime root");
    fs::write(state_root.join("export/current-v1.json"), SNAPSHOT_VALID)
        .expect("write StateMemory snapshot fixture");

    let paths = StateMemoryPaths::from_roots(state_root, runtime_root);
    let mut runtime = RuntimeManager::new();

    register_statememory_runtime(&mut runtime, paths);

    assert!(
        runtime.registry().get(STATEMEMORY_SERVICE_NAME).is_some(),
        "main composition must register the optional StateMemory runtime service"
    );

    let status = dispatch_statememory_cli(&runtime, &CliInput::StateMemoryStatus)
        .expect("status is a StateMemory command")
        .expect("StateMemory status is readable");
    assert!(status.contains("STATEMEMORY STATUS"));
    assert!(status.contains("Revision: 42"));

    let show = dispatch_statememory_cli(&runtime, &CliInput::StateMemoryShow)
        .expect("show is a StateMemory command")
        .expect("StateMemory evidence is readable");
    assert!(show.contains("STATEMEMORY EVIDENCE"));
    assert!(show.contains("WorkbenchOS"));

    let conflicts = dispatch_statememory_cli(&runtime, &CliInput::StateMemoryConflicts)
        .expect("conflicts is a StateMemory command")
        .expect("StateMemory conflicts are readable");
    assert!(conflicts.contains("STATEMEMORY CONFLICTS"));
    assert!(conflicts.contains("BEAR remains authoritative"));

    assert!(
        dispatch_statememory_cli(&runtime, &CliInput::Hello).is_none(),
        "StateMemory dispatcher must not capture unrelated CLI commands"
    );

    let _ = fs::remove_dir_all(base);
}

fn unique_root(label: &str) -> std::path::PathBuf {
    let unique = format!(
        "workbenchos-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos()
    );
    std::env::temp_dir().join(unique)
}
