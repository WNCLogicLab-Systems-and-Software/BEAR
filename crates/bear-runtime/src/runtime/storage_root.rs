use std::path::{Path, PathBuf};

const PRIMARY_APPLICATION_STATE_DIR: &str = "bear";

/// Resolve the state root without depending on the current project directory.
///
/// Precedence:
/// 1. Explicit path (`BEAR_STATE_DIR`, or explicit legacy `WORKBENCH_STATE_DIR`)
/// 2. `$XDG_STATE_HOME/bear`
/// 3. `$HOME/.local/state/bear`
/// 4. `<temporary_directory>/bear`
///
/// Standalone defaults never silently select an existing legacy `workbenchos`
/// directory; callers requiring legacy WorkbenchOS state must opt in explicitly
/// via `WORKBENCH_STATE_DIR` (or `BEAR_STATE_DIR`).
pub fn resolve_state_storage_root(
    explicit: Option<&Path>,
    xdg_state_home: Option<&Path>,
    home: Option<&Path>,
    temporary_directory: &Path,
) -> PathBuf {
    if let Some(path) = non_empty_path(explicit) {
        return path.to_path_buf();
    }
    if let Some(path) = non_empty_path(xdg_state_home) {
        return path.join(PRIMARY_APPLICATION_STATE_DIR);
    }
    if let Some(path) = non_empty_path(home) {
        return path
            .join(".local/state")
            .join(PRIMARY_APPLICATION_STATE_DIR);
    }
    temporary_directory.join(PRIMARY_APPLICATION_STATE_DIR)
}

/// Resolve the default state root from the process environment.
///
/// Precedence:
/// 1. BEAR_STATE_DIR
/// 2. WORKBENCH_STATE_DIR (legacy)
/// 3. XDG_STATE_HOME / HOME defaults
pub fn default_state_storage_root() -> PathBuf {
    let bear_explicit = std::env::var_os("BEAR_STATE_DIR").map(PathBuf::from);
    let workbench_explicit = std::env::var_os("WORKBENCH_STATE_DIR").map(PathBuf::from);

    let explicit = match (bear_explicit, workbench_explicit) {
        (Some(bear_dir), Some(wb_dir)) => {
            if bear_dir != wb_dir {
                panic!(
                    "Configuration conflict: both BEAR_STATE_DIR ('{}') and WORKBENCH_STATE_DIR ('{}') are set with differing paths. Resolve this ambiguity by unsetting one variable.",
                    bear_dir.display(),
                    wb_dir.display()
                );
            }
            Some(bear_dir)
        }
        (Some(bear_dir), None) => Some(bear_dir),
        (None, Some(wb_dir)) => Some(wb_dir),
        (None, None) => None,
    };

    let xdg_state_home = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let temporary_directory = std::env::temp_dir();

    resolve_state_storage_root(
        explicit.as_deref(),
        xdg_state_home.as_deref(),
        home.as_deref(),
        &temporary_directory,
    )
}

fn non_empty_path(value: Option<&Path>) -> Option<&Path> {
    value.filter(|path| !path.as_os_str().is_empty())
}
