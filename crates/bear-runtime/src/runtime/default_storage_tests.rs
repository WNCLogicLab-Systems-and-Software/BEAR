#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use crate::runtime::storage_root::resolve_state_storage_root;

    #[test]
    fn explicit_override_has_highest_priority() {
        assert_eq!(
            resolve_state_storage_root(
                Some(Path::new("/srv/bear-state")),
                Some(Path::new("/var/lib/user-state")),
                Some(Path::new("/home/bear")),
                Path::new("/tmp"),
            ),
            PathBuf::from("/srv/bear-state")
        );
    }

    #[test]
    fn xdg_state_home_is_used_outside_the_project() {
        assert_eq!(
            resolve_state_storage_root(
                None,
                Some(Path::new("/home/bear/.local/state")),
                Some(Path::new("/home/bear")),
                Path::new("/tmp"),
            ),
            PathBuf::from("/home/bear/.local/state/bear")
        );
    }

    #[test]
    fn home_and_temp_fallbacks_are_absolute_and_never_repo_relative() {
        assert_eq!(
            resolve_state_storage_root(
                None,
                None,
                Some(Path::new("/home/bear")),
                Path::new("/tmp"),
            ),
            PathBuf::from("/home/bear/.local/state/bear")
        );
        assert_eq!(
            resolve_state_storage_root(None, None, None, Path::new("/tmp")),
            PathBuf::from("/tmp/bear")
        );
        assert_ne!(
            resolve_state_storage_root(None, None, None, Path::new("/tmp")),
            PathBuf::from(".workbench")
        );
    }

    #[test]
    fn standalone_default_does_not_silently_select_legacy_workbenchos_dir() {
        let temp_dir =
            std::env::temp_dir().join(format!("bear-test-storage-{}", std::process::id()));
        let state_root = temp_dir.join(".local/state");
        let legacy_dir = state_root.join("workbenchos");
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&legacy_dir).unwrap();

        let resolved_xdg = resolve_state_storage_root(None, Some(&state_root), None, &temp_dir);
        let resolved_home = resolve_state_storage_root(None, None, Some(&temp_dir), &temp_dir);
        let explicit_legacy =
            resolve_state_storage_root(Some(&legacy_dir), Some(&state_root), None, &temp_dir);
        let _ = std::fs::remove_dir_all(&temp_dir);

        assert_eq!(resolved_xdg, state_root.join("bear"));
        assert_eq!(resolved_home, state_root.join("bear"));
        assert_eq!(explicit_legacy, legacy_dir);
    }
}
