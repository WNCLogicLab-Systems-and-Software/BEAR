#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use crate::runtime::machine_profile::{HardwareFingerprint, MachineProfile};
    use crate::runtime::machine_profile_service::{
        FileMachineProfileStore, MAX_MACHINE_PROFILE_CACHE_BYTES, MachineProfileStore,
    };

    fn isolated_root(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "workbenchos-machine-profile-store-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn profile() -> MachineProfile {
        MachineProfile::unprobed(
            1_000,
            HardwareFingerprint::from_identifiers(["fixture-machine"]),
        )
    }

    #[cfg(unix)]
    #[test]
    fn profile_cache_rejects_links_and_preserves_old_temporary_target() {
        let root = isolated_root("linked");
        let cache = root.join("machine_profile.json");
        let target = root.join("target");
        let temporary = root.join("machine_profile.json.tmp");
        fs::write(&target, serde_json::to_vec(&profile()).unwrap()).unwrap();
        let before = fs::read(&target).unwrap();
        std::os::unix::fs::symlink(&target, &cache).unwrap();
        std::os::unix::fs::symlink(&target, &temporary).unwrap();
        let store = FileMachineProfileStore::new(&root);
        assert!(store.load().is_err());
        store.save(&profile()).unwrap();
        assert_eq!(store.load().unwrap(), Some(profile()));
        assert_eq!(fs::read(&target).unwrap(), before);
        assert!(
            fs::symlink_metadata(&temporary)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_cache_loads_as_none() {
        let root = isolated_root("missing");
        let store = FileMachineProfileStore::new(&root);

        assert_eq!(store.load().unwrap(), None);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn profile_round_trip_uses_the_dedicated_cache_file() {
        let root = isolated_root("round-trip");
        let store = FileMachineProfileStore::new(&root);
        let expected = profile();

        store.save(&expected).unwrap();
        let loaded = store.load().unwrap().unwrap();
        let cache_path = root.join("machine_profile.json");

        assert_eq!(loaded, expected);
        assert!(cache_path.is_file());
        assert!(!root.join("machine_profile.json.tmp").exists());
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&cache_path).unwrap().permissions().mode() & 0o077,
            0,
            "machine profile cache must not be group- or world-accessible"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn oversized_cache_is_rejected_before_json_parsing() {
        let root = isolated_root("oversized");
        fs::write(
            root.join("machine_profile.json"),
            vec![b'x'; MAX_MACHINE_PROFILE_CACHE_BYTES + 1],
        )
        .unwrap();
        let store = FileMachineProfileStore::new(&root);

        let error = store.load().unwrap_err();

        assert!(error.to_string().contains("exceeds"));
        assert!(error.to_string().contains("cache limit"));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn invalid_json_is_rejected_without_returning_a_profile() {
        let root = isolated_root("invalid-json");
        fs::write(root.join("machine_profile.json"), "not-json").unwrap();
        let store = FileMachineProfileStore::new(&root);

        let error = store.load().unwrap_err();

        assert!(error.to_string().contains("invalid machine profile cache"));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unsupported_schema_is_rejected() {
        let root = isolated_root("schema");
        let mut profile = profile();
        profile.schema_version = 999;
        fs::write(
            root.join("machine_profile.json"),
            serde_json::to_string(&profile).unwrap(),
        )
        .unwrap();
        let store = FileMachineProfileStore::new(&root);

        let error = store.load().unwrap_err();

        assert!(
            error
                .to_string()
                .contains("unsupported machine profile schema")
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn malformed_persisted_fingerprint_is_rejected() {
        let root = isolated_root("fingerprint");
        let mut profile = profile();
        profile.fingerprint.digest = "not-a-sha256-digest".to_string();
        fs::write(
            root.join("machine_profile.json"),
            serde_json::to_string(&profile).unwrap(),
        )
        .unwrap();
        let store = FileMachineProfileStore::new(&root);

        let error = store.load().unwrap_err();

        assert!(error.to_string().contains("invalid hardware fingerprint"));

        fs::remove_dir_all(root).unwrap();
    }
}
