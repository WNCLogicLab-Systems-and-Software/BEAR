#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use crate::runtime::RuntimeError;
    use crate::runtime::known_application::KnownApplication;
    use crate::runtime::linux_software_probe::{ExecutableLocator, SoftwareCommand};
    use crate::runtime::linux_steam_adapter::{
        SteamFileSystem, SteamIntegrationState, SteamMetadataScanner, TrustedLaunchProcess,
        TrustedSteamLauncher,
    };
    use crate::runtime::software_inventory::SoftwareToolId;
    use crate::runtime::steam_inventory::{
        GameLookupResult, SteamInventoryCompleteness, parse_steam_app_manifest,
    };

    const LIBRARY_MULTI: &[u8] = include_bytes!("../../testdata/steam/libraryfolders-multi.vdf");
    const SKYRIM: &[u8] = include_bytes!("../../testdata/steam/appmanifest-skyrim-installed.acf");
    const SKYRIM_VR: &[u8] =
        include_bytes!("../../testdata/steam/appmanifest-skyrim-vr-installed.acf");
    const MALFORMED: &[u8] = include_bytes!("../../testdata/steam/appmanifest-malformed.acf");

    #[test]
    fn scans_all_configured_libraries_without_home_directory_crawling() {
        let scanner = SteamMetadataScanner::with_files(Box::new(complete_multi_library_fs()));
        let scan = scanner.scan();
        assert_eq!(scan.integration_state, SteamIntegrationState::Ready);
        assert_eq!(scan.library_count, 2);
        assert_eq!(scan.readable_library_count, 2);
        assert_eq!(
            scan.inventory.completeness(),
            SteamInventoryCompleteness::Complete
        );
        assert_eq!(scan.inventory.records().len(), 2);
    }

    #[test]
    fn secondary_library_games_are_in_authoritative_inventory() {
        let scanner = SteamMetadataScanner::with_files(Box::new(complete_multi_library_fs()));
        let scan = scanner.scan();
        assert!(matches!(
            scan.inventory
                .lookup_game("The Elder Scrolls V: Skyrim VR"),
            GameLookupResult::Found(record) if record.app_id() == 611670
        ));
    }

    #[test]
    fn unreadable_configured_library_makes_global_inventory_incomplete() {
        let mut files = complete_multi_library_fs();
        files
            .fail_dirs
            .insert(PathBuf::from("/mnt/games/SteamLibrary/steamapps"));
        let scanner = SteamMetadataScanner::with_files(Box::new(files));
        let scan = scanner.scan();
        assert_eq!(scan.integration_state, SteamIntegrationState::Incomplete);
        assert_eq!(scan.library_count, 2);
        assert_eq!(scan.readable_library_count, 1);
        assert_eq!(
            scan.inventory.completeness(),
            SteamInventoryCompleteness::Incomplete
        );
        assert!(matches!(
            scan.inventory.lookup_game("Fallout 4"),
            GameLookupResult::Incomplete
        ));
        assert!(scan.inventory.resolve_launchable_game("Skyrim").is_none());
    }

    #[test]
    fn malformed_manifest_marks_inventory_incomplete_and_does_not_abort_safe_records() {
        let mut files = complete_multi_library_fs();
        files.files.insert(
            PathBuf::from("/mnt/games/SteamLibrary/steamapps/appmanifest_611670.acf"),
            MALFORMED.to_vec(),
        );
        let scanner = SteamMetadataScanner::with_files(Box::new(files));
        let scan = scanner.scan();
        assert_eq!(scan.integration_state, SteamIntegrationState::Incomplete);
        assert_eq!(scan.inventory.records().len(), 1);
        assert!(scan.inventory.resolve_launchable_game("Skyrim").is_none());
    }

    #[test]
    fn absent_trusted_steam_metadata_root_is_unavailable_not_empty_complete_inventory() {
        let scanner = SteamMetadataScanner::with_files(Box::new(FakeSteamFileSystem::default()));
        let scan = scanner.scan();
        assert_eq!(scan.integration_state, SteamIntegrationState::Unavailable);
        assert_eq!(
            scan.inventory.completeness(),
            SteamInventoryCompleteness::Incomplete
        );
    }

    #[test]
    fn model_facing_status_and_library_rendering_never_expose_absolute_paths() {
        let scanner = SteamMetadataScanner::with_files(Box::new(complete_multi_library_fs()));
        let scan = scanner.scan();
        let rendered = format!("{}\n{}", scan.render_status(), scan.render_libraries());
        assert!(rendered.contains("Libraries: 2"));
        assert!(rendered.contains("Inventory: complete"));
        assert!(rendered.contains("Paths: hidden"));
        assert!(!rendered.contains("/home/test"));
        assert!(!rendered.contains("/mnt/games"));
    }

    #[test]
    fn trusted_steam_application_launch_uses_resolved_executable_with_no_arguments() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let launcher = TrustedSteamLauncher::with_sources(
            Box::new(FakeLocator::available()),
            Box::new(RecordingProcess {
                calls: calls.clone(),
            }),
        );
        let outcome = launcher
            .launch_application(KnownApplication::Steam)
            .unwrap();
        assert_eq!(outcome.process_id, 4242);
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, PathBuf::from("/trusted/bin/steam"));
        assert!(calls[0].1.is_empty());
    }

    #[test]
    fn trusted_game_launch_constructs_exactly_applaunch_and_authoritative_appid() {
        let record = parse_steam_app_manifest(SKYRIM, 489830, true).unwrap();
        let game = record.to_launchable().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let launcher = TrustedSteamLauncher::with_sources(
            Box::new(FakeLocator::available()),
            Box::new(RecordingProcess {
                calls: calls.clone(),
            }),
        );
        launcher.launch_game(&game).unwrap();
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, PathBuf::from("/trusted/bin/steam"));
        assert_eq!(
            calls[0].1,
            vec!["-applaunch".to_string(), "489830".to_string()]
        );
        assert!(!calls[0].1.iter().any(|arg| arg.contains("--some-option")));
        assert!(!calls[0].1.iter().any(|arg| arg.contains("steam://")));
    }

    #[test]
    fn launcher_never_falls_back_to_shell_when_steam_executable_is_missing() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let launcher = TrustedSteamLauncher::with_sources(
            Box::new(FakeLocator::missing()),
            Box::new(RecordingProcess {
                calls: calls.clone(),
            }),
        );
        let error = launcher
            .launch_application(KnownApplication::Steam)
            .expect_err("missing trusted executable must fail");
        assert!(error.to_string().contains("trusted Steam executable"));
        assert!(calls.lock().unwrap().is_empty());
    }

    #[derive(Default)]
    struct FakeSteamFileSystem {
        roots: Vec<PathBuf>,
        files: BTreeMap<PathBuf, Vec<u8>>,
        dirs: BTreeMap<PathBuf, Vec<String>>,
        existing_dirs: BTreeSet<PathBuf>,
        fail_dirs: BTreeSet<PathBuf>,
    }

    impl SteamFileSystem for FakeSteamFileSystem {
        fn trusted_steam_roots(&self) -> Vec<PathBuf> {
            self.roots.clone()
        }

        fn read(&self, path: &Path) -> Result<Vec<u8>, RuntimeError> {
            self.files.get(path).cloned().ok_or_else(|| {
                RuntimeError::ResourceUnavailable("fake steam file unavailable".to_string())
            })
        }

        fn read_dir_names(&self, path: &Path) -> Result<Vec<String>, RuntimeError> {
            if self.fail_dirs.contains(path) {
                return Err(RuntimeError::ResourceUnavailable(
                    "fake steam directory unreadable".to_string(),
                ));
            }
            self.dirs.get(path).cloned().ok_or_else(|| {
                RuntimeError::ResourceUnavailable("fake steam directory unavailable".to_string())
            })
        }

        fn is_dir(&self, path: &Path) -> bool {
            self.existing_dirs.contains(path)
        }
    }

    struct FakeLocator {
        path: Option<PathBuf>,
    }

    impl FakeLocator {
        fn available() -> Self {
            Self {
                path: Some(PathBuf::from("/trusted/bin/steam")),
            }
        }

        fn missing() -> Self {
            Self { path: None }
        }
    }

    impl ExecutableLocator for FakeLocator {
        fn locate(&self, command: SoftwareCommand) -> Result<Option<PathBuf>, RuntimeError> {
            assert_eq!(command, SoftwareCommand::ToolVersion(SoftwareToolId::Steam));
            Ok(self.path.clone())
        }
    }

    struct RecordingProcess {
        calls: Arc<Mutex<Vec<(PathBuf, Vec<String>)>>>,
    }

    impl TrustedLaunchProcess for RecordingProcess {
        fn spawn(&self, executable: &Path, arguments: &[String]) -> Result<u32, RuntimeError> {
            self.calls
                .lock()
                .unwrap()
                .push((executable.to_path_buf(), arguments.to_vec()));
            Ok(4242)
        }
    }

    fn complete_multi_library_fs() -> FakeSteamFileSystem {
        let root = PathBuf::from("/home/test/.local/share/Steam");
        let primary_apps = root.join("steamapps");
        let secondary_apps = PathBuf::from("/mnt/games/SteamLibrary/steamapps");
        let mut files = FakeSteamFileSystem {
            roots: vec![root.clone()],
            ..Default::default()
        };
        files.files.insert(
            primary_apps.join("libraryfolders.vdf"),
            LIBRARY_MULTI.to_vec(),
        );
        files
            .files
            .insert(primary_apps.join("appmanifest_489830.acf"), SKYRIM.to_vec());
        files.files.insert(
            secondary_apps.join("appmanifest_611670.acf"),
            SKYRIM_VR.to_vec(),
        );
        files.dirs.insert(
            primary_apps.clone(),
            vec!["appmanifest_489830.acf".to_string()],
        );
        files.dirs.insert(
            secondary_apps.clone(),
            vec!["appmanifest_611670.acf".to_string()],
        );
        files
            .existing_dirs
            .insert(primary_apps.join("common/Skyrim Special Edition"));
        files
            .existing_dirs
            .insert(secondary_apps.join("common/SkyrimVR"));
        files
    }
}
