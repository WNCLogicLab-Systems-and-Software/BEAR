#[cfg(test)]
mod tests {
    use crate::runtime::steam_inventory::{
        GameLookupResult, SteamGameInstallState, SteamInventory, SteamInventoryCompleteness,
        parse_steam_app_manifest,
    };

    const SKYRIM_INSTALLED: &[u8] =
        include_bytes!("../../testdata/steam/appmanifest-skyrim-installed.acf");
    const SKYRIM_UPDATE_REQUIRED: &[u8] =
        include_bytes!("../../testdata/steam/appmanifest-skyrim-update-required.acf");
    const SKYRIM_PARTIAL: &[u8] =
        include_bytes!("../../testdata/steam/appmanifest-skyrim-partial.acf");
    const SKYRIM_UNAVAILABLE: &[u8] =
        include_bytes!("../../testdata/steam/appmanifest-skyrim-unavailable.acf");
    const SKYRIM_VR: &[u8] =
        include_bytes!("../../testdata/steam/appmanifest-skyrim-vr-installed.acf");

    #[test]
    fn fully_installed_manifest_is_authoritative_and_launchable_when_directory_exists() {
        let record = parse_steam_app_manifest(SKYRIM_INSTALLED, 489830, true).unwrap();
        assert_eq!(record.app_id(), 489830);
        assert_eq!(record.name(), "The Elder Scrolls V: Skyrim Special Edition");
        assert_eq!(record.state(), SteamGameInstallState::Installed);
        assert!(!record.update_required());
        let launchable = record
            .to_launchable()
            .expect("installed record should launch");
        assert_eq!(launchable.app_id(), 489830);
    }

    #[test]
    fn update_required_plus_fully_installed_remains_installed_and_launchable() {
        let record = parse_steam_app_manifest(SKYRIM_UPDATE_REQUIRED, 489830, true).unwrap();
        assert_eq!(record.state(), SteamGameInstallState::Installed);
        assert!(record.update_required());
        assert!(record.to_launchable().is_some());
    }

    #[test]
    fn manifest_existence_alone_never_means_launchable() {
        let record = parse_steam_app_manifest(SKYRIM_PARTIAL, 489830, true).unwrap();
        assert_eq!(record.state(), SteamGameInstallState::Partial);
        assert!(record.to_launchable().is_none());
    }

    #[test]
    fn fully_installed_metadata_with_missing_install_directory_is_partial() {
        let record = parse_steam_app_manifest(SKYRIM_INSTALLED, 489830, false).unwrap();
        assert_eq!(record.state(), SteamGameInstallState::Partial);
        assert!(record.to_launchable().is_none());
    }

    #[test]
    fn uninstalled_or_locked_state_is_unavailable() {
        let uninstalled = parse_steam_app_manifest(SKYRIM_UNAVAILABLE, 489830, true).unwrap();
        assert_eq!(uninstalled.state(), SteamGameInstallState::Unavailable);
        assert!(uninstalled.to_launchable().is_none());

        let locked = manifest_with_flags(20);
        let locked = parse_steam_app_manifest(locked.as_bytes(), 489830, true).unwrap();
        assert_eq!(locked.state(), SteamGameInstallState::Unavailable);
    }

    #[test]
    fn missing_or_unknown_state_flags_fail_closed_as_unknown_malformed() {
        let missing = br#""AppState" { "appid" "489830" "name" "Skyrim" "installdir" "Skyrim" }"#;
        let record = parse_steam_app_manifest(missing, 489830, true).unwrap();
        assert_eq!(record.state(), SteamGameInstallState::UnknownMalformed);
        assert!(record.to_launchable().is_none());

        let unknown = manifest_with_flags(1 << 30);
        let record = parse_steam_app_manifest(unknown.as_bytes(), 489830, true).unwrap();
        assert_eq!(record.state(), SteamGameInstallState::UnknownMalformed);
        assert!(record.to_launchable().is_none());
    }

    #[test]
    fn manifest_filename_appid_mismatch_is_malformed() {
        let error = parse_steam_app_manifest(SKYRIM_INSTALLED, 72850, true)
            .expect_err("filename/manifest AppID mismatch must fail");
        assert!(error.to_string().contains("steam_manifest:appid_mismatch"));
    }

    #[test]
    fn install_directory_must_be_a_relative_directory_name() {
        let manifest =
            br#""AppState" { "appid" "1" "name" "Game" "StateFlags" "4" "installdir" "../evil" }"#;
        let error =
            parse_steam_app_manifest(manifest, 1, true).expect_err("path traversal must fail");
        assert!(
            error
                .to_string()
                .contains("steam_manifest:invalid_install_dir")
        );
    }

    #[test]
    fn complete_inventory_can_prove_not_installed() {
        let inventory = SteamInventory::new(SteamInventoryCompleteness::Complete, vec![]);
        assert!(matches!(
            inventory.lookup_game("Skyrim"),
            GameLookupResult::NotInstalled
        ));
    }

    #[test]
    fn incomplete_inventory_never_proves_not_installed() {
        let inventory = SteamInventory::new(SteamInventoryCompleteness::Incomplete, vec![]);
        assert!(matches!(
            inventory.lookup_game("Skyrim"),
            GameLookupResult::Incomplete
        ));
    }

    #[test]
    fn ambiguous_skyrim_editions_are_never_guessed() {
        let special = parse_steam_app_manifest(SKYRIM_INSTALLED, 489830, true).unwrap();
        let vr = parse_steam_app_manifest(SKYRIM_VR, 611670, true).unwrap();
        let inventory =
            SteamInventory::new(SteamInventoryCompleteness::Complete, vec![special, vr]);
        assert!(matches!(
            inventory.lookup_game("Skyrim"),
            GameLookupResult::Ambiguous(_)
        ));
        assert!(inventory.resolve_launchable_game("Skyrim").is_none());
    }

    #[test]
    fn exact_normalized_name_can_resolve_one_launchable_record() {
        let special = parse_steam_app_manifest(SKYRIM_INSTALLED, 489830, true).unwrap();
        let vr = parse_steam_app_manifest(SKYRIM_VR, 611670, true).unwrap();
        let inventory =
            SteamInventory::new(SteamInventoryCompleteness::Complete, vec![special, vr]);
        let resolved = inventory
            .resolve_launchable_game("The Elder Scrolls V: Skyrim Special Edition")
            .expect("exact name should resolve");
        assert_eq!(resolved.app_id(), 489830);
    }

    fn manifest_with_flags(flags: u32) -> String {
        format!(
            "\"AppState\" {{ \"appid\" \"489830\" \"name\" \"Skyrim\" \"StateFlags\" \"{flags}\" \"installdir\" \"Skyrim\" }}"
        )
    }
}
