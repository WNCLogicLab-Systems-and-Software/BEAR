#[cfg(test)]
mod tests {
    use crate::runtime::operating_profile::OperatingProfile;
    use crate::runtime::profile_recommendation::{
        ApplicationCategory, ApplicationIdentity, PowerState, PressureLevel, PressureSnapshot,
        RecommendationSignals, recommend_profile,
    };

    fn signals(identity: &str) -> RecommendationSignals {
        RecommendationSignals {
            application: ApplicationIdentity::from_source(identity, None),
            power: PowerState::ExternalPower,
            pressure: PressureSnapshot {
                cpu: PressureLevel::Normal,
                memory: PressureLevel::Normal,
                gpu: PressureLevel::Normal,
            },
        }
    }

    #[test]
    fn recognized_game_recommends_gaming() {
        let recommendation = recommend_profile(
            &signals("/usr/bin/steam --silent"),
            OperatingProfile::Development,
        )
        .unwrap();

        assert_eq!(recommendation.profile, OperatingProfile::Gaming);
        assert!(
            recommendation
                .reason_codes
                .contains(&"recognized_game".to_string())
        );
    }

    #[test]
    fn recognized_development_tool_recommends_development() {
        let recommendation =
            recommend_profile(&signals("/usr/bin/code"), OperatingProfile::Gaming).unwrap();

        assert_eq!(recommendation.profile, OperatingProfile::Development);
    }

    #[test]
    fn recognized_research_tool_recommends_research() {
        let recommendation =
            recommend_profile(&signals("ollama"), OperatingProfile::Development).unwrap();

        assert_eq!(recommendation.profile, OperatingProfile::Research);
    }

    #[test]
    fn recognized_media_tool_recommends_media() {
        let recommendation =
            recommend_profile(&signals("ffmpeg"), OperatingProfile::Development).unwrap();

        assert_eq!(recommendation.profile, OperatingProfile::Media);
    }

    #[test]
    fn low_battery_outweighs_application_identity() {
        let mut input = signals("steam");
        input.power = PowerState::Battery { percent: Some(15) };
        let recommendation = recommend_profile(&input, OperatingProfile::Development).unwrap();

        assert_eq!(recommendation.profile, OperatingProfile::LowPower);
        assert!(!recommendation.urgent);
    }

    #[test]
    fn critical_battery_is_urgent() {
        let mut input = signals("code");
        input.power = PowerState::Battery { percent: Some(9) };
        let recommendation = recommend_profile(&input, OperatingProfile::Development).unwrap();

        assert_eq!(recommendation.profile, OperatingProfile::LowPower);
        assert!(recommendation.urgent);
    }

    #[test]
    fn high_pressure_blocks_more_demanding_application_profile() {
        let mut input = signals("steam");
        input.pressure.memory = PressureLevel::High;
        let recommendation = recommend_profile(&input, OperatingProfile::Development).unwrap();

        assert_eq!(recommendation.profile, OperatingProfile::LowPower);
        assert!(
            recommendation
                .reason_codes
                .contains(&"host_pressure_high".to_string())
        );
    }

    #[test]
    fn unknown_identity_does_not_trigger_specialized_profile() {
        let input = signals("/opt/private/unknown-app --document secret.txt");

        assert_eq!(input.application.category, ApplicationCategory::Unknown);
        assert!(recommend_profile(&input, OperatingProfile::Development).is_none());
    }

    #[test]
    fn package_identity_is_preferred_over_source_path() {
        let identity = ApplicationIdentity::from_source(
            "/home/bear/private/wrapper --argument secret",
            Some("steam.desktop"),
        );

        assert_eq!(identity.stable_label, "steam");
        assert_eq!(identity.package_identity.as_deref(), Some("steam"));
        assert_eq!(identity.category, ApplicationCategory::Game);
    }

    #[test]
    fn stable_identity_excludes_paths_arguments_and_home_names() {
        let identity = ApplicationIdentity::from_source(
            "/home/bear/Projects/secret/code --file /home/bear/private.txt",
            None,
        );
        let json = serde_json::to_string(&identity).unwrap();

        assert_eq!(identity.stable_label, "code");
        assert!(!json.contains('/'));
        assert!(!json.contains("bear"));
        assert!(!json.contains("private.txt"));
        assert!(!json.contains("--file"));
    }

    #[test]
    fn current_profile_is_preserved_for_equal_candidate() {
        assert!(recommend_profile(&signals("steam"), OperatingProfile::Gaming).is_none());
    }
}
