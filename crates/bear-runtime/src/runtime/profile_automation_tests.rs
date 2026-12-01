#[cfg(test)]
mod tests {
    use crate::runtime::operating_profile::OperatingProfile;
    use crate::runtime::profile_automation::{
        AutomationDecision, ProfileAutomationEngine, ProfileAutomationSettings, ProfileAutonomy,
    };
    use crate::runtime::profile_recommendation::ProfileRecommendation;

    fn recommendation(
        profile: OperatingProfile,
        priority: u8,
        urgent: bool,
    ) -> ProfileRecommendation {
        ProfileRecommendation {
            profile,
            priority,
            urgent,
            reason_codes: vec!["fixture".to_string()],
            explanation: "fixture".to_string(),
        }
    }

    fn engine(autonomy: ProfileAutonomy) -> ProfileAutomationEngine {
        let settings = ProfileAutomationSettings {
            autonomy,
            ..ProfileAutomationSettings::default()
        };
        ProfileAutomationEngine::new(settings).unwrap()
    }

    #[test]
    fn manual_mode_is_silent() {
        let mut engine = engine(ProfileAutonomy::Manual);
        let decision = engine.evaluate(
            Some(recommendation(OperatingProfile::Gaming, 60, false)),
            100,
        );

        assert_eq!(decision, AutomationDecision::None);
    }

    #[test]
    fn recommend_mode_never_activates() {
        let mut engine = engine(ProfileAutonomy::Recommend);
        let expected = recommendation(OperatingProfile::Gaming, 60, false);
        let decision = engine.evaluate(Some(expected.clone()), 100);

        assert_eq!(decision, AutomationDecision::Recommend(expected));
        assert_eq!(
            engine.settings().active_profile,
            OperatingProfile::Development
        );
    }

    #[test]
    fn automatic_mode_requires_three_wins_and_thirty_seconds() {
        let mut engine = engine(ProfileAutonomy::Automatic);
        let recommendation = recommendation(OperatingProfile::Gaming, 60, false);

        assert_eq!(
            engine.evaluate(Some(recommendation.clone()), 100),
            AutomationDecision::None
        );
        assert_eq!(
            engine.evaluate(Some(recommendation.clone()), 115),
            AutomationDecision::None
        );
        assert_eq!(
            engine.evaluate(Some(recommendation.clone()), 130),
            AutomationDecision::Activate(recommendation)
        );
    }

    #[test]
    fn candidate_change_resets_sustained_evidence() {
        let mut engine = engine(ProfileAutonomy::Automatic);

        engine.evaluate(
            Some(recommendation(OperatingProfile::Gaming, 60, false)),
            100,
        );
        engine.evaluate(
            Some(recommendation(OperatingProfile::Research, 50, false)),
            120,
        );
        let decision = engine.evaluate(
            Some(recommendation(OperatingProfile::Research, 50, false)),
            140,
        );

        assert_eq!(decision, AutomationDecision::None);
    }

    #[test]
    fn lower_priority_candidate_does_not_replace_stronger_evidence() {
        let mut engine = engine(ProfileAutonomy::Automatic);
        engine.evaluate(
            Some(recommendation(OperatingProfile::LowPower, 80, false)),
            100,
        );

        assert_eq!(
            engine.evaluate(
                Some(recommendation(OperatingProfile::Gaming, 60, false)),
                120
            ),
            AutomationDecision::None
        );
    }

    #[test]
    fn successful_automatic_activation_starts_five_minute_cooldown() {
        let mut engine = engine(ProfileAutonomy::Automatic);
        let gaming = recommendation(OperatingProfile::Gaming, 60, false);
        engine.record_successful_automatic_activation(&gaming, 100);

        assert_eq!(engine.settings().active_profile, OperatingProfile::Gaming);
        assert_eq!(engine.settings().cooldown_until_unix_seconds, Some(400));
        assert_eq!(
            engine.evaluate(
                Some(recommendation(OperatingProfile::Research, 70, false)),
                200
            ),
            AutomationDecision::None
        );
    }

    #[test]
    fn urgent_low_power_bypasses_cooldown_after_sustained_evidence() {
        let mut engine = engine(ProfileAutonomy::Automatic);
        let gaming = recommendation(OperatingProfile::Gaming, 60, false);
        engine.record_successful_automatic_activation(&gaming, 100);
        let low_power = recommendation(OperatingProfile::LowPower, 100, true);

        engine.evaluate(Some(low_power.clone()), 150);
        engine.evaluate(Some(low_power.clone()), 165);
        assert_eq!(
            engine.evaluate(Some(low_power.clone()), 180),
            AutomationDecision::Activate(low_power)
        );
    }

    #[test]
    fn manual_activation_pauses_automation_for_thirty_minutes() {
        let mut engine = engine(ProfileAutonomy::Automatic);
        engine.record_manual_activation(OperatingProfile::Media, 100);

        assert_eq!(
            engine.settings().manual_pause_until_unix_seconds,
            Some(1_900)
        );
        assert_eq!(
            engine.evaluate(
                Some(recommendation(OperatingProfile::LowPower, 100, true)),
                200
            ),
            AutomationDecision::None
        );
    }

    #[test]
    fn explicit_lock_blocks_even_urgent_switches() {
        let mut engine = engine(ProfileAutonomy::Automatic);
        engine
            .lock_profile(OperatingProfile::Development, 30, 100)
            .unwrap();

        assert_eq!(
            engine.evaluate(
                Some(recommendation(OperatingProfile::LowPower, 100, true)),
                200
            ),
            AutomationDecision::None
        );
    }

    #[test]
    fn lock_duration_is_bounded() {
        let mut engine = engine(ProfileAutonomy::Automatic);

        assert!(
            engine
                .lock_profile(OperatingProfile::Gaming, 4, 100)
                .is_err()
        );
        assert!(
            engine
                .lock_profile(OperatingProfile::Gaming, 1_441, 100)
                .is_err()
        );
        assert!(
            engine
                .lock_profile(OperatingProfile::Gaming, 5, 100)
                .is_ok()
        );
    }

    #[test]
    fn failed_activation_does_not_change_active_profile_or_start_cooldown() {
        let mut engine = engine(ProfileAutonomy::Automatic);
        engine.record_failed_activation();

        assert_eq!(
            engine.settings().active_profile,
            OperatingProfile::Development
        );
        assert_eq!(engine.settings().cooldown_until_unix_seconds, None);
    }
}
