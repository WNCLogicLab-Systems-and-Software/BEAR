#[cfg(test)]
mod tests {
    use crate::runtime::operation_registry::OperationId;
    use crate::runtime::user_action_authority::{UserActionAuthorityError, authorize_user_action};

    #[test]
    fn do_i_have_steam_is_not_launch_authority() {
        assert_eq!(
            authorize_user_action(OperationId::ApplicationLaunch, "Steam", "Do I have Steam?",),
            Err(UserActionAuthorityError::MissingExplicitActionIntent)
        );
    }

    #[test]
    fn explicit_present_turn_launch_verbs_authorize_grounded_target() {
        for turn in [
            "Open Steam for me.",
            "Launch Steam.",
            "Start Steam please.",
            "Run Steam.",
        ] {
            let authorized = authorize_user_action(OperationId::ApplicationLaunch, "Steam", turn)
                .expect("explicit grounded Steam action should authorize");
            assert_eq!(authorized.operation, OperationId::ApplicationLaunch);
            assert_eq!(authorized.target, "Steam");
        }
    }

    #[test]
    fn exact_public_action_commands_are_explicit_human_authority() {
        let app = authorize_user_action(
            OperationId::ApplicationLaunch,
            "Steam",
            "application.launch Steam",
        )
        .unwrap();
        assert_eq!(app.target, "Steam");

        let game =
            authorize_user_action(OperationId::GameLaunch, "Skyrim", "game.launch Skyrim").unwrap();
        assert_eq!(game.target, "Skyrim");
    }

    #[test]
    fn non_action_operations_cannot_cross_the_gate() {
        assert_eq!(
            authorize_user_action(OperationId::ApplicationStatus, "Steam", "Open Steam"),
            Err(UserActionAuthorityError::OperationNotUserInitiatedAction)
        );
    }

    #[test]
    fn target_must_be_grounded_in_original_human_turn() {
        assert_eq!(
            authorize_user_action(OperationId::GameLaunch, "Fallout 4", "Launch Skyrim"),
            Err(UserActionAuthorityError::UngroundedTarget)
        );
        assert_eq!(
            authorize_user_action(OperationId::GameLaunch, "489830", "Launch Skyrim"),
            Err(UserActionAuthorityError::UngroundedTarget)
        );
    }

    #[test]
    fn negative_language_is_not_explicit_launch_authority() {
        for turn in [
            "Do not launch Steam",
            "Don't open Steam",
            "Never run Steam",
            "Please don't start Steam",
        ] {
            assert_eq!(
                authorize_user_action(OperationId::ApplicationLaunch, "Steam", turn),
                Err(UserActionAuthorityError::MissingExplicitActionIntent),
                "{turn}"
            );
        }
    }

    #[test]
    fn path_like_or_url_like_targets_are_rejected() {
        for target in [
            "/tmp/evil",
            "../Steam",
            "C:\\evil.exe",
            "steam://run/489830",
            "https://example.invalid/game",
        ] {
            let turn = format!("Run {target}");
            assert_eq!(
                authorize_user_action(OperationId::ApplicationLaunch, target, &turn),
                Err(UserActionAuthorityError::UnsafeTarget),
                "{target}"
            );
        }
    }

    #[test]
    fn arbitrary_launch_options_or_shell_material_in_human_turn_fail_closed() {
        for turn in [
            "Launch Skyrim with --some-option",
            "Launch Skyrim --some-option",
            "Launch Skyrim; touch /tmp/evil",
            "Launch Skyrim | sh",
            "Launch Skyrim && echo bad",
            "FOO=bar launch Skyrim",
        ] {
            assert_eq!(
                authorize_user_action(OperationId::GameLaunch, "Skyrim", turn),
                Err(UserActionAuthorityError::UnsafeExecutionMaterial),
                "{turn}"
            );
        }
    }

    #[test]
    fn control_characters_and_oversized_targets_are_rejected() {
        assert_eq!(
            authorize_user_action(OperationId::GameLaunch, "Sky\nrim", "Launch Sky\nrim",),
            Err(UserActionAuthorityError::UnsafeTarget)
        );
        let target = "x".repeat(257);
        let turn = format!("Launch {target}");
        assert_eq!(
            authorize_user_action(OperationId::GameLaunch, &target, &turn),
            Err(UserActionAuthorityError::UnsafeTarget)
        );
    }

    #[test]
    fn authority_errors_have_bounded_policy_messages_without_execution_material() {
        let cases = [
            (
                UserActionAuthorityError::OperationNotUserInitiatedAction,
                "operation is not a registered UserInitiatedAction",
            ),
            (
                UserActionAuthorityError::MissingExplicitActionIntent,
                "explicit action intent is absent from the original human turn",
            ),
            (
                UserActionAuthorityError::UngroundedTarget,
                "action target is not grounded in the original human turn",
            ),
            (
                UserActionAuthorityError::UnsafeTarget,
                "unsafe target rejected before execution",
            ),
            (
                UserActionAuthorityError::UnsafeExecutionMaterial,
                "unsafe execution material rejected before execution",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
            assert!(!error.to_string().contains("/tmp/"));
            assert!(!error.to_string().contains("steam://"));
        }
    }
}
