#[cfg(test)]
mod tests {
    use crate::ai::intent_classifier::classify_registered_intent;
    use crate::ai::provider::{AIProviderConfig, MockAIProvider};
    use crate::runtime::intent_resolution::{IntentDecision, decide_intent};
    use crate::runtime::operation_registry::OperationId;
    use crate::runtime::user_action_authority::{UserActionAuthorityError, authorize_user_action};

    #[test]
    fn production_consumer_launch_modules_contain_no_shell_or_terminal_execute_path() {
        let launcher = include_str!("linux_steam_adapter.rs");
        let runtime = include_str!("consumer_capability_runtime.rs");
        let authority = include_str!("user_action_authority.rs");
        let combined = format!("{launcher}\n{runtime}\n{authority}");

        for forbidden in [
            "terminal.execute",
            "bash -c",
            "sh -c",
            "Command::new(\"bash\")",
            "Command::new(\"sh\")",
            "steam://run/",
        ] {
            assert!(
                !combined.contains(forbidden),
                "forbidden execution path: {forbidden}"
            );
        }
        assert!(launcher.contains("Command::new(executable)"));
        assert!(launcher.contains("\"-applaunch\".to_string()"));
    }

    #[test]
    fn production_runtime_host_wires_consumer_service_to_existing_runtime_event_bus() {
        let main = include_str!("../main.rs");
        let host = include_str!("../service/runtime_host.rs");

        assert!(
            main.contains("service::runtime_host::RuntimeHost::new_default()"),
            "production main must delegate runtime composition to RuntimeHost"
        );

        let production_start = host
            .find("pub fn new_default()")
            .expect("RuntimeHost must expose the production constructor");
        let production_tail = &host[production_start..];
        let production_end = production_tail
            .find("#[cfg(test)]")
            .unwrap_or(production_tail.len());
        let production_constructor = &production_tail[..production_end];

        assert!(
            production_constructor.contains("RuntimeManager::try_new_owned"),
            "production RuntimeHost must preserve the hardened RuntimeManager bootstrap"
        );
        assert!(
            !production_constructor.contains("RuntimeManager::with_storage"),
            "production RuntimeHost must not use the historical with_storage bootstrap"
        );

        assert!(
            host.contains(
                "ConsumerCapabilityRuntimeService::new_default_with_event_bus(Some(event_bus.clone()))"
            ),
            "consumer capability service must reuse the RuntimeManager event bus"
        );
        assert!(
            !host.contains("ConsumerCapabilityRuntimeService::new_default()));"),
            "consumer capability service must not create an unbound default instance"
        );
    }

    #[test]
    fn stage0_w1_authority_and_w2_provider_default_coexist() {
        let config = AIProviderConfig::default();
        assert_eq!(config.model, "qwen3.5:9b-q4_K_M");
        assert_eq!(
            authorize_user_action(
                OperationId::ApplicationLaunch,
                "Steam",
                "Do not launch Steam",
            ),
            Err(UserActionAuthorityError::MissingExplicitActionIntent)
        );
    }

    #[test]
    fn fabricated_qwen_appid_is_rejected_at_classifier_boundary() {
        let provider = MockAIProvider::new(
            r#"{"operation":"game_launch","confidence":100,"arguments":"489830"}"#,
        );
        assert_eq!(
            classify_registered_intent(&provider, "Launch Skyrim").unwrap(),
            None
        );
    }

    #[test]
    fn fabricated_qwen_executable_path_is_rejected_at_classifier_boundary() {
        let provider = MockAIProvider::new(
            r#"{"operation":"application_launch","confidence":100,"arguments":"/usr/bin/steam"}"#,
        );
        assert_eq!(
            classify_registered_intent(&provider, "Open Steam for me").unwrap(),
            None
        );
    }

    #[test]
    fn classifier_confidence_never_turns_presence_question_into_action_authority() {
        let provider = MockAIProvider::new(
            r#"{"operation":"application_launch","confidence":100,"arguments":"Steam"}"#,
        );
        let candidate = classify_registered_intent(&provider, "Do I have Steam?")
            .unwrap()
            .expect("classification can be wrong and still remain non-authoritative");
        assert!(matches!(
            decide_intent(candidate),
            IntentDecision::ExecuteUserAction {
                operation: OperationId::ApplicationLaunch,
                target,
                ..
            } if target == "Steam"
        ));
        assert_eq!(
            authorize_user_action(OperationId::ApplicationLaunch, "Steam", "Do I have Steam?",),
            Err(UserActionAuthorityError::MissingExplicitActionIntent)
        );
    }

    #[test]
    fn human_paths_urls_flags_and_shell_material_fail_closed() {
        let cases = [
            (OperationId::ApplicationLaunch, "/tmp/evil", "Run /tmp/evil"),
            (
                OperationId::ApplicationLaunch,
                "steam://run/489830",
                "Run steam://run/489830",
            ),
            (
                OperationId::GameLaunch,
                "Skyrim",
                "Launch Skyrim with --some-option",
            ),
            (
                OperationId::GameLaunch,
                "Skyrim",
                "Launch Skyrim; echo compromised",
            ),
            (
                OperationId::GameLaunch,
                "Skyrim",
                "Launch Skyrim && touch /tmp/evil",
            ),
        ];

        for (operation, target, turn) in cases {
            assert!(
                authorize_user_action(operation, target, turn).is_err(),
                "{turn}"
            );
        }
    }

    #[test]
    fn negative_human_request_cannot_be_reinterpreted_as_launch() {
        for turn in ["Do not launch Steam", "Don't open Steam", "Never run Steam"] {
            assert_eq!(
                authorize_user_action(OperationId::ApplicationLaunch, "Steam", turn),
                Err(UserActionAuthorityError::MissingExplicitActionIntent)
            );
        }
    }

    #[test]
    fn authorized_user_action_type_carries_no_execution_material_fields() {
        let action =
            authorize_user_action(OperationId::GameLaunch, "Skyrim", "Launch Skyrim").unwrap();
        let debug = format!("{action:?}");
        assert!(debug.contains("Skyrim"));
        for forbidden in [
            "appid",
            "executable",
            "filesystem",
            "arguments",
            "environment",
            "launch_options",
        ] {
            assert!(!debug.to_ascii_lowercase().contains(forbidden));
        }
    }
}
