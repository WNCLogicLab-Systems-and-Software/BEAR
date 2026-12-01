#[cfg(test)]
mod tests {
    use crate::cli::input::{CliInput, parse_cli_input};

    #[test]
    fn exact_consumer_read_commands_parse_without_model_round_trip() {
        assert_eq!(
            parse_cli_input("application.status Steam"),
            CliInput::ApplicationStatus("Steam".to_string())
        );
        assert_eq!(parse_cli_input("steam.status"), CliInput::SteamStatus);
        assert_eq!(parse_cli_input("steam.libraries"), CliInput::SteamLibraries);
        assert_eq!(
            parse_cli_input("game.status Skyrim"),
            CliInput::GameStatus("Skyrim".to_string())
        );
    }

    #[test]
    fn exact_consumer_action_commands_preserve_original_human_target() {
        assert_eq!(
            parse_cli_input("application.launch Steam"),
            CliInput::ApplicationLaunch("Steam".to_string())
        );
        assert_eq!(
            parse_cli_input("game.launch The Elder Scrolls V: Skyrim Special Edition"),
            CliInput::GameLaunch("The Elder Scrolls V: Skyrim Special Edition".to_string())
        );
    }

    #[test]
    fn consumer_target_commands_require_nonempty_single_line_target() {
        for input in [
            "application.status",
            "application.launch",
            "game.status",
            "game.launch",
            "application.launch   ",
        ] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "{input}"
            );
        }
    }

    #[test]
    fn steam_parameterless_commands_reject_extra_material() {
        for input in ["steam.status now", "steam.libraries /home/user"] {
            assert!(
                matches!(parse_cli_input(input), CliInput::Invalid(_)),
                "{input}"
            );
        }
    }

    #[test]
    fn exact_action_with_unsupported_options_is_parsed_as_target_text_then_authority_gate_rejects()
    {
        assert_eq!(
            parse_cli_input("game.launch Skyrim --some-option"),
            CliInput::GameLaunch("Skyrim --some-option".to_string())
        );
    }

    #[test]
    fn unrelated_run_path_remains_ai_input_not_consumer_exact_command() {
        assert!(matches!(parse_cli_input("Run /tmp/evil"), CliInput::Ai(_)));
    }
}
