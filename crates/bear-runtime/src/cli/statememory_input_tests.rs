use super::input::{CliInput, parse_cli_input};

#[test]
fn statememory_read_only_commands_parse_to_explicit_cli_variants() {
    assert_eq!(
        parse_cli_input("statememory status"),
        CliInput::StateMemoryStatus
    );
    assert_eq!(
        parse_cli_input("statememory show"),
        CliInput::StateMemoryShow
    );
    assert_eq!(
        parse_cli_input("statememory conflicts"),
        CliInput::StateMemoryConflicts
    );
}

#[test]
fn statememory_mutation_commands_fail_closed_and_never_route_to_ai() {
    for input in [
        "statememory scan-now",
        "statememory scan",
        "statememory repair",
        "statememory apply",
    ] {
        let parsed = parse_cli_input(input);
        assert!(
            matches!(parsed, CliInput::Invalid(_)),
            "StateMemory mutation command must be rejected, got {parsed:?} for {input:?}"
        );
    }
}

#[test]
fn statememory_unknown_subcommands_fail_closed_instead_of_becoming_conversation() {
    let parsed = parse_cli_input("statememory something-else");
    assert!(matches!(parsed, CliInput::Invalid(_)));
}
