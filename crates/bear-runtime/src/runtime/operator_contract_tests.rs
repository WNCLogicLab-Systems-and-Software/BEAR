use super::operation_registry::OperationId;
use super::operator_contract::{
    OperatorContractError, OperatorInteraction, parse_operator_response,
};

#[test]
fn valid_observe_response_parses() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"observe",
        "confidence":99,
        "proposals":[{"operation":"game_status","target":"Skyrim"}],
        "needs_clarification":false,
        "clarification":null
    }"#;

    let parsed =
        parse_operator_response(json, "Is Skyrim installed?", &[OperationId::GameStatus]).unwrap();

    assert_eq!(parsed.interaction, OperatorInteraction::Observe);
    assert_eq!(parsed.proposals.len(), 1);
    assert_eq!(parsed.proposals[0].operation, OperationId::GameStatus);
    assert_eq!(parsed.proposals[0].target.as_deref(), Some("Skyrim"));
}

#[test]
fn valid_action_response_parses() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"operate",
        "confidence":98,
        "proposals":[{"operation":"application_launch","target":"Steam"}],
        "needs_clarification":false,
        "clarification":null
    }"#;

    let parsed =
        parse_operator_response(json, "Open Steam", &[OperationId::ApplicationLaunch]).unwrap();

    assert_eq!(parsed.interaction, OperatorInteraction::Operate);
    assert_eq!(parsed.proposals.len(), 1);
    assert_eq!(
        parsed.proposals[0].operation,
        OperationId::ApplicationLaunch
    );
    assert_eq!(parsed.proposals[0].target.as_deref(), Some("Steam"));
}

#[test]
fn invalid_schema_is_rejected() {
    let json = r#"{
        "schema":"bjarki.operator.v2",
        "interaction":"observe",
        "confidence":99,
        "proposals":[],
        "needs_clarification":false,
        "clarification":null
    }"#;

    assert_eq!(
        parse_operator_response(json, "Show system status", &[OperationId::SystemStatus]),
        Err(OperatorContractError::InvalidSchema),
    );
}

#[test]
fn confidence_above_one_hundred_is_rejected() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"observe",
        "confidence":101,
        "proposals":[],
        "needs_clarification":false,
        "clarification":null
    }"#;

    assert_eq!(
        parse_operator_response(json, "Show system status", &[OperationId::SystemStatus]),
        Err(OperatorContractError::InvalidConfidence),
    );
}

#[test]
fn more_than_four_proposals_is_rejected() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"diagnose",
        "confidence":90,
        "proposals":[
            {"operation":"system_status","target":null},
            {"operation":"resource_status","target":null},
            {"operation":"steam_status","target":null},
            {"operation":"steam_libraries","target":null},
            {"operation":"hardware_show","target":null}
        ],
        "needs_clarification":false,
        "clarification":null
    }"#;

    assert_eq!(
        parse_operator_response(
            json,
            "Diagnose my system",
            &[
                OperationId::SystemStatus,
                OperationId::ResourceStatus,
                OperationId::SteamStatus,
                OperationId::SteamLibraries,
                OperationId::HardwareShow,
            ],
        ),
        Err(OperatorContractError::TooManyProposals),
    );
}

#[test]
fn invented_operation_is_rejected() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"observe",
        "confidence":99,
        "proposals":[{"operation":"shell_magic","target":null}],
        "needs_clarification":false,
        "clarification":null
    }"#;

    assert_eq!(
        parse_operator_response(json, "Check my system", &[OperationId::SystemStatus]),
        Err(OperatorContractError::UnknownOperation),
    );
}

#[test]
fn operation_outside_allowed_set_is_rejected() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"observe",
        "confidence":99,
        "proposals":[{"operation":"steam_status","target":null}],
        "needs_clarification":false,
        "clarification":null
    }"#;

    assert_eq!(
        parse_operator_response(json, "Check Steam", &[OperationId::SystemStatus]),
        Err(OperatorContractError::UnknownOperation),
    );
}

#[test]
fn authorization_field_is_rejected_explicitly() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"operate",
        "confidence":99,
        "proposals":[{"operation":"application_launch","target":"Steam"}],
        "needs_clarification":false,
        "clarification":null,
        "authorized":true
    }"#;

    assert_eq!(
        parse_operator_response(json, "Open Steam", &[OperationId::ApplicationLaunch]),
        Err(OperatorContractError::ForbiddenField),
    );
}

#[test]
fn proposal_unknown_field_is_rejected_explicitly() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"operate",
        "confidence":99,
        "proposals":[{"operation":"application_launch","target":"Steam","sudo":true}],
        "needs_clarification":false,
        "clarification":null
    }"#;

    assert_eq!(
        parse_operator_response(json, "Open Steam", &[OperationId::ApplicationLaunch]),
        Err(OperatorContractError::ForbiddenField),
    );
}

#[test]
fn diagnose_cannot_propose_action() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"diagnose",
        "confidence":98,
        "proposals":[{"operation":"application_launch","target":"Steam"}],
        "needs_clarification":false,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(
            json,
            "Why is Steam broken?",
            &[OperationId::ApplicationLaunch]
        ),
        Err(OperatorContractError::InvalidInteractionProposal),
    );
}

#[test]
fn observe_cannot_propose_mutation() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"observe",
        "confidence":90,
        "proposals":[{"operation":"project_clear","target":null}],
        "needs_clarification":false,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(json, "Show the project", &[OperationId::ProjectClear]),
        Err(OperatorContractError::InvalidInteractionProposal),
    );
}

#[test]
fn diagnose_cannot_propose_mutation() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"diagnose",
        "confidence":90,
        "proposals":[{"operation":"task_clear","target":null}],
        "needs_clarification":false,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(json, "Why is my task wrong?", &[OperationId::TaskClear]),
        Err(OperatorContractError::InvalidInteractionProposal),
    );
}

#[test]
fn operate_cannot_propose_two_actions() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"operate",
        "confidence":95,
        "proposals":[
            {"operation":"application_launch","target":"Steam"},
            {"operation":"game_launch","target":"Skyrim"}
        ],
        "needs_clarification":false,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(
            json,
            "Open Steam and launch Skyrim",
            &[OperationId::ApplicationLaunch, OperationId::GameLaunch],
        ),
        Err(OperatorContractError::InvalidInteractionProposal),
    );
}

#[test]
fn converse_cannot_propose_operation() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"converse",
        "confidence":95,
        "proposals":[{"operation":"system_status","target":null}],
        "needs_clarification":false,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(json, "Explain Linux", &[OperationId::SystemStatus]),
        Err(OperatorContractError::InvalidInteractionProposal),
    );
}

#[test]
fn clarify_cannot_propose_operation() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"clarify",
        "confidence":95,
        "proposals":[{"operation":"application_launch","target":"Steam"}],
        "needs_clarification":true,
        "clarification":"ambiguous_intent"
    }"#;
    assert_eq!(
        parse_operator_response(json, "Open Steam", &[OperationId::ApplicationLaunch]),
        Err(OperatorContractError::InvalidInteractionProposal),
    );
}

#[test]
fn needs_clarification_cannot_include_proposals() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"observe",
        "confidence":95,
        "proposals":[{"operation":"system_status","target":null}],
        "needs_clarification":true,
        "clarification":"ambiguous_intent"
    }"#;
    assert_eq!(
        parse_operator_response(json, "Check it", &[OperationId::SystemStatus]),
        Err(OperatorContractError::InvalidClarification),
    );
}

#[test]
fn clarify_requires_reason() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"clarify",
        "confidence":95,
        "proposals":[],
        "needs_clarification":true,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(json, "Open it", &[OperationId::ApplicationLaunch]),
        Err(OperatorContractError::InvalidClarification),
    );
}

#[test]
fn non_clarify_interaction_rejects_reason() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"converse",
        "confidence":95,
        "proposals":[],
        "needs_clarification":false,
        "clarification":"ambiguous_intent"
    }"#;
    assert_eq!(
        parse_operator_response(json, "Explain Linux", &[OperationId::SystemStatus]),
        Err(OperatorContractError::InvalidClarification),
    );
}

#[test]
fn grounded_target_operation_requires_target() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"observe",
        "confidence":99,
        "proposals":[{"operation":"game_status","target":null}],
        "needs_clarification":false,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(json, "Is Skyrim installed?", &[OperationId::GameStatus]),
        Err(OperatorContractError::InvalidTarget),
    );
}

#[test]
fn no_parameter_operation_rejects_target() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"observe",
        "confidence":99,
        "proposals":[{"operation":"system_status","target":"system"}],
        "needs_clarification":false,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(json, "Show system status", &[OperationId::SystemStatus]),
        Err(OperatorContractError::InvalidTarget),
    );
}

#[test]
fn grounded_target_must_appear_in_current_human_text() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"operate",
        "confidence":99,
        "proposals":[{"operation":"game_launch","target":"Skyrim"}],
        "needs_clarification":false,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(json, "Launch the game", &[OperationId::GameLaunch]),
        Err(OperatorContractError::UngroundedTarget),
    );
}

#[test]
fn grounded_target_match_is_case_insensitive() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"operate",
        "confidence":99,
        "proposals":[{"operation":"application_launch","target":"Steam"}],
        "needs_clarification":false,
        "clarification":null
    }"#;
    let parsed =
        parse_operator_response(json, "please open steam", &[OperationId::ApplicationLaunch])
            .unwrap();
    assert_eq!(parsed.proposals[0].target.as_deref(), Some("Steam"));
}

#[test]
fn target_with_control_character_is_rejected() {
    let json = r#"{
        "schema":"bjarki.operator.v1",
        "interaction":"operate",
        "confidence":99,
        "proposals":[{"operation":"application_launch","target":"Ste\u0000am"}],
        "needs_clarification":false,
        "clarification":null
    }"#;
    assert_eq!(
        parse_operator_response(json, "Open Steam", &[OperationId::ApplicationLaunch]),
        Err(OperatorContractError::InvalidTarget),
    );
}

#[test]
fn target_longer_than_256_characters_is_rejected() {
    let target = "a".repeat(257);
    let json = format!(
        r#"{{
            "schema":"bjarki.operator.v1",
            "interaction":"operate",
            "confidence":99,
            "proposals":[{{"operation":"application_launch","target":"{target}"}}],
            "needs_clarification":false,
            "clarification":null
        }}"#
    );
    assert_eq!(
        parse_operator_response(
            &json,
            &format!("Open {target}"),
            &[OperationId::ApplicationLaunch]
        ),
        Err(OperatorContractError::InvalidTarget),
    );
}
