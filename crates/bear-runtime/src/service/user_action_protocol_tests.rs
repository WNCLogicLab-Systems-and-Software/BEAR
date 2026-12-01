use super::protocol::{SurfaceProtocolError, decode_request};
use super::user_action_protocol::{
    MAX_APPLICATION_ID_CHARS, MAX_ORIGINAL_USER_TURN_CHARS, MAX_USER_ACTION_FRAME_BYTES,
    MAX_USER_ACTION_REQUEST_ID_CHARS, MIN_USER_ACTION_REQUEST_ID_CHARS,
    USER_ACTION_APPLICATION_LAUNCH, USER_ACTION_REQUEST_CONTRACT, USER_ACTION_RESPONSE_CONTRACT,
    UserActionProtocolError, UserActionResponseStatus, decode_user_action_request,
    encode_user_action_response, user_action_response,
};

fn valid_frame() -> String {
    format!(
        r#"{{"contract":"{USER_ACTION_REQUEST_CONTRACT}","request_id":"krunner-0123456789abcdef","action":"{USER_ACTION_APPLICATION_LAUNCH}","application_id":"org.kde.dolphin","original_user_turn":"open Dolphin","issued_at_boottime_ms":123456}}"#
    )
}

#[test]
fn valid_user_action_request_freezes_exact_v1_fields() {
    let request = decode_user_action_request(valid_frame().as_bytes()).unwrap();

    assert_eq!(request.request_id, "krunner-0123456789abcdef");
    assert_eq!(request.application_id, "org.kde.dolphin");
    assert_eq!(request.original_user_turn, "open Dolphin");
    assert_eq!(request.issued_at_boottime_ms, 123456);
}

#[test]
fn user_action_contract_and_action_are_exact_literals() {
    let wrong_contract =
        valid_frame().replace(USER_ACTION_REQUEST_CONTRACT, "bear.user_action.request.v2");
    assert_eq!(
        decode_user_action_request(wrong_contract.as_bytes()),
        Err(UserActionProtocolError::InvalidContract)
    );

    let wrong_action = valid_frame().replace(USER_ACTION_APPLICATION_LAUNCH, "game.launch");
    assert_eq!(
        decode_user_action_request(wrong_action.as_bytes()),
        Err(UserActionProtocolError::InvalidAction)
    );
}

#[test]
fn authority_claims_and_execution_material_are_unknown_fields() {
    for (field, value) in [
        ("source_surface", r#""krunner""#),
        ("trusted_process", "true"),
        ("human_approved", "true"),
        ("command", r#""dolphin""#),
        ("executable", r#""/usr/bin/dolphin""#),
        ("argv", r#"["--new-window"]"#),
        ("shell", r#""sh""#),
        ("environment", r#"{"X":"Y"}"#),
        ("cwd", r#""/tmp""#),
        ("path", r#""/usr/bin/dolphin""#),
        ("url", r#""https://example.invalid""#),
        ("dbus_service", r#""org.kde.foo""#),
        ("dbus_method", r#""Launch""#),
        ("parameters", r#"{}"#),
        ("arguments", r#"["x"]"#),
        ("operation", r#""application.launch""#),
    ] {
        let mut value_json: serde_json::Value = serde_json::from_str(&valid_frame()).unwrap();
        value_json[field] = serde_json::from_str(value).unwrap();
        let encoded = serde_json::to_vec(&value_json).unwrap();
        assert_eq!(
            decode_user_action_request(&encoded),
            Err(UserActionProtocolError::UnexpectedField),
            "{field}"
        );
    }
}

#[test]
fn request_id_bounds_and_alphabet_are_strict() {
    let make = |request_id: &str| valid_frame().replace("krunner-0123456789abcdef", request_id);

    assert_eq!(
        decode_user_action_request(
            make(&"x".repeat(MIN_USER_ACTION_REQUEST_ID_CHARS - 1)).as_bytes()
        ),
        Err(UserActionProtocolError::InvalidRequestId)
    );
    assert_eq!(
        decode_user_action_request(
            make(&"x".repeat(MAX_USER_ACTION_REQUEST_ID_CHARS + 1)).as_bytes()
        ),
        Err(UserActionProtocolError::InvalidRequestId)
    );
    assert_eq!(
        decode_user_action_request(make("krunner id with spaces").as_bytes()),
        Err(UserActionProtocolError::InvalidRequestId)
    );
}

#[test]
fn application_id_is_bounded_opaque_identity_not_path_or_url() {
    let make = |application_id: &str| {
        let mut value: serde_json::Value = serde_json::from_str(&valid_frame()).unwrap();
        value["application_id"] = serde_json::Value::String(application_id.to_string());
        serde_json::to_vec(&value).unwrap()
    };

    for invalid in [
        "",
        "/usr/bin/dolphin",
        r"C:\Program Files\Dolphin",
        "https://example.invalid/dolphin",
        "org.kde.dolphin\nbad",
    ] {
        assert_eq!(
            decode_user_action_request(&make(invalid)),
            Err(UserActionProtocolError::InvalidApplicationId),
            "{invalid:?}"
        );
    }

    assert_eq!(
        decode_user_action_request(&make(&"x".repeat(MAX_APPLICATION_ID_CHARS + 1))),
        Err(UserActionProtocolError::InvalidApplicationId)
    );
}

#[test]
fn original_turn_is_single_line_and_bounded() {
    let make = |turn: &str| {
        let mut value: serde_json::Value = serde_json::from_str(&valid_frame()).unwrap();
        value["original_user_turn"] = serde_json::Value::String(turn.to_string());
        serde_json::to_vec(&value).unwrap()
    };

    assert_eq!(
        decode_user_action_request(&make("open Dolphin\nthen something")),
        Err(UserActionProtocolError::InvalidOriginalUserTurn)
    );
    assert_eq!(
        decode_user_action_request(&make(&"x".repeat(MAX_ORIGINAL_USER_TURN_CHARS + 1))),
        Err(UserActionProtocolError::InvalidOriginalUserTurn)
    );
}

#[test]
fn action_frame_is_capped_at_four_kib() {
    let oversized = vec![b'x'; MAX_USER_ACTION_FRAME_BYTES + 1];
    assert_eq!(
        decode_user_action_request(&oversized),
        Err(UserActionProtocolError::FrameTooLarge)
    );
}

#[test]
fn user_action_response_has_separate_versioned_contract() {
    let response = user_action_response(
        Some("krunner-0123456789abcdef".to_string()),
        UserActionResponseStatus::Ok,
        Some("org.kde.dolphin".to_string()),
        None,
    );
    let bytes = encode_user_action_response(&response).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(json["contract"], USER_ACTION_RESPONSE_CONTRACT);
    assert_eq!(json["status"], "ok");
    assert_eq!(json["action"], USER_ACTION_APPLICATION_LAUNCH);
    assert_eq!(json["application_id"], "org.kde.dolphin");
}

#[test]
fn old_surface_schema_does_not_gain_user_action_escape_hatch() {
    let frame = br#"{"contract":"bear.surface.request.v1","request_id":"surface-1","type":"user_action","query":"open Dolphin","application_id":"org.kde.dolphin"}"#;

    assert_eq!(
        decode_request(frame),
        Err(SurfaceProtocolError::UnexpectedField)
    );
}
