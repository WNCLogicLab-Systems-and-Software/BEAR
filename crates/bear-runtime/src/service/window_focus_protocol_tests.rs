use super::user_action_protocol::{
    USER_ACTION_APPLICATION_LAUNCH, USER_ACTION_REQUEST_CONTRACT, USER_ACTION_RESPONSE_CONTRACT,
    USER_ACTION_WINDOW_FOCUS, UserActionProtocolError, UserActionResponseStatus,
    decode_user_action_request, encode_user_action_response, user_action_response_for,
};

const WINDOW_ID: &str = "cf28613a-cb0d-4d68-80bb-03111dfc1437";

fn focus_frame() -> serde_json::Value {
    serde_json::json!({
        "contract": USER_ACTION_REQUEST_CONTRACT,
        "request_id": "krunner-focus-0123456789",
        "action": USER_ACTION_WINDOW_FOCUS,
        "application_id": "org.kde.konsole",
        "window_id": WINDOW_ID,
        "original_user_turn": "focus Konsole",
        "issued_at_boottime_ms": 123456_u64
    })
}

#[test]
fn task4_window_focus_request_binds_application_and_window_identity() {
    let bytes = serde_json::to_vec(&focus_frame()).unwrap();
    let request = decode_user_action_request(&bytes).unwrap();

    assert_eq!(request.action, USER_ACTION_WINDOW_FOCUS);
    assert_eq!(request.application_id, "org.kde.konsole");
    assert_eq!(request.window_id.as_deref(), Some(WINDOW_ID));
    assert_eq!(request.original_user_turn, "focus Konsole");
}

#[test]
fn task4_window_focus_requires_canonical_uuid_without_braces() {
    for invalid in [
        "",
        "{cf28613a-cb0d-4d68-80bb-03111dfc1437}",
        "cf28613a-cb0d-4d68-80bb-03111dfc143",
        "cf28613a-cb0d-4d68-80bb-03111dfc14370",
        "cf28613a_cb0d_4d68_80bb_03111dfc1437",
        "CF28613A-CB0D-4D68-80BB-03111DFC1437",
        "not-a-window-id",
    ] {
        let mut value = focus_frame();
        value["window_id"] = serde_json::Value::String(invalid.to_string());
        assert_eq!(
            decode_user_action_request(&serde_json::to_vec(&value).unwrap()),
            Err(UserActionProtocolError::InvalidWindowId),
            "{invalid:?}"
        );
    }
}

#[test]
fn task4_window_focus_requires_window_id_and_task3_launch_rejects_one() {
    let mut missing = focus_frame();
    missing.as_object_mut().unwrap().remove("window_id");
    assert_eq!(
        decode_user_action_request(&serde_json::to_vec(&missing).unwrap()),
        Err(UserActionProtocolError::InvalidWindowId)
    );

    let launch = serde_json::json!({
        "contract": USER_ACTION_REQUEST_CONTRACT,
        "request_id": "krunner-launch-01234567",
        "action": USER_ACTION_APPLICATION_LAUNCH,
        "application_id": "org.kde.dolphin",
        "window_id": WINDOW_ID,
        "original_user_turn": "open Dolphin",
        "issued_at_boottime_ms": 123456_u64
    });
    assert_eq!(
        decode_user_action_request(&serde_json::to_vec(&launch).unwrap()),
        Err(UserActionProtocolError::InvalidWindowId)
    );
}

#[test]
fn task4_rejects_title_pid_geometry_and_other_authority_material() {
    for (field, value) in [
        ("caption", serde_json::json!("Konsole")),
        ("title", serde_json::json!("Konsole")),
        ("pid", serde_json::json!(4242)),
        ("x", serde_json::json!(0)),
        ("y", serde_json::json!(540)),
        ("width", serde_json::json!(960)),
        ("height", serde_json::json!(494)),
        ("stacking_order", serde_json::json!(1)),
    ] {
        let mut request = focus_frame();
        request[field] = value;
        assert_eq!(
            decode_user_action_request(&serde_json::to_vec(&request).unwrap()),
            Err(UserActionProtocolError::UnexpectedField),
            "{field}"
        );
    }
}

#[test]
fn task4_response_preserves_exact_selected_window_identity() {
    let response = user_action_response_for(
        USER_ACTION_WINDOW_FOCUS,
        Some("krunner-focus-0123456789".to_string()),
        UserActionResponseStatus::Unavailable,
        Some("org.kde.konsole".to_string()),
        Some(WINDOW_ID.to_string()),
        Some("window_focus_effect_disabled".to_string()),
    );
    let bytes = encode_user_action_response(&response).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(json["contract"], USER_ACTION_RESPONSE_CONTRACT);
    assert_eq!(json["action"], USER_ACTION_WINDOW_FOCUS);
    assert_eq!(json["application_id"], "org.kde.konsole");
    assert_eq!(json["window_id"], WINDOW_ID);
    assert_eq!(json["status"], "unavailable");
    assert_eq!(json["error"], "window_focus_effect_disabled");
}
