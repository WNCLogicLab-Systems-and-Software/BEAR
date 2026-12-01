use super::protocol::{
    MAX_QUERY_CHARS, MAX_REQUEST_ID_CHARS, MAX_RESPONSE_FRAME_BYTES, MAX_RESPONSE_TEXT_BYTES,
    MAX_SCOPE_CHARS, REQUEST_CONTRACT, REQUEST_TYPE_CHAT_SUBMIT, RESPONSE_CONTRACT,
    SurfaceProtocolError, SurfaceResponse, SurfaceResponseKind, SurfaceResponseStatus,
    decode_request, encode_response, rejected_response,
};

#[test]
fn valid_chat_submit_preserves_original_human_query() {
    let frame = br#"{"contract":"bear.surface.request.v1","request_id":"surface-1","type":"chat.submit","query":"open Steam","scope":"desktop"}"#;
    let request = decode_request(frame).unwrap();

    assert_eq!(request.request_id, "surface-1");
    assert_eq!(request.query, "open Steam");
    assert_eq!(request.scope.as_deref(), Some("desktop"));
}

#[test]
fn authority_bearing_unknown_field_is_rejected() {
    let frame = br#"{"contract":"bear.surface.request.v1","request_id":"surface-1","type":"chat.submit","query":"open Steam","authorized":true}"#;
    assert_eq!(
        decode_request(frame),
        Err(SurfaceProtocolError::UnexpectedField)
    );
}

#[test]
fn wrong_contract_is_rejected() {
    let frame = br#"{"contract":"bear.surface.request.v2","request_id":"surface-1","type":"chat.submit","query":"hello"}"#;
    assert_eq!(
        decode_request(frame),
        Err(SurfaceProtocolError::InvalidContract)
    );
}

#[test]
fn wrong_request_type_is_rejected() {
    let frame = br#"{"contract":"bear.surface.request.v1","request_id":"surface-1","type":"operation.execute","query":"hello"}"#;
    assert_eq!(
        decode_request(frame),
        Err(SurfaceProtocolError::InvalidRequestType)
    );
}

#[test]
fn blank_and_oversize_fields_are_rejected() {
    let frame = |request_id: &str, query: &str, scope: Option<&str>| {
        format!(
            r#"{{"contract":"{REQUEST_CONTRACT}","request_id":"{request_id}","type":"{REQUEST_TYPE_CHAT_SUBMIT}","query":"{query}"{scope}}}"#,
            scope = scope
                .map(|value| format!(r#","scope":"{value}""#))
                .unwrap_or_default()
        )
    };

    assert_eq!(
        decode_request(frame(" ", "hello", None).as_bytes()),
        Err(SurfaceProtocolError::InvalidRequestId)
    );
    assert_eq!(
        decode_request(frame("surface-1", " ", None).as_bytes()),
        Err(SurfaceProtocolError::InvalidQuery)
    );
    assert_eq!(
        decode_request(frame("surface-1", "hello", Some(" ")).as_bytes()),
        Err(SurfaceProtocolError::InvalidScope)
    );
    assert_eq!(
        decode_request(frame(&"x".repeat(MAX_REQUEST_ID_CHARS + 1), "hello", None).as_bytes()),
        Err(SurfaceProtocolError::InvalidRequestId)
    );
    assert_eq!(
        decode_request(frame("surface-1", &"x".repeat(MAX_QUERY_CHARS + 1), None).as_bytes()),
        Err(SurfaceProtocolError::InvalidQuery)
    );
    assert_eq!(
        decode_request(
            frame("surface-1", "hello", Some(&"x".repeat(MAX_SCOPE_CHARS + 1))).as_bytes()
        ),
        Err(SurfaceProtocolError::InvalidScope)
    );
}

#[test]
fn malformed_json_utf8_and_forbidden_controls_are_rejected() {
    assert_eq!(
        decode_request(br#"{"#),
        Err(SurfaceProtocolError::InvalidJson)
    );
    assert_eq!(
        decode_request(&[0xff]),
        Err(SurfaceProtocolError::InvalidUtf8)
    );

    let request_id_frame = format!(
        r#"{{"contract":"{REQUEST_CONTRACT}","request_id":"surface\u0001","type":"{REQUEST_TYPE_CHAT_SUBMIT}","query":"hello"}}"#
    );
    assert_eq!(
        decode_request(request_id_frame.as_bytes()),
        Err(SurfaceProtocolError::InvalidRequestId)
    );
    let scope_frame = format!(
        r#"{{"contract":"{REQUEST_CONTRACT}","request_id":"surface-1","type":"{REQUEST_TYPE_CHAT_SUBMIT}","query":"hello","scope":"desk\u0001top"}}"#
    );
    assert_eq!(
        decode_request(scope_frame.as_bytes()),
        Err(SurfaceProtocolError::InvalidScope)
    );

    let frame = format!(
        r#"{{"contract":"{REQUEST_CONTRACT}","request_id":"surface-1","type":"{REQUEST_TYPE_CHAT_SUBMIT}","query":"hello\u0001"}}"#
    );
    assert_eq!(
        decode_request(frame.as_bytes()),
        Err(SurfaceProtocolError::InvalidQuery)
    );
}

#[test]
fn response_encodes_contract_status_kind_and_bounded_text() {
    let response = SurfaceResponse {
        contract: "bear.surface.response.v1",
        request_id: Some("surface-1".to_string()),
        status: SurfaceResponseStatus::Ok,
        kind: SurfaceResponseKind::Conversation,
        text: "hello".to_string(),
        error: None,
    };
    let bytes = encode_response(&response).unwrap();
    assert!(bytes.ends_with(b"\n"));
    assert!(bytes.len() <= MAX_RESPONSE_FRAME_BYTES);
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["contract"], "bear.surface.response.v1");
    assert_eq!(json["status"], "ok");
    assert_eq!(json["kind"], "conversation");

    let oversized = SurfaceResponse {
        text: "x".repeat(MAX_RESPONSE_TEXT_BYTES + 1),
        ..response
    };
    assert_eq!(
        encode_response(&oversized),
        Err(SurfaceProtocolError::ResponseTooLarge)
    );
}

#[test]
fn rejected_response_uses_response_contract_and_rejected_error_shape() {
    let response = rejected_response(Some("surface-1".to_string()), "invalid_query", "Rejected");

    assert_eq!(response.contract, RESPONSE_CONTRACT);
    assert_eq!(response.request_id.as_deref(), Some("surface-1"));
    assert_eq!(response.status, SurfaceResponseStatus::Rejected);
    assert_eq!(response.kind, SurfaceResponseKind::Error);
    assert_eq!(response.text, "Rejected");
    assert_eq!(response.error.as_deref(), Some("invalid_query"));
}
