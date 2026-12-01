use super::framing::{SurfaceFrameError, read_request_frame, write_response_frame};
use super::protocol::{MAX_REQUEST_FRAME_BYTES, MAX_RESPONSE_FRAME_BYTES};

#[test]
fn reads_exactly_one_newline_terminated_frame() {
    let mut input = std::io::Cursor::new(b"{\"a\":1}\nignored".to_vec());
    let frame = read_request_frame(&mut input).unwrap();
    assert_eq!(frame, b"{\"a\":1}");
}

#[test]
fn rejects_frame_over_limit_before_unbounded_growth() {
    let bytes = vec![b'a'; MAX_REQUEST_FRAME_BYTES + 2];
    let mut input = std::io::Cursor::new(bytes);
    assert!(matches!(
        read_request_frame(&mut input),
        Err(SurfaceFrameError::TooLarge)
    ));
}

#[test]
fn rejects_eof_without_newline() {
    let mut input = std::io::Cursor::new(b"{\"a\":1}".to_vec());
    assert!(matches!(
        read_request_frame(&mut input),
        Err(SurfaceFrameError::Truncated)
    ));
}

#[test]
fn rejects_empty_line() {
    let mut input = std::io::Cursor::new(b"\n".to_vec());
    assert!(matches!(
        read_request_frame(&mut input),
        Err(SurfaceFrameError::Empty)
    ));
}

#[test]
fn writes_newline_terminated_response() {
    let mut output = Vec::new();
    write_response_frame(
        &mut output,
        br#"{"ok":true}
"#,
    )
    .unwrap();
    assert_eq!(
        output,
        br#"{"ok":true}
"#
    );
}

#[test]
fn rejects_response_without_newline() {
    let mut output = Vec::new();
    assert!(matches!(
        write_response_frame(&mut output, br#"{"ok":true}"#),
        Err(SurfaceFrameError::Truncated)
    ));
}

#[test]
fn rejects_response_with_interior_newline() {
    let mut output = Vec::new();
    assert!(matches!(
        write_response_frame(&mut output, b"{\"a\":1}\n{\"b\":2}\n"),
        Err(SurfaceFrameError::Truncated)
    ));
}

#[test]
fn rejects_response_over_limit() {
    let mut output = Vec::new();
    let response = vec![b'a'; MAX_RESPONSE_FRAME_BYTES + 1];
    assert!(matches!(
        write_response_frame(&mut output, &response),
        Err(SurfaceFrameError::TooLarge)
    ));
}
