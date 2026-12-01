use crate::service::build_identity::{PACKAGE_VERSION, SOURCE_REVISION, build_identity_text};

#[test]
fn build_identity_is_deterministic_and_compile_time_only() {
    let first = build_identity_text();
    let second = build_identity_text();

    assert_eq!(first, second);
    assert_eq!(
        first,
        format!("bear {PACKAGE_VERSION}\nsource_revision={SOURCE_REVISION}")
    );
}

#[test]
fn build_identity_has_exact_two_line_contract() {
    let rendered = build_identity_text();
    let lines = rendered.lines().collect::<Vec<_>>();

    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], format!("bear {PACKAGE_VERSION}"));
    assert_eq!(lines[1], format!("source_revision={SOURCE_REVISION}"));
}
