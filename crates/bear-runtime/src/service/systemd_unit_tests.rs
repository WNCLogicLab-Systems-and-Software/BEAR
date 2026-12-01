use std::path::Path;

#[test]
fn bjarki_bear_user_service_unit_has_bounded_lifecycle_contract() {
    let unit = std::fs::read_to_string(service_unit_path()).expect("systemd service unit exists");

    assert!(unit.contains("[Unit]"));
    assert!(unit.contains("Description=BJARKI BEAR Runtime"));
    assert!(unit.contains("Requires=bjarki-bear.socket"));
    assert!(unit.contains("After=bjarki-bear.socket"));
    assert!(unit.contains("[Service]"));
    assert!(unit.contains("Type=simple"));
    assert!(unit.contains("ExecStart=%h/.local/libexec/bjarki/bear/intelligence-core --service"));
    assert!(unit.contains("Restart=on-failure"));
    assert!(unit.contains("RestartSec=2"));
    assert!(unit.contains("[Install]"));
    assert!(unit.contains("WantedBy=default.target"));

    assert_no_forbidden_unit_content(&unit);
}

#[test]
fn bjarki_bear_socket_unit_has_bounded_activation_contract() {
    let unit = std::fs::read_to_string(socket_unit_path()).expect("systemd socket unit exists");

    assert!(unit.contains("[Unit]"));
    assert!(unit.contains("Description=BJARKI BEAR Runtime Socket"));
    assert!(unit.contains("[Socket]"));
    assert!(unit.contains("ListenStream=%t/bjarki/bear.sock"));
    assert!(unit.contains("DirectoryMode=0700"));
    assert!(unit.contains("SocketMode=0600"));
    assert!(unit.contains("Accept=no"));
    assert!(unit.contains("RemoveOnStop=yes"));
    assert!(unit.contains("[Install]"));
    assert!(unit.contains("WantedBy=sockets.target"));

    assert_no_forbidden_unit_content(&unit);
}

fn assert_no_forbidden_unit_content(unit: &str) {
    for forbidden in [
        "sudo",
        "Environment=OLLAMA_API_KEY",
        "OLLAMA_API_KEY",
        "ListenDatagram",
        "0.0.0.0",
        "127.0.0.1",
        "/bin/sh",
        "/usr/bin/sh",
        "/bin/bash",
        "/usr/bin/bash",
        "/root/",
    ] {
        assert!(
            !unit.contains(forbidden),
            "unit must not contain forbidden directive or wrapper: {forbidden}"
        );
    }
}

fn service_unit_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integrations/bjarki/systemd/bjarki-bear.service")
}

fn socket_unit_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integrations/bjarki/systemd/bjarki-bear.socket")
}

#[test]
fn standalone_bear_user_service_unit_isolates_state_socket_and_provider() {
    let unit_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd/bear.service");
    let unit = std::fs::read_to_string(unit_path).expect("standalone systemd service unit exists");

    assert!(unit.contains("[Unit]"));
    assert!(unit.contains("Description=BEAR Standalone Runtime Service"));
    assert!(unit.contains("Requires=bear.socket"));
    assert!(unit.contains("After=bear.socket"));
    assert!(unit.contains("[Service]"));
    assert!(unit.contains("Type=simple"));
    assert!(unit.contains("Environment=BEAR_STATE_DIR=%h/.local/state/bear"));
    assert!(unit.contains("Environment=BEAR_SOCKET_DIR=bear"));
    assert!(unit.contains("Environment=BEAR_AI_PROVIDER=none"));
    assert!(unit.contains("ExecStart=%h/.local/bin/bear --service"));
    assert!(unit.contains("Restart=on-failure"));
    assert!(unit.contains("RestartSec=2"));
    assert!(unit.contains("[Install]"));
    assert!(unit.contains("WantedBy=default.target"));
    assert!(!unit.contains("workbenchos"));
    assert!(!unit.contains("bjarki"));

    assert_no_forbidden_unit_content(&unit);
}

#[test]
fn standalone_bear_socket_unit_uses_isolated_bear_namespace() {
    let unit_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/systemd/bear.socket");
    let unit = std::fs::read_to_string(unit_path).expect("standalone systemd socket unit exists");

    assert!(unit.contains("[Unit]"));
    assert!(unit.contains("Description=BEAR Standalone Runtime Socket"));
    assert!(unit.contains("[Socket]"));
    assert!(unit.contains("ListenStream=%t/bear/bear.sock"));
    assert!(unit.contains("DirectoryMode=0700"));
    assert!(unit.contains("SocketMode=0600"));
    assert!(unit.contains("Accept=no"));
    assert!(unit.contains("RemoveOnStop=yes"));
    assert!(unit.contains("[Install]"));
    assert!(unit.contains("WantedBy=sockets.target"));
    assert!(!unit.contains("bjarki"));

    assert_no_forbidden_unit_content(&unit);
}
