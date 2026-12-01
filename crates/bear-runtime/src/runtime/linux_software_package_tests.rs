use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};

use super::error::RuntimeError;
use super::linux_software_probe::{
    LinuxSoftwareProbe, SoftwareCommand, SoftwareCommandOutput, SoftwareCommandRunner,
    SoftwareFileSystem, parse_dpkg_packages, parse_flatpak_packages, parse_pacman_packages,
    parse_rpm_packages, parse_snap_packages,
};
use super::software_inventory::{MAX_INSTALLED_PACKAGES, PackageManagerKind, SoftwareSection};
use super::software_inventory_service::SoftwareProbe;

struct ScriptState {
    expected: VecDeque<(SoftwareCommand, Result<SoftwareCommandOutput, RuntimeError>)>,
    calls: Vec<SoftwareCommand>,
}

struct ScriptedCommandRunner {
    state: Arc<Mutex<ScriptState>>,
}

impl ScriptedCommandRunner {
    fn new(
        expected: Vec<(SoftwareCommand, Result<SoftwareCommandOutput, RuntimeError>)>,
    ) -> (Self, Arc<Mutex<ScriptState>>) {
        let state = Arc::new(Mutex::new(ScriptState {
            expected: expected.into(),
            calls: Vec::new(),
        }));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl SoftwareCommandRunner for ScriptedCommandRunner {
    fn run(&self, command: SoftwareCommand) -> Result<SoftwareCommandOutput, RuntimeError> {
        let mut state = self.state.lock().unwrap();
        state.calls.push(command);

        if let Some((expected, _)) = state.expected.front() {
            if command == *expected {
                return state
                    .expected
                    .pop_front()
                    .expect("front entry must still exist")
                    .1;
            }
        }

        Err(RuntimeError::ResourceUnavailable(format!(
            "{} is unavailable in PATH",
            command.display_name()
        )))
    }
}

struct EmptySoftwareFileSystem;

impl SoftwareFileSystem for EmptySoftwareFileSystem {
    fn read_dir_names(&self, _path: &Path) -> Result<Vec<String>, RuntimeError> {
        Ok(Vec::new())
    }
}

fn output(stdout: impl Into<String>) -> SoftwareCommandOutput {
    SoftwareCommandOutput {
        stdout: stdout.into(),
        stderr: String::new(),
        truncated: false,
    }
}

#[test]
fn dpkg_fixture_normalizes_architecture_suffixes_and_deduplicates() {
    let parsed = parse_dpkg_packages(
        "git\t1:2.45.2-1ubuntu1\n\
         libc6:amd64\t2.39-0ubuntu8\n\
         libc6:i386\t2.39-0ubuntu8\n\
         ollama\t0.32.5\n\
         git\t1:2.45.2-1ubuntu1\n",
    )
    .unwrap();

    assert_eq!(parsed.kind, PackageManagerKind::Dpkg);
    assert_eq!(parsed.installed_count, 3);
    assert!(!parsed.truncated);
    assert_eq!(
        parsed
            .packages
            .iter()
            .map(|package| package.name.as_str())
            .collect::<Vec<_>>(),
        vec!["git", "libc6", "ollama"]
    );
    assert_eq!(parsed.packages[1].version.as_deref(), Some("2.39-0ubuntu8"));
}

#[test]
fn dpkg_rejects_malformed_fields_and_path_like_names() {
    for fixture in [
        "git 2.45.2\n",
        "git\t2.45.2\textra\n",
        "../git\t2.45.2\n",
        "BadName\t2.45.2\n",
    ] {
        assert!(
            parse_dpkg_packages(fixture).is_err(),
            "fixture: {fixture:?}"
        );
    }
}

#[test]
fn flatpak_fixture_parses_application_ids_and_versions() {
    let parsed = parse_flatpak_packages(
        "com.valvesoftware.Steam\t1.0.0.82\n\
         org.godotengine.Godot\t4.7.1\n",
    )
    .unwrap();

    assert_eq!(parsed.kind, PackageManagerKind::Flatpak);
    assert_eq!(parsed.installed_count, 2);
    assert_eq!(parsed.packages[0].name, "com.valvesoftware.Steam");
    assert_eq!(parsed.packages[1].name, "org.godotengine.Godot");
}

#[test]
fn flatpak_rejects_malformed_application_rows() {
    for fixture in [
        "com.valvesoftware.Steam 1.0.0.82\n",
        "com/valvesoftware/Steam\t1.0.0.82\n",
        "com..Steam\t1.0.0.82\n",
    ] {
        assert!(
            parse_flatpak_packages(fixture).is_err(),
            "fixture: {fixture:?}"
        );
    }
}

#[test]
fn snap_fixture_validates_header_and_ignores_trailing_columns() {
    let parsed = parse_snap_packages(
        "Name      Version   Rev   Tracking       Publisher   Notes\n\
         code      1.102.0   210   latest/stable  vscode✓     classic\n\
         firefox   141.0.3   6500  latest/stable  mozilla✓    -\n",
    )
    .unwrap();

    assert_eq!(parsed.kind, PackageManagerKind::Snap);
    assert_eq!(parsed.installed_count, 2);
    assert_eq!(parsed.packages[0].name, "code");
    assert_eq!(parsed.packages[1].name, "firefox");
    assert_eq!(parsed.packages[1].version.as_deref(), Some("141.0.3"));
}

#[test]
fn snap_rejects_missing_or_changed_fixed_header() {
    for fixture in [
        "code 1.102.0 210 latest/stable vscode classic\n",
        "Package Version Rev Tracking Publisher Notes\ncode 1.102.0 210 latest/stable vscode classic\n",
        "Name Version\ncode 1.102.0\n",
    ] {
        assert!(
            parse_snap_packages(fixture).is_err(),
            "fixture: {fixture:?}"
        );
    }
}

#[test]
fn package_record_limit_retains_deterministic_sorted_prefix() {
    let mut fixture = String::new();
    for index in (0..MAX_INSTALLED_PACKAGES + 3).rev() {
        fixture.push_str(&format!("pkg-{index:05}\t1.0\n"));
    }

    let parsed = parse_dpkg_packages(&fixture).unwrap();

    assert_eq!(parsed.packages.len(), MAX_INSTALLED_PACKAGES);
    assert_eq!(parsed.installed_count, (MAX_INSTALLED_PACKAGES + 3) as u32);
    assert!(parsed.truncated);
    assert_eq!(parsed.packages.first().unwrap().name, "pkg-00000");
    assert_eq!(parsed.packages.last().unwrap().name, "pkg-24999");
}

#[test]
fn missing_flatpak_does_not_erase_valid_dpkg_and_snap_results() {
    let (commands, state) = ScriptedCommandRunner::new(vec![
        (SoftwareCommand::DpkgList, Ok(output("git\t2.45.2\n"))),
        (
            SoftwareCommand::FlatpakList,
            Err(RuntimeError::ResourceUnavailable(
                "flatpak is unavailable in PATH".into(),
            )),
        ),
        (
            SoftwareCommand::SnapList,
            Ok(output(
                "Name Version Rev Tracking Publisher Notes\ncode 1.102.0 210 latest/stable vscode classic\n",
            )),
        ),
    ]);
    let probe =
        LinuxSoftwareProbe::with_sources(Box::new(commands), Box::new(EmptySoftwareFileSystem));

    let inventory = probe.probe(123).unwrap();
    let managers = inventory.package_managers.value().unwrap();

    assert_eq!(
        managers
            .iter()
            .map(|manager| manager.kind)
            .collect::<Vec<_>>(),
        vec![PackageManagerKind::Dpkg, PackageManagerKind::Snap]
    );
    assert!(matches!(inventory.tools, SoftwareSection::Available { .. }));
    assert!(matches!(
        inventory.proton,
        SoftwareSection::Unavailable { .. }
    ));
    assert!(state.lock().unwrap().expected.is_empty());
}

#[test]
fn malformed_snap_output_fails_only_snap_collection() {
    let (commands, _) = ScriptedCommandRunner::new(vec![
        (SoftwareCommand::DpkgList, Ok(output("git\t2.45.2\n"))),
        (
            SoftwareCommand::FlatpakList,
            Ok(output("org.godotengine.Godot\t4.7.1\n")),
        ),
        (
            SoftwareCommand::SnapList,
            Ok(output("Package Version\ncode 1.102.0\n")),
        ),
    ]);
    let probe =
        LinuxSoftwareProbe::with_sources(Box::new(commands), Box::new(EmptySoftwareFileSystem));

    let inventory = probe.probe(456).unwrap();
    let managers = inventory.package_managers.value().unwrap();

    assert_eq!(
        managers
            .iter()
            .map(|manager| manager.kind)
            .collect::<Vec<_>>(),
        vec![PackageManagerKind::Dpkg, PackageManagerKind::Flatpak]
    );
}

#[test]
fn bounded_command_output_failure_is_isolated_to_that_manager() {
    let (commands, _) = ScriptedCommandRunner::new(vec![
        (SoftwareCommand::DpkgList, Ok(output("git\t2.45.2\n"))),
        (
            SoftwareCommand::FlatpakList,
            Ok(SoftwareCommandOutput {
                stdout: "org.godotengine.Godot\t4.7.1\n".into(),
                stderr: String::new(),
                truncated: true,
            }),
        ),
        (
            SoftwareCommand::SnapList,
            Ok(output(
                "Name Version Rev Tracking Publisher Notes\ncode 1.102.0 210 latest/stable vscode classic\n",
            )),
        ),
    ]);
    let probe =
        LinuxSoftwareProbe::with_sources(Box::new(commands), Box::new(EmptySoftwareFileSystem));

    let inventory = probe.probe(789).unwrap();
    let managers = inventory.package_managers.value().unwrap();

    assert_eq!(
        managers
            .iter()
            .map(|manager| manager.kind)
            .collect::<Vec<_>>(),
        vec![PackageManagerKind::Dpkg, PackageManagerKind::Snap]
    );
}

#[test]
fn pacman_fixture_parses_space_separated_packages() {
    let parsed = parse_pacman_packages(
        "coreutils 9.4-1\n\
         git 2.44.0-1\n\
         linux 6.8.9.arch1-1\n",
    )
    .unwrap();

    assert_eq!(parsed.kind, PackageManagerKind::Pacman);
    assert_eq!(parsed.installed_count, 3);
    assert!(!parsed.truncated);
    assert_eq!(parsed.packages[0].name, "coreutils");
    assert_eq!(parsed.packages[0].version.as_deref(), Some("9.4-1"));
    assert_eq!(parsed.packages[1].name, "git");
    assert_eq!(parsed.packages[2].name, "linux");
}

#[test]
fn pacman_rejects_malformed_lines() {
    for fixture in [
        "coreutils\n",
        "coreutils 9.4-1 extra\n",
        "../coreutils 9.4-1\n",
    ] {
        assert!(
            parse_pacman_packages(fixture).is_err(),
            "fixture: {fixture:?}"
        );
    }
}

#[test]
fn rpm_fixture_parses_tab_separated_packages() {
    let parsed = parse_rpm_packages(
        "glibc\t2.38-14.fc39\n\
         kernel\t6.8.8-300.fc39\n\
         systemd\t254.10-1.fc39\n",
    )
    .unwrap();

    assert_eq!(parsed.kind, PackageManagerKind::Rpm);
    assert_eq!(parsed.installed_count, 3);
    assert!(!parsed.truncated);
    assert_eq!(parsed.packages[0].name, "glibc");
    assert_eq!(parsed.packages[0].version.as_deref(), Some("2.38-14.fc39"));
    assert_eq!(parsed.packages[1].name, "kernel");
    assert_eq!(parsed.packages[2].name, "systemd");
}

#[test]
fn rpm_rejects_malformed_lines() {
    for fixture in [
        "glibc 2.38-14\n",
        "glibc\t2.38-14\textra\n",
        "../glibc\t2.38-14\n",
    ] {
        assert!(parse_rpm_packages(fixture).is_err(), "fixture: {fixture:?}");
    }
}
