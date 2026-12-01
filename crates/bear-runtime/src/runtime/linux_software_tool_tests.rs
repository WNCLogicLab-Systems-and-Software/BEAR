use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::error::RuntimeError;
use super::linux_software_probe::{
    ExecutableLocator, LinuxSoftwareProbe, RawSoftwareCommandOutput, SoftwareCommand,
    SoftwareCommandOutput, SoftwareCommandRunner, SoftwareFileSystem, SoftwareProcessRunner,
    StrictSoftwareCommandRunner, parse_tool_version,
};
use super::software_inventory::{MAX_PROTON_INSTALLATIONS, SoftwareSection, SoftwareToolId};
use super::software_inventory_service::SoftwareProbe;

struct FixedToolRunner {
    results: BTreeMap<SoftwareToolId, Result<SoftwareCommandOutput, RuntimeError>>,
    calls: Arc<Mutex<Vec<SoftwareCommand>>>,
}

impl FixedToolRunner {
    fn new(
        results: BTreeMap<SoftwareToolId, Result<SoftwareCommandOutput, RuntimeError>>,
    ) -> (Self, Arc<Mutex<Vec<SoftwareCommand>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                results,
                calls: Arc::clone(&calls),
            },
            calls,
        )
    }
}

impl SoftwareCommandRunner for FixedToolRunner {
    fn run(&self, command: SoftwareCommand) -> Result<SoftwareCommandOutput, RuntimeError> {
        self.calls.lock().unwrap().push(command);
        match command {
            SoftwareCommand::DpkgList => Err(missing("dpkg-query")),
            SoftwareCommand::PacmanList => Err(missing("pacman")),
            SoftwareCommand::RpmList => Err(missing("rpm")),
            SoftwareCommand::FlatpakList => Err(missing("flatpak")),
            SoftwareCommand::SnapList => Err(missing("snap")),
            SoftwareCommand::ToolVersion(tool) => self
                .results
                .get(&tool)
                .cloned()
                .unwrap_or_else(|| Err(missing(command.display_name()))),
        }
    }
}

struct FixedLocator {
    path: Option<PathBuf>,
}

impl ExecutableLocator for FixedLocator {
    fn locate(&self, _command: SoftwareCommand) -> Result<Option<PathBuf>, RuntimeError> {
        Ok(self.path.clone())
    }
}

struct RecordingProcessRunner {
    calls: Arc<Mutex<usize>>,
}

impl SoftwareProcessRunner for RecordingProcessRunner {
    fn run(
        &self,
        _executable: &Path,
        _arguments: &[&str],
        _timeout: Duration,
        _output_limit: usize,
    ) -> Result<RawSoftwareCommandOutput, RuntimeError> {
        *self.calls.lock().unwrap() += 1;
        Ok(RawSoftwareCommandOutput {
            stdout: b"Steam 1.0.0.82\n".to_vec(),
            stderr: Vec::new(),
            success: true,
            exit_code: Some(0),
            truncated: false,
        })
    }
}

struct ProtonFileSystem {
    roots: Vec<PathBuf>,
    entries: BTreeMap<PathBuf, Result<Vec<String>, RuntimeError>>,
    calls: Arc<Mutex<Vec<PathBuf>>>,
}

impl ProtonFileSystem {
    fn new(
        roots: Vec<PathBuf>,
        entries: BTreeMap<PathBuf, Result<Vec<String>, RuntimeError>>,
    ) -> (Self, Arc<Mutex<Vec<PathBuf>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                roots,
                entries,
                calls: Arc::clone(&calls),
            },
            calls,
        )
    }
}

impl SoftwareFileSystem for ProtonFileSystem {
    fn proton_roots(&self) -> Vec<PathBuf> {
        self.roots.clone()
    }

    fn read_dir_names(&self, path: &Path) -> Result<Vec<String>, RuntimeError> {
        self.calls.lock().unwrap().push(path.to_path_buf());
        self.entries.get(path).cloned().unwrap_or_else(|| {
            Err(RuntimeError::ResourceUnavailable(
                "directory unavailable".into(),
            ))
        })
    }
}

fn output(stdout: impl Into<String>) -> SoftwareCommandOutput {
    SoftwareCommandOutput {
        stdout: stdout.into(),
        stderr: String::new(),
        truncated: false,
    }
}

fn missing(name: &str) -> RuntimeError {
    RuntimeError::ResourceUnavailable(format!("{name} is unavailable in PATH"))
}

fn empty_files() -> ProtonFileSystem {
    ProtonFileSystem::new(Vec::new(), BTreeMap::new()).0
}

#[test]
fn version_parsers_cover_every_fixed_tool() {
    let cases = [
        (SoftwareToolId::Git, "git version 2.45.2", "2.45.2"),
        (
            SoftwareToolId::Rustc,
            "rustc 1.88.0 (6b00bc388 2025-06-23)",
            "1.88.0",
        ),
        (
            SoftwareToolId::Cargo,
            "cargo 1.88.0 (873a06493 2025-05-10)",
            "1.88.0",
        ),
        (SoftwareToolId::Python3, "Python 3.13.5", "3.13.5"),
        (SoftwareToolId::Node, "v22.17.0", "22.17.0"),
        (SoftwareToolId::Npm, "10.9.2", "10.9.2"),
        (SoftwareToolId::Ollama, "ollama version is 0.32.5", "0.32.5"),
        (SoftwareToolId::Steam, "Steam 1.0.0.82", "1.0.0.82"),
        (SoftwareToolId::Wine, "wine-10.0", "10.0"),
        (SoftwareToolId::Flatpak, "Flatpak 1.16.0", "1.16.0"),
        (
            SoftwareToolId::Snap,
            "snap    2.71\nsnapd   2.71\nseries  16",
            "2.71",
        ),
    ];

    for (tool, source, expected) in cases {
        assert_eq!(parse_tool_version(tool, source).unwrap(), expected);
    }
}

#[test]
fn version_parser_uses_first_valid_line_and_removes_build_prose() {
    let version = parse_tool_version(
        SoftwareToolId::Git,
        "unrelated output\n/usr/bin/git version 9.9.9\ngit version 2.45.2 (build metadata)\n",
    )
    .unwrap();

    assert_eq!(version, "2.45.2");
    assert!(!version.contains('/'));
    assert!(!version.contains('\\'));
    assert!(!version.contains('\n'));
    assert!(!version.contains('('));
}

#[test]
fn version_parser_rejects_missing_or_path_like_versions() {
    for (tool, source) in [
        (SoftwareToolId::Git, "git version"),
        (SoftwareToolId::Node, "node version unknown"),
        (SoftwareToolId::Npm, "/tmp/10.9.2"),
        (SoftwareToolId::Wine, "wine-/home/bear/10.0"),
    ] {
        assert!(parse_tool_version(tool, source).is_err());
    }
}

#[test]
fn probe_collects_fixed_tool_versions_and_missing_records() {
    let mut results = BTreeMap::new();
    results.insert(SoftwareToolId::Git, Ok(output("git version 2.45.2\n")));
    results.insert(
        SoftwareToolId::Rustc,
        Ok(output("rustc 1.88.0 (6b00bc388 2025-06-23)\n")),
    );
    results.insert(SoftwareToolId::Node, Ok(output("v22.17.0\n")));
    results.insert(
        SoftwareToolId::Snap,
        Ok(output("snap 2.71\nsnapd 2.71\nseries 16\n")),
    );
    let (commands, calls) = FixedToolRunner::new(results);
    let probe = LinuxSoftwareProbe::with_sources(Box::new(commands), Box::new(empty_files()));

    let inventory = probe.probe(100).unwrap();
    let tools = inventory.tools.value().unwrap();

    assert_eq!(tools.len(), 11);
    let git = tools
        .iter()
        .find(|tool| tool.id == SoftwareToolId::Git)
        .unwrap();
    assert!(git.available);
    assert_eq!(git.version.as_deref(), Some("2.45.2"));
    let cargo = tools
        .iter()
        .find(|tool| tool.id == SoftwareToolId::Cargo)
        .unwrap();
    assert!(!cargo.available);
    assert_eq!(cargo.version, None);
    assert_eq!(
        calls
            .lock()
            .unwrap()
            .iter()
            .filter(|command| matches!(command, SoftwareCommand::ToolVersion(_)))
            .count(),
        11
    );
}

#[test]
fn steam_probe_treats_success_as_presence_without_version() {
    let mut results = BTreeMap::new();
    results.insert(SoftwareToolId::Steam, Ok(output("")));
    let (commands, _) = FixedToolRunner::new(results);
    let probe = LinuxSoftwareProbe::with_sources(Box::new(commands), Box::new(empty_files()));

    let inventory = probe.probe(150).unwrap();
    let steam = inventory
        .tools
        .value()
        .unwrap()
        .iter()
        .find(|tool| tool.id == SoftwareToolId::Steam)
        .unwrap();

    assert!(steam.available);
    assert_eq!(steam.version, None);
}

#[test]
fn strict_runner_does_not_execute_steam_to_detect_presence() {
    let calls = Arc::new(Mutex::new(0_usize));
    let runner = StrictSoftwareCommandRunner::with_sources(
        Box::new(FixedLocator {
            path: Some(PathBuf::from("/usr/games/steam")),
        }),
        Box::new(RecordingProcessRunner {
            calls: Arc::clone(&calls),
        }),
    );

    let output = runner
        .run(SoftwareCommand::ToolVersion(SoftwareToolId::Steam))
        .unwrap();

    assert_eq!(*calls.lock().unwrap(), 0);
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

#[test]
fn failed_tool_command_never_invents_a_version() {
    let mut results = BTreeMap::new();
    results.insert(
        SoftwareToolId::Cargo,
        Err(RuntimeError::ResourceUnavailable(
            "cargo exited with code 17: failure".into(),
        )),
    );
    let (commands, _) = FixedToolRunner::new(results);
    let probe = LinuxSoftwareProbe::with_sources(Box::new(commands), Box::new(empty_files()));

    let inventory = probe.probe(200).unwrap();
    let cargo = inventory
        .tools
        .value()
        .unwrap()
        .iter()
        .find(|tool| tool.id == SoftwareToolId::Cargo)
        .unwrap();

    assert!(!cargo.available);
    assert_eq!(cargo.version, None);
}

#[test]
fn proton_labels_are_path_free_sorted_and_deduplicated() {
    let root_one = PathBuf::from("/home/bear/.steam/root/compatibilitytools.d");
    let root_two = PathBuf::from("/home/bear/.local/share/Steam/steamapps/common");
    let mut entries = BTreeMap::new();
    entries.insert(
        root_one.clone(),
        Ok(vec![
            "Proton Experimental".into(),
            "GE-Proton10-10".into(),
            "Not A Compatibility Tool".into(),
            "../escape".into(),
        ]),
    );
    entries.insert(
        root_two.clone(),
        Ok(vec![
            "Proton 9.0".into(),
            "GE-Proton10-10".into(),
            "Half-Life 2".into(),
        ]),
    );
    let (files, calls) = ProtonFileSystem::new(vec![root_one.clone(), root_two.clone()], entries);
    let (commands, _) = FixedToolRunner::new(BTreeMap::new());
    let probe = LinuxSoftwareProbe::with_sources(Box::new(commands), Box::new(files));

    let inventory = probe.probe(300).unwrap();
    let proton = inventory.proton.value().unwrap();

    assert_eq!(
        proton
            .iter()
            .map(|installation| installation.label.as_str())
            .collect::<Vec<_>>(),
        vec!["GE-Proton10-10", "Proton 9.0", "Proton Experimental"]
    );
    assert_eq!(proton[0].version.as_deref(), Some("10-10"));
    assert_eq!(proton[1].version.as_deref(), Some("9.0"));
    assert_eq!(proton[2].version, None);
    assert_eq!(*calls.lock().unwrap(), vec![root_one, root_two]);

    let serialized = serde_json::to_string(&inventory).unwrap();
    assert!(!serialized.contains("/home/bear"));
    assert!(!serialized.contains(".steam"));
    assert!(!serialized.contains("steamapps/common"));
}

#[test]
fn proton_collection_keeps_the_first_thirty_two_sorted_labels() {
    let root = PathBuf::from("/home/bear/.steam/root/compatibilitytools.d");
    let mut labels = (0..MAX_PROTON_INSTALLATIONS + 4)
        .rev()
        .map(|index| format!("GE-Proton{index:02}"))
        .collect::<Vec<_>>();
    labels.push("Not Proton".into());
    let mut entries = BTreeMap::new();
    entries.insert(root.clone(), Ok(labels));
    let (files, _) = ProtonFileSystem::new(vec![root], entries);
    let (commands, _) = FixedToolRunner::new(BTreeMap::new());
    let probe = LinuxSoftwareProbe::with_sources(Box::new(commands), Box::new(files));

    let inventory = probe.probe(400).unwrap();
    let proton = inventory.proton.value().unwrap();

    assert_eq!(proton.len(), MAX_PROTON_INSTALLATIONS);
    assert_eq!(proton.first().unwrap().label, "GE-Proton00");
    assert_eq!(proton.last().unwrap().label, "GE-Proton31");
}

#[test]
fn unavailable_proton_roots_produce_an_unavailable_section() {
    let root = PathBuf::from("/home/bear/.steam/root/compatibilitytools.d");
    let mut entries = BTreeMap::new();
    entries.insert(
        root.clone(),
        Err(RuntimeError::ResourceUnavailable(
            "directory unavailable".into(),
        )),
    );
    let (files, _) = ProtonFileSystem::new(vec![root], entries);
    let (commands, _) = FixedToolRunner::new(BTreeMap::new());
    let probe = LinuxSoftwareProbe::with_sources(Box::new(commands), Box::new(files));

    let inventory = probe.probe(500).unwrap();

    assert!(matches!(
        inventory.proton,
        SoftwareSection::Unavailable { .. }
    ));
}
