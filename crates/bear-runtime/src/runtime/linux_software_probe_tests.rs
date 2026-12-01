use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use super::error::RuntimeError;
use super::linux_software_probe::{
    ExecutableLocator, HostSoftwareFileSystem, HostSoftwareProcessRunner,
    MAX_PACKAGE_COMMAND_OUTPUT_BYTES, MAX_VERSION_COMMAND_OUTPUT_BYTES, PACKAGE_COMMAND_TIMEOUT,
    PathExecutableLocator, RawSoftwareCommandOutput, SoftwareCommand, SoftwareCommandOutput,
    SoftwareCommandRunner, SoftwareFileSystem, SoftwareProcessRunner, StrictSoftwareCommandRunner,
    VERSION_COMMAND_TIMEOUT,
};
use super::software_inventory::SoftwareToolId;

fn isolated_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after Unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "workbenchos-linux-software-probe-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&root).expect("temporary probe root should be created");
    root
}

struct FakeLocator {
    path: Option<PathBuf>,
}

impl ExecutableLocator for FakeLocator {
    fn locate(&self, _command: SoftwareCommand) -> Result<Option<PathBuf>, RuntimeError> {
        Ok(self.path.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcessCall {
    executable: PathBuf,
    arguments: Vec<String>,
    timeout: Duration,
    output_limit: usize,
}

struct ProcessState {
    result: Option<Result<RawSoftwareCommandOutput, RuntimeError>>,
    calls: Vec<ProcessCall>,
}

struct FakeProcessRunner {
    state: Arc<Mutex<ProcessState>>,
}

impl FakeProcessRunner {
    fn successful(stdout: impl Into<Vec<u8>>) -> (Self, Arc<Mutex<ProcessState>>) {
        Self::with_output(RawSoftwareCommandOutput {
            stdout: stdout.into(),
            stderr: Vec::new(),
            success: true,
            exit_code: Some(0),
            truncated: false,
        })
    }

    fn with_output(output: RawSoftwareCommandOutput) -> (Self, Arc<Mutex<ProcessState>>) {
        let state = Arc::new(Mutex::new(ProcessState {
            result: Some(Ok(output)),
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

impl SoftwareProcessRunner for FakeProcessRunner {
    fn run(
        &self,
        executable: &Path,
        arguments: &[&str],
        timeout: Duration,
        output_limit: usize,
    ) -> Result<RawSoftwareCommandOutput, RuntimeError> {
        let mut state = self.state.lock().unwrap();
        state.calls.push(ProcessCall {
            executable: executable.to_path_buf(),
            arguments: arguments.iter().map(|value| (*value).to_string()).collect(),
            timeout,
            output_limit,
        });
        state
            .result
            .take()
            .expect("a fake process result must be configured")
    }
}

#[test]
fn package_commands_have_exact_closed_specs() {
    assert_eq!(
        SoftwareCommand::DpkgList.spec(),
        (
            "dpkg-query",
            &["-W", "-f=${binary:Package}\\t${Version}\\n"] as &[&str],
        )
    );
    assert_eq!(
        SoftwareCommand::FlatpakList.spec(),
        (
            "flatpak",
            &["list", "--app", "--columns=application,version"] as &[&str],
        )
    );
    assert_eq!(
        SoftwareCommand::SnapList.spec(),
        ("snap", &["list"] as &[&str])
    );

    for command in [
        SoftwareCommand::DpkgList,
        SoftwareCommand::FlatpakList,
        SoftwareCommand::SnapList,
    ] {
        assert_eq!(command.timeout(), PACKAGE_COMMAND_TIMEOUT);
        assert_eq!(command.output_limit(), MAX_PACKAGE_COMMAND_OUTPUT_BYTES);
        assert!(command.is_package_inventory());
    }
}

#[test]
fn tool_version_registry_is_fixed_and_uses_short_timeout() {
    let expected = [
        (SoftwareToolId::Git, "git", &["--version"] as &[&str]),
        (SoftwareToolId::Rustc, "rustc", &["--version"] as &[&str]),
        (SoftwareToolId::Cargo, "cargo", &["--version"] as &[&str]),
        (
            SoftwareToolId::Python3,
            "python3",
            &["--version"] as &[&str],
        ),
        (SoftwareToolId::Node, "node", &["--version"] as &[&str]),
        (SoftwareToolId::Npm, "npm", &["--version"] as &[&str]),
        (SoftwareToolId::Ollama, "ollama", &["--version"] as &[&str]),
        (SoftwareToolId::Steam, "steam", &["--version"] as &[&str]),
        (SoftwareToolId::Wine, "wine", &["--version"] as &[&str]),
        (
            SoftwareToolId::Flatpak,
            "flatpak",
            &["--version"] as &[&str],
        ),
        (SoftwareToolId::Snap, "snap", &["version"] as &[&str]),
    ];

    for (tool, program, arguments) in expected {
        let command = SoftwareCommand::ToolVersion(tool);
        assert_eq!(command.spec(), (program, arguments));
        assert_eq!(command.timeout(), VERSION_COMMAND_TIMEOUT);
        assert_eq!(command.output_limit(), MAX_VERSION_COMMAND_OUTPUT_BYTES);
        assert!(!command.is_package_inventory());
    }
}

#[test]
fn strict_runner_passes_only_registry_arguments_and_package_limits() {
    let executable = PathBuf::from("/fixed/dpkg-query");
    let (process, process_state) = FakeProcessRunner::successful(b"git\t2.45.2\n".to_vec());
    let runner = StrictSoftwareCommandRunner::with_sources(
        Box::new(FakeLocator {
            path: Some(executable.clone()),
        }),
        Box::new(process),
    );

    let output = runner.run(SoftwareCommand::DpkgList).unwrap();

    assert_eq!(output.stdout, "git\t2.45.2\n");
    assert!(!output.truncated);
    let state = process_state.lock().unwrap();
    assert_eq!(state.calls.len(), 1);
    assert_eq!(state.calls[0].executable, executable);
    assert_eq!(
        state.calls[0].arguments,
        vec!["-W", "-f=${binary:Package}\\t${Version}\\n"]
    );
    assert_eq!(state.calls[0].timeout, PACKAGE_COMMAND_TIMEOUT);
    assert_eq!(
        state.calls[0].output_limit,
        MAX_PACKAGE_COMMAND_OUTPUT_BYTES
    );
}

#[test]
fn missing_fixed_executable_is_reported_as_unavailable() {
    let (process, _) = FakeProcessRunner::successful(Vec::<u8>::new());
    let runner = StrictSoftwareCommandRunner::with_sources(
        Box::new(FakeLocator { path: None }),
        Box::new(process),
    );

    let error = runner
        .run(SoftwareCommand::ToolVersion(SoftwareToolId::Git))
        .unwrap_err();

    assert!(error.to_string().contains("git"));
    assert!(error.to_string().contains("unavailable"));
}

#[test]
fn invalid_utf8_is_rejected_without_lossy_conversion() {
    let (process, _) = FakeProcessRunner::with_output(RawSoftwareCommandOutput {
        stdout: vec![0xff, 0xfe],
        stderr: Vec::new(),
        success: true,
        exit_code: Some(0),
        truncated: false,
    });
    let runner = StrictSoftwareCommandRunner::with_sources(
        Box::new(FakeLocator {
            path: Some(PathBuf::from("/fixed/git")),
        }),
        Box::new(process),
    );

    let error = runner
        .run(SoftwareCommand::ToolVersion(SoftwareToolId::Git))
        .unwrap_err();

    assert!(error.to_string().contains("invalid UTF-8"));
}

#[test]
fn nonzero_exit_returns_bounded_stderr_and_no_output() {
    let (process, _) = FakeProcessRunner::with_output(RawSoftwareCommandOutput {
        stdout: b"must not escape".to_vec(),
        stderr: vec![b'x'; 1_000],
        success: false,
        exit_code: Some(17),
        truncated: false,
    });
    let runner = StrictSoftwareCommandRunner::with_sources(
        Box::new(FakeLocator {
            path: Some(PathBuf::from("/fixed/git")),
        }),
        Box::new(process),
    );

    let error = runner
        .run(SoftwareCommand::ToolVersion(SoftwareToolId::Git))
        .unwrap_err();
    let message = error.to_string();

    assert!(message.contains("git"));
    assert!(message.contains("17"));
    assert!(message.len() < 400);
    assert!(!message.contains("must not escape"));
}

#[cfg(unix)]
#[test]
fn path_locator_finds_only_executable_fixed_candidates() {
    let root = isolated_root("locator");
    let git = root.join("git");
    fs::write(&git, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();

    let locator = PathExecutableLocator::with_search_paths(vec![root.clone()]);
    assert_eq!(
        locator
            .locate(SoftwareCommand::ToolVersion(SoftwareToolId::Git))
            .unwrap(),
        Some(git.clone())
    );

    fs::set_permissions(&git, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        locator
            .locate(SoftwareCommand::ToolVersion(SoftwareToolId::Git))
            .unwrap(),
        None
    );

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn host_process_runner_enforces_timeout_and_kills_child() {
    let root = isolated_root("timeout");
    let script = root.join("slow-command");
    fs::write(&script, "#!/bin/sh\nwhile :; do :; done\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let runner = HostSoftwareProcessRunner;
    let started = Instant::now();

    let error = runner
        .run(&script, &[], Duration::from_millis(50), 128)
        .unwrap_err();

    assert!(
        error.to_string().contains("timed out"),
        "unexpected timeout-runner error: {error}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn host_process_runner_bounds_stdout_and_stderr() {
    let root = isolated_root("bounded-output");
    let script = root.join("loud-command");
    fs::write(
        &script,
        "#!/bin/sh\nprintf 'abcdefghijklmnopqrstuvwxyz'\nprintf 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' >&2\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let runner = HostSoftwareProcessRunner;

    let output = runner
        .run(&script, &[], Duration::from_secs(1), 10)
        .unwrap();

    assert_eq!(output.stdout.len(), 10);
    assert_eq!(output.stderr.len(), 10);
    assert!(output.truncated);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn host_software_filesystem_returns_sorted_entry_names_only() {
    let root = isolated_root("filesystem");
    fs::create_dir(root.join("z-last")).unwrap();
    fs::create_dir(root.join("a-first")).unwrap();
    fs::write(root.join("middle"), "ignored content").unwrap();
    let files = HostSoftwareFileSystem;

    let names = files.read_dir_names(&root).unwrap();

    assert_eq!(names, vec!["a-first", "middle", "z-last"]);
    assert!(
        names
            .iter()
            .all(|name| !name.contains(root.to_string_lossy().as_ref()))
    );
    fs::remove_dir_all(root).unwrap();
}

#[allow(dead_code)]
fn assert_output_type_is_public_contract(_: SoftwareCommandOutput) {}
