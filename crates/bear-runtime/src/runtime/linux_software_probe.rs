use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use super::error::RuntimeError;
use super::software_inventory::{
    InstalledPackage, MAX_INSTALLED_PACKAGES, MAX_PROTON_INSTALLATIONS, MAX_SOFTWARE_TEXT_BYTES,
    PackageManagerInventory, PackageManagerKind, ProtonInstallation,
    SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection, SoftwareTool,
    SoftwareToolId, truncate_utf8,
};
use super::software_inventory_service::SoftwareProbe;

pub const VERSION_COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
pub const PACKAGE_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_VERSION_COMMAND_OUTPUT_BYTES: usize = 65_536;
pub const MAX_PACKAGE_COMMAND_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_COMMAND_ERROR_BYTES: usize = 240;
const MAX_VERSION_SOURCE_LINE_BYTES: usize = 1_024;

const ALL_SOFTWARE_TOOLS: [SoftwareToolId; 11] = [
    SoftwareToolId::Git,
    SoftwareToolId::Rustc,
    SoftwareToolId::Cargo,
    SoftwareToolId::Python3,
    SoftwareToolId::Node,
    SoftwareToolId::Npm,
    SoftwareToolId::Ollama,
    SoftwareToolId::Steam,
    SoftwareToolId::Wine,
    SoftwareToolId::Flatpak,
    SoftwareToolId::Snap,
];

type PackageParser = fn(&str) -> Result<PackageManagerInventory, RuntimeError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftwareCommand {
    DpkgList,
    PacmanList,
    RpmList,
    FlatpakList,
    SnapList,
    ToolVersion(SoftwareToolId),
}

impl SoftwareCommand {
    pub const fn spec(self) -> (&'static str, &'static [&'static str]) {
        let candidates = self.candidates();
        (candidates[0], self.arguments())
    }

    pub const fn candidates(self) -> &'static [&'static str] {
        match self {
            Self::DpkgList => &["dpkg-query"],
            Self::PacmanList => &["pacman"],
            Self::RpmList => &["rpm"],
            Self::FlatpakList => &["flatpak"],
            Self::SnapList => &["snap"],
            Self::ToolVersion(tool) => tool_candidates(tool),
        }
    }

    pub const fn arguments(self) -> &'static [&'static str] {
        match self {
            Self::DpkgList => &["-W", "-f=${binary:Package}\\t${Version}\\n"],
            Self::PacmanList => &["-Q"],
            Self::RpmList => &["-qa", "--queryformat", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"],
            Self::FlatpakList => &["list", "--app", "--columns=application,version"],
            Self::SnapList => &["list"],
            Self::ToolVersion(tool) => tool_arguments(tool),
        }
    }

    pub const fn timeout(self) -> Duration {
        if self.is_package_inventory() {
            PACKAGE_COMMAND_TIMEOUT
        } else {
            VERSION_COMMAND_TIMEOUT
        }
    }

    pub const fn output_limit(self) -> usize {
        if self.is_package_inventory() {
            MAX_PACKAGE_COMMAND_OUTPUT_BYTES
        } else {
            MAX_VERSION_COMMAND_OUTPUT_BYTES
        }
    }

    pub const fn is_package_inventory(self) -> bool {
        matches!(
            self,
            Self::DpkgList | Self::PacmanList | Self::RpmList | Self::FlatpakList | Self::SnapList
        )
    }

    pub const fn display_name(self) -> &'static str {
        self.candidates()[0]
    }
}

const fn tool_candidates(tool: SoftwareToolId) -> &'static [&'static str] {
    match tool {
        SoftwareToolId::Git => &["git"],
        SoftwareToolId::Rustc => &["rustc"],
        SoftwareToolId::Cargo => &["cargo"],
        SoftwareToolId::Python3 => &["python3"],
        SoftwareToolId::Node => &["node"],
        SoftwareToolId::Npm => &["npm"],
        SoftwareToolId::Ollama => &["ollama"],
        SoftwareToolId::Steam => &["steam"],
        SoftwareToolId::Wine => &["wine"],
        SoftwareToolId::Flatpak => &["flatpak"],
        SoftwareToolId::Snap => &["snap"],
    }
}

const fn tool_arguments(tool: SoftwareToolId) -> &'static [&'static str] {
    match tool {
        SoftwareToolId::Snap => &["version"],
        SoftwareToolId::Git
        | SoftwareToolId::Rustc
        | SoftwareToolId::Cargo
        | SoftwareToolId::Python3
        | SoftwareToolId::Node
        | SoftwareToolId::Npm
        | SoftwareToolId::Ollama
        | SoftwareToolId::Steam
        | SoftwareToolId::Wine
        | SoftwareToolId::Flatpak => &["--version"],
    }
}

const fn tool_display_name(tool: SoftwareToolId) -> &'static str {
    match tool {
        SoftwareToolId::Git => "Git",
        SoftwareToolId::Rustc => "Rustc",
        SoftwareToolId::Cargo => "Cargo",
        SoftwareToolId::Python3 => "Python 3",
        SoftwareToolId::Node => "Node.js",
        SoftwareToolId::Npm => "npm",
        SoftwareToolId::Ollama => "Ollama",
        SoftwareToolId::Steam => "Steam",
        SoftwareToolId::Wine => "Wine",
        SoftwareToolId::Flatpak => "Flatpak",
        SoftwareToolId::Snap => "Snap",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareCommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSoftwareCommandOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub success: bool,
    pub exit_code: Option<i32>,
    pub truncated: bool,
}

pub trait SoftwareCommandRunner: Send + Sync {
    fn run(&self, command: SoftwareCommand) -> Result<SoftwareCommandOutput, RuntimeError>;
}

pub trait ExecutableLocator: Send + Sync {
    fn locate(&self, command: SoftwareCommand) -> Result<Option<PathBuf>, RuntimeError>;
}

#[derive(Debug, Clone)]
pub struct PathExecutableLocator {
    search_paths: Vec<PathBuf>,
}

impl Default for PathExecutableLocator {
    fn default() -> Self {
        Self::new()
    }
}

impl PathExecutableLocator {
    pub fn new() -> Self {
        let search_paths = std::env::var_os("PATH")
            .map(|value| std::env::split_paths(&value).collect())
            .unwrap_or_default();
        Self { search_paths }
    }

    pub fn with_search_paths(search_paths: Vec<PathBuf>) -> Self {
        Self { search_paths }
    }
}

impl ExecutableLocator for PathExecutableLocator {
    fn locate(&self, command: SoftwareCommand) -> Result<Option<PathBuf>, RuntimeError> {
        for candidate in command.candidates() {
            for directory in &self.search_paths {
                let path = directory.join(candidate);
                let metadata = match fs::metadata(&path) {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => {
                        return Err(RuntimeError::IOError(format!(
                            "unable to inspect software executable candidate: {error}"
                        )));
                    }
                };
                if metadata.is_file() && is_executable(&metadata) {
                    return Ok(Some(path));
                }
            }
        }
        Ok(None)
    }
}

#[cfg(unix)]
fn is_executable(metadata: &fs::Metadata) -> bool {
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_metadata: &fs::Metadata) -> bool {
    true
}

pub trait SoftwareProcessRunner: Send + Sync {
    fn run(
        &self,
        executable: &Path,
        arguments: &[&str],
        timeout: Duration,
        output_limit: usize,
    ) -> Result<RawSoftwareCommandOutput, RuntimeError>;
}

pub struct HostSoftwareProcessRunner;

impl SoftwareProcessRunner for HostSoftwareProcessRunner {
    fn run(
        &self,
        executable: &Path,
        arguments: &[&str],
        timeout: Duration,
        output_limit: usize,
    ) -> Result<RawSoftwareCommandOutput, RuntimeError> {
        let display_name = executable
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("software command");
        let mut child = Command::new(executable)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                RuntimeError::ResourceUnavailable(format!(
                    "unable to start {display_name}: {error}"
                ))
            })?;

        let stdout = child.stdout.take().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(format!("{display_name} stdout was unavailable"))
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(format!("{display_name} stderr was unavailable"))
        })?;

        let stdout_reader = thread::spawn(move || read_bounded(stdout, output_limit));
        let stderr_reader = thread::spawn(move || read_bounded(stderr, output_limit));
        let started = Instant::now();

        let status = loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|error| RuntimeError::IOError(error.to_string()))?
            {
                break status;
            }
            if started.elapsed() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(RuntimeError::ResourceUnavailable(format!(
                    "{display_name} timed out after {} milliseconds",
                    timeout.as_millis()
                )));
            }
            thread::sleep(Duration::from_millis(10));
        };

        let (stdout, stdout_truncated) = join_reader(stdout_reader, display_name, "stdout")?;
        let (stderr, stderr_truncated) = join_reader(stderr_reader, display_name, "stderr")?;

        Ok(RawSoftwareCommandOutput {
            stdout,
            stderr,
            success: status.success(),
            exit_code: status.code(),
            truncated: stdout_truncated || stderr_truncated,
        })
    }
}

pub struct StrictSoftwareCommandRunner {
    locator: Box<dyn ExecutableLocator>,
    process: Box<dyn SoftwareProcessRunner>,
}

impl Default for StrictSoftwareCommandRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl StrictSoftwareCommandRunner {
    pub fn new() -> Self {
        Self::with_sources(
            Box::new(PathExecutableLocator::new()),
            Box::new(HostSoftwareProcessRunner),
        )
    }

    pub fn with_sources(
        locator: Box<dyn ExecutableLocator>,
        process: Box<dyn SoftwareProcessRunner>,
    ) -> Self {
        Self { locator, process }
    }
}

impl SoftwareCommandRunner for StrictSoftwareCommandRunner {
    fn run(&self, command: SoftwareCommand) -> Result<SoftwareCommandOutput, RuntimeError> {
        let executable = self.locator.locate(command)?.ok_or_else(|| {
            RuntimeError::ResourceUnavailable(format!(
                "{} is unavailable in PATH",
                command.display_name()
            ))
        })?;

        if matches!(command, SoftwareCommand::ToolVersion(SoftwareToolId::Steam)) {
            return Ok(SoftwareCommandOutput {
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
            });
        }

        let raw = self.process.run(
            &executable,
            command.arguments(),
            command.timeout(),
            command.output_limit(),
        )?;

        let stderr = String::from_utf8(raw.stderr).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!(
                "{} stderr contained invalid UTF-8: {error}",
                command.display_name()
            ))
        })?;

        if !raw.success {
            let code = raw
                .exit_code
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let detail = if stderr.trim().is_empty() {
                "no stderr output".to_string()
            } else {
                truncate_utf8(stderr.trim(), MAX_COMMAND_ERROR_BYTES)
            };
            return Err(RuntimeError::ResourceUnavailable(format!(
                "{} exited with code {code}: {detail}",
                command.display_name()
            )));
        }

        let stdout = String::from_utf8(raw.stdout).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!(
                "{} returned invalid UTF-8: {error}",
                command.display_name()
            ))
        })?;

        Ok(SoftwareCommandOutput {
            stdout,
            stderr,
            truncated: raw.truncated,
        })
    }
}

pub trait SoftwareFileSystem: Send + Sync {
    fn proton_roots(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    fn read_dir_names(&self, path: &Path) -> Result<Vec<String>, RuntimeError>;
}

pub struct HostSoftwareFileSystem;

impl SoftwareFileSystem for HostSoftwareFileSystem {
    fn proton_roots(&self) -> Vec<PathBuf> {
        let Some(home) = std::env::var_os("HOME") else {
            return Vec::new();
        };
        let home = PathBuf::from(home);
        let mut roots = vec![
            home.join(".steam/root/compatibilitytools.d"),
            home.join(".steam/root/steamapps/common"),
            home.join(".steam/steam/compatibilitytools.d"),
            home.join(".steam/steam/steamapps/common"),
            home.join(".local/share/Steam/compatibilitytools.d"),
            home.join(".local/share/Steam/steamapps/common"),
        ];
        roots.sort();
        roots.dedup();
        roots
    }

    fn read_dir_names(&self, path: &Path) -> Result<Vec<String>, RuntimeError> {
        let entries = fs::read_dir(path).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!(
                "unable to inspect recognized software directory: {error}"
            ))
        })?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| RuntimeError::IOError(error.to_string()))?;
            let name = entry.file_name().into_string().map_err(|_| {
                RuntimeError::ResourceUnavailable(
                    "recognized software directory contained a non-UTF-8 entry".to_string(),
                )
            })?;
            names.push(name);
        }
        names.sort();
        Ok(names)
    }
}

pub struct LinuxSoftwareProbe {
    commands: Box<dyn SoftwareCommandRunner>,
    files: Box<dyn SoftwareFileSystem>,
}

impl Default for LinuxSoftwareProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxSoftwareProbe {
    pub fn new() -> Self {
        Self::with_sources(
            Box::new(StrictSoftwareCommandRunner::new()),
            Box::new(HostSoftwareFileSystem),
        )
    }

    pub fn with_sources(
        commands: Box<dyn SoftwareCommandRunner>,
        files: Box<dyn SoftwareFileSystem>,
    ) -> Self {
        Self { commands, files }
    }

    pub fn command_runner(&self) -> &dyn SoftwareCommandRunner {
        self.commands.as_ref()
    }

    pub fn file_system(&self) -> &dyn SoftwareFileSystem {
        self.files.as_ref()
    }

    fn collect_package_manager(
        &self,
        command: SoftwareCommand,
        parser: PackageParser,
    ) -> Result<PackageManagerInventory, RuntimeError> {
        let output = self.commands.run(command)?;
        if output.truncated {
            return Err(RuntimeError::ResourceUnavailable(format!(
                "{} output exceeded the package capture limit",
                command.display_name()
            )));
        }
        parser(&output.stdout)
    }

    fn collect_package_managers(&self) -> SoftwareSection<Vec<PackageManagerInventory>> {
        let collectors: [(SoftwareCommand, PackageParser); 5] = [
            (SoftwareCommand::DpkgList, parse_dpkg_packages),
            (SoftwareCommand::PacmanList, parse_pacman_packages),
            (SoftwareCommand::RpmList, parse_rpm_packages),
            (SoftwareCommand::FlatpakList, parse_flatpak_packages),
            (SoftwareCommand::SnapList, parse_snap_packages),
        ];
        let mut managers = Vec::new();
        let mut unavailable_count = 0_usize;
        let mut failed_count = 0_usize;

        for (command, parser) in collectors {
            match self.collect_package_manager(command, parser) {
                Ok(manager) => managers.push(manager),
                Err(error) if is_missing_command(&error) => unavailable_count += 1,
                Err(_) => failed_count += 1,
            }
        }

        if !managers.is_empty() {
            bound_combined_package_records(&mut managers);
            return SoftwareSection::available(managers);
        }

        if failed_count > 0 {
            SoftwareSection::failed(format!(
                "all supported package-manager collectors failed ({failed_count} failed, {unavailable_count} unavailable)"
            ))
        } else {
            SoftwareSection::unavailable("no supported package managers are available")
        }
    }

    fn collect_tools(&self) -> SoftwareSection<Vec<SoftwareTool>> {
        let mut tools = Vec::with_capacity(ALL_SOFTWARE_TOOLS.len());

        for tool in ALL_SOFTWARE_TOOLS {
            let command = SoftwareCommand::ToolVersion(tool);
            let (available, version) = match self.commands.run(command) {
                Ok(output) if matches!(tool, SoftwareToolId::Steam) && !output.truncated => {
                    (true, None)
                }
                Ok(output) if !output.truncated => match parse_tool_command_output(tool, &output) {
                    Ok(version) => (true, Some(version)),
                    Err(_) => (false, None),
                },
                Ok(_) | Err(_) => (false, None),
            };

            match SoftwareTool::new(tool, tool_display_name(tool), version.as_deref(), available) {
                Ok(record) => tools.push(record),
                Err(error) => return SoftwareSection::failed(error.to_string()),
            }
        }

        SoftwareSection::available(tools)
    }

    fn collect_proton(&self) -> SoftwareSection<Vec<ProtonInstallation>> {
        let roots = self.files.proton_roots();
        if roots.is_empty() {
            return SoftwareSection::unavailable(
                "recognized Steam compatibility directories are unavailable",
            );
        }

        let mut collector = BoundedProtonCollector::default();
        let mut readable_roots = 0_usize;

        for root in roots {
            let Ok(entries) = self.files.read_dir_names(&root) else {
                continue;
            };
            readable_roots = readable_roots.saturating_add(1);
            for entry in entries {
                if let Some((label, version)) = parse_proton_entry(&entry) {
                    collector.insert(label, version);
                }
            }
        }

        if readable_roots == 0 {
            return SoftwareSection::unavailable(
                "recognized Steam compatibility directories are unavailable",
            );
        }

        match collector.finish() {
            Ok(installations) => SoftwareSection::available(installations),
            Err(error) => SoftwareSection::failed(error.to_string()),
        }
    }
}

impl SoftwareProbe for LinuxSoftwareProbe {
    fn probe(&self, captured_at_unix_seconds: u64) -> Result<SoftwareInventory, RuntimeError> {
        let mut inventory = SoftwareInventory {
            schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
            captured_at_unix_seconds,
            package_managers: self.collect_package_managers(),
            tools: self.collect_tools(),
            proton: self.collect_proton(),
        };
        inventory.normalize()?;
        Ok(inventory)
    }
}

pub(crate) fn parse_tool_version(
    tool: SoftwareToolId,
    output: &str,
) -> Result<String, RuntimeError> {
    for source_line in output.lines() {
        let line = source_line.trim();
        if line.is_empty()
            || line.len() > MAX_VERSION_SOURCE_LINE_BYTES
            || line.contains('/')
            || line.contains('\\')
            || line
                .chars()
                .any(|character| character.is_control() && character != '\t')
        {
            continue;
        }

        let candidate = match tool {
            SoftwareToolId::Git => line.strip_prefix("git version ").map(first_token),
            SoftwareToolId::Rustc => line.strip_prefix("rustc ").map(first_token),
            SoftwareToolId::Cargo => line.strip_prefix("cargo ").map(first_token),
            SoftwareToolId::Python3 => line.strip_prefix("Python ").map(first_token),
            SoftwareToolId::Node => line.strip_prefix('v').map(first_token),
            SoftwareToolId::Npm => Some(first_token(line)),
            SoftwareToolId::Ollama => line
                .strip_prefix("ollama version is ")
                .or_else(|| line.strip_prefix("ollama version "))
                .map(first_token),
            SoftwareToolId::Steam => line
                .strip_prefix("Steam ")
                .or_else(|| line.strip_prefix("steam "))
                .and_then(first_version_token),
            SoftwareToolId::Wine => line
                .strip_prefix("wine-")
                .or_else(|| line.strip_prefix("wine "))
                .map(first_token),
            SoftwareToolId::Flatpak => line.strip_prefix("Flatpak ").map(first_token),
            SoftwareToolId::Snap => {
                let mut fields = line.split_whitespace();
                match (fields.next(), fields.next()) {
                    (Some(name), Some(version)) if name.eq_ignore_ascii_case("snap") => {
                        Some(version)
                    }
                    _ => None,
                }
            }
        };

        if let Some(candidate) = candidate {
            if let Ok(version) = normalize_version_token(candidate) {
                return Ok(version);
            }
        }
    }

    Err(RuntimeError::ResourceUnavailable(format!(
        "{} did not return a valid bounded version",
        tool_display_name(tool)
    )))
}

fn parse_tool_command_output(
    tool: SoftwareToolId,
    output: &SoftwareCommandOutput,
) -> Result<String, RuntimeError> {
    parse_tool_version(tool, &output.stdout).or_else(|_| parse_tool_version(tool, &output.stderr))
}

fn first_token(value: &str) -> &str {
    value.split_whitespace().next().unwrap_or_default()
}

fn first_version_token(value: &str) -> Option<&str> {
    value
        .split_whitespace()
        .find(|token| normalize_version_token(token).is_ok())
}

fn normalize_version_token(value: &str) -> Result<String, RuntimeError> {
    let value = value.trim();
    if value.is_empty()
        || value.contains('/')
        || value.contains('\\')
        || !value
            .bytes()
            .next()
            .is_some_and(|character| character.is_ascii_digit())
        || !value.bytes().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, b'.' | b'-' | b'+' | b'_' | b':' | b'~')
        })
    {
        return Err(RuntimeError::InvalidConfiguration(
            "invalid software version token".to_string(),
        ));
    }
    Ok(truncate_utf8(value, MAX_SOFTWARE_TEXT_BYTES))
}

pub(crate) fn parse_dpkg_packages(output: &str) -> Result<PackageManagerInventory, RuntimeError> {
    parse_tab_separated_packages(
        output,
        PackageManagerKind::Dpkg,
        normalize_dpkg_package_name,
    )
}

pub(crate) fn parse_flatpak_packages(
    output: &str,
) -> Result<PackageManagerInventory, RuntimeError> {
    parse_tab_separated_packages(
        output,
        PackageManagerKind::Flatpak,
        normalize_flatpak_application_id,
    )
}

pub(crate) fn parse_rpm_packages(output: &str) -> Result<PackageManagerInventory, RuntimeError> {
    parse_tab_separated_packages(output, PackageManagerKind::Rpm, normalize_rpm_package_name)
}

pub(crate) fn parse_pacman_packages(output: &str) -> Result<PackageManagerInventory, RuntimeError> {
    let mut collector = BoundedPackageCollector::default();

    for (offset, line) in output.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let line_number = offset.saturating_add(1);
        let mut fields = line.split_whitespace();
        let name = fields.next().ok_or_else(|| {
            malformed_package_output(
                PackageManagerKind::Pacman,
                line_number,
                "missing package name",
            )
        })?;
        let version = fields.next().ok_or_else(|| {
            malformed_package_output(
                PackageManagerKind::Pacman,
                line_number,
                "missing package version",
            )
        })?;
        if fields.next().is_some() {
            return Err(malformed_package_output(
                PackageManagerKind::Pacman,
                line_number,
                "unexpected extra columns",
            ));
        }

        let name = normalize_pacman_package_name(name).map_err(|_| {
            malformed_package_output(
                PackageManagerKind::Pacman,
                line_number,
                "invalid package name",
            )
        })?;
        let package = InstalledPackage::new(name, Some(version)).map_err(|_| {
            malformed_package_output(
                PackageManagerKind::Pacman,
                line_number,
                "invalid package record",
            )
        })?;
        collector.insert(package);
    }

    collector.finish(PackageManagerKind::Pacman)
}

pub(crate) fn parse_snap_packages(output: &str) -> Result<PackageManagerInventory, RuntimeError> {
    let mut lines = output.lines().filter(|line| !line.trim().is_empty());
    let header = lines
        .next()
        .ok_or_else(|| malformed_package_output(PackageManagerKind::Snap, 1, "missing header"))?;
    let columns = header.split_whitespace().collect::<Vec<_>>();
    let expected = ["Name", "Version", "Rev", "Tracking", "Publisher", "Notes"];
    if columns.len() < expected.len() || columns[..expected.len()] != expected {
        return Err(malformed_package_output(
            PackageManagerKind::Snap,
            1,
            "unexpected fixed header",
        ));
    }

    let mut collector = BoundedPackageCollector::default();
    for (offset, line) in lines.enumerate() {
        let line_number = offset.saturating_add(2);
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 2 {
            return Err(malformed_package_output(
                PackageManagerKind::Snap,
                line_number,
                "expected name and version columns",
            ));
        }
        let name = normalize_snap_package_name(fields[0]).map_err(|_| {
            malformed_package_output(
                PackageManagerKind::Snap,
                line_number,
                "invalid package name",
            )
        })?;
        let package = InstalledPackage::new(name, Some(fields[1])).map_err(|_| {
            malformed_package_output(
                PackageManagerKind::Snap,
                line_number,
                "invalid package record",
            )
        })?;
        collector.insert(package);
    }

    collector.finish(PackageManagerKind::Snap)
}

fn parse_tab_separated_packages(
    output: &str,
    kind: PackageManagerKind,
    normalize_name: fn(&str) -> Result<String, RuntimeError>,
) -> Result<PackageManagerInventory, RuntimeError> {
    let mut collector = BoundedPackageCollector::default();

    for (offset, line) in output.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let line_number = offset.saturating_add(1);
        let mut fields = line.split('\t');
        let name = fields.next().unwrap_or_default();
        let version = fields.next().ok_or_else(|| {
            malformed_package_output(kind, line_number, "expected tab-separated name and version")
        })?;
        if fields.next().is_some() {
            return Err(malformed_package_output(
                kind,
                line_number,
                "unexpected extra tab-separated fields",
            ));
        }

        let name = normalize_name(name)
            .map_err(|_| malformed_package_output(kind, line_number, "invalid package name"))?;
        let package = InstalledPackage::new(name, Some(version))
            .map_err(|_| malformed_package_output(kind, line_number, "invalid package record"))?;
        collector.insert(package);
    }

    collector.finish(kind)
}

#[derive(Default)]
struct BoundedPackageCollector {
    packages: BTreeMap<String, Option<String>>,
    observed_records: u32,
    truncated: bool,
}

impl BoundedPackageCollector {
    fn insert(&mut self, package: InstalledPackage) {
        self.observed_records = self.observed_records.saturating_add(1);

        if let Some(current) = self.packages.get_mut(&package.name) {
            *current = preferred_version(current, &package.version);
            return;
        }

        if self.packages.len() < MAX_INSTALLED_PACKAGES {
            self.packages.insert(package.name, package.version);
            return;
        }

        self.truncated = true;
        let should_retain = self
            .packages
            .last_key_value()
            .map(|(largest, _)| package.name.as_str() < largest.as_str())
            .unwrap_or(true);
        if should_retain {
            self.packages.insert(package.name, package.version);
            self.packages.pop_last();
        }
    }

    fn finish(self, kind: PackageManagerKind) -> Result<PackageManagerInventory, RuntimeError> {
        let packages = self
            .packages
            .into_iter()
            .map(|(name, version)| InstalledPackage::new(name, version.as_deref()))
            .collect::<Result<Vec<_>, _>>()?;
        let retained_count = u32::try_from(packages.len()).unwrap_or(u32::MAX);
        let installed_count = if self.truncated {
            self.observed_records.max(retained_count)
        } else {
            retained_count
        };

        Ok(PackageManagerInventory {
            kind,
            manager_version: None,
            installed_count,
            packages,
            truncated: self.truncated,
        })
    }
}

#[derive(Default)]
struct BoundedProtonCollector {
    installations: BTreeMap<String, Option<String>>,
}

impl BoundedProtonCollector {
    fn insert(&mut self, label: String, version: Option<String>) {
        if let Some(current) = self.installations.get_mut(&label) {
            *current = preferred_version(current, &version);
            return;
        }

        if self.installations.len() < MAX_PROTON_INSTALLATIONS {
            self.installations.insert(label, version);
            return;
        }

        let should_retain = self
            .installations
            .last_key_value()
            .map(|(largest, _)| label.as_str() < largest.as_str())
            .unwrap_or(true);
        if should_retain {
            self.installations.insert(label, version);
            self.installations.pop_last();
        }
    }

    fn finish(self) -> Result<Vec<ProtonInstallation>, RuntimeError> {
        self.installations
            .into_iter()
            .map(|(label, version)| ProtonInstallation::with_version(label, version.as_deref()))
            .collect()
    }
}

fn parse_proton_entry(value: &str) -> Option<(String, Option<String>)> {
    let label = value.trim();
    if label.is_empty()
        || label.contains('/')
        || label.contains('\\')
        || label.chars().any(char::is_control)
    {
        return None;
    }

    let lower = label.to_ascii_lowercase();
    let version_source = if lower.starts_with("ge-proton") {
        Some(&label["GE-Proton".len()..])
    } else if lower == "proton" {
        None
    } else if lower.starts_with("proton ") {
        Some(label["Proton".len()..].trim())
    } else {
        return None;
    };

    let version = version_source.and_then(|source| {
        let token = first_token(source);
        normalize_version_token(token).ok()
    });
    let label = truncate_utf8(label, MAX_SOFTWARE_TEXT_BYTES);
    Some((label, version))
}

fn preferred_version(current: &Option<String>, candidate: &Option<String>) -> Option<String> {
    match (current, candidate) {
        (None, None) => None,
        (None, Some(candidate)) => Some(candidate.clone()),
        (Some(current), None) => Some(current.clone()),
        (Some(current), Some(candidate)) => Some(current.min(candidate).clone()),
    }
}

fn normalize_dpkg_package_name(value: &str) -> Result<String, RuntimeError> {
    let value = value.trim();
    let base = value
        .rsplit_once(':')
        .filter(|(_, architecture)| is_valid_debian_architecture(architecture))
        .map(|(base, _)| base)
        .unwrap_or(value);

    if base.len() < 2
        || !base
            .bytes()
            .next()
            .is_some_and(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
        || !base.bytes().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, b'+' | b'-' | b'.')
        })
    {
        return Err(RuntimeError::InvalidConfiguration(
            "invalid Debian package name".to_string(),
        ));
    }
    Ok(base.to_string())
}

fn is_valid_debian_architecture(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .next()
            .is_some_and(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
        && value.bytes().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == b'-'
        })
}

fn normalize_flatpak_application_id(value: &str) -> Result<String, RuntimeError> {
    let value = value.trim();
    let segments = value.split('.').collect::<Vec<_>>();
    if segments.len() < 2
        || segments.iter().any(|segment| {
            segment.is_empty()
                || !segment
                    .bytes()
                    .next()
                    .is_some_and(|character| character.is_ascii_alphanumeric())
                || !segment.bytes().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, b'_' | b'-')
                })
        })
    {
        return Err(RuntimeError::InvalidConfiguration(
            "invalid Flatpak application id".to_string(),
        ));
    }
    Ok(value.to_string())
}

fn normalize_snap_package_name(value: &str) -> Result<String, RuntimeError> {
    let value = value.trim();
    let valid_edge = |character: u8| character.is_ascii_lowercase() || character.is_ascii_digit();
    if value.is_empty()
        || !value.bytes().next().is_some_and(valid_edge)
        || !value.bytes().last().is_some_and(valid_edge)
        || value.contains("--")
        || !value
            .bytes()
            .all(|character| valid_edge(character) || character == b'-')
    {
        return Err(RuntimeError::InvalidConfiguration(
            "invalid Snap package name".to_string(),
        ));
    }
    Ok(value.to_string())
}

fn normalize_pacman_package_name(value: &str) -> Result<String, RuntimeError> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > MAX_SOFTWARE_TEXT_BYTES
        || !value.bytes().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, b'+' | b'-' | b'.' | b'_' | b'@')
        })
    {
        return Err(RuntimeError::InvalidConfiguration(
            "invalid Pacman package name".to_string(),
        ));
    }
    Ok(value.to_string())
}

fn normalize_rpm_package_name(value: &str) -> Result<String, RuntimeError> {
    let value = value.trim();
    if value.is_empty()
        || value.len() > MAX_SOFTWARE_TEXT_BYTES
        || !value.bytes().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, b'+' | b'-' | b'.' | b'_')
        })
    {
        return Err(RuntimeError::InvalidConfiguration(
            "invalid RPM package name".to_string(),
        ));
    }
    Ok(value.to_string())
}

fn malformed_package_output(
    kind: PackageManagerKind,
    line_number: usize,
    detail: &str,
) -> RuntimeError {
    RuntimeError::InvalidConfiguration(format!(
        "malformed {kind:?} package output at line {line_number}: {detail}"
    ))
}

fn is_missing_command(error: &RuntimeError) -> bool {
    matches!(
        error,
        RuntimeError::ResourceUnavailable(message)
            if message.ends_with(" is unavailable in PATH")
    )
}

fn bound_combined_package_records(managers: &mut [PackageManagerInventory]) {
    managers.sort_by_key(|manager| manager.kind);
    let mut remaining = MAX_INSTALLED_PACKAGES;

    for manager in managers {
        if manager.packages.len() > remaining {
            manager.packages.truncate(remaining);
            manager.truncated = true;
        }
        remaining = remaining.saturating_sub(manager.packages.len());
        if remaining == 0 && manager.installed_count > 0 {
            manager.truncated = manager.installed_count as usize > manager.packages.len();
        }
    }
}

fn read_bounded(mut reader: impl Read, limit: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut captured = Vec::with_capacity(limit.min(8_192));
    let mut buffer = [0_u8; 8_192];
    let mut truncated = false;

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let remaining = limit.saturating_sub(captured.len());
        let keep = remaining.min(read);
        captured.extend_from_slice(&buffer[..keep]);
        if keep < read {
            truncated = true;
        }
    }

    Ok((captured, truncated))
}

fn join_reader(
    reader: thread::JoinHandle<std::io::Result<(Vec<u8>, bool)>>,
    program: &str,
    stream: &str,
) -> Result<(Vec<u8>, bool), RuntimeError> {
    reader
        .join()
        .map_err(|_| {
            RuntimeError::ResourceUnavailable(format!("{program} {stream} reader panicked"))
        })?
        .map_err(|error| RuntimeError::IOError(error.to_string()))
}
