use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::runtime::error::RuntimeError;
use crate::runtime::machine_profile::{
    BatteryInfo, CpuInfo, DisplayInfo, GpuInfo, HardwareFingerprint,
    MACHINE_PROFILE_SCHEMA_VERSION, MachineProfile, MemoryInfo, NetworkAdapter, PlatformInfo,
    ProfileSection, StorageDevice, truncate_utf8,
};
use crate::runtime::machine_profile_service::SystemProbe;

pub const MAX_COMMAND_OUTPUT_BYTES: usize = 65_536;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
const MIB: u64 = 1024 * 1024;

pub trait FileSystemReader: Send + Sync {
    fn read_to_string(&self, path: &Path) -> Result<String, RuntimeError>;
    fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>, RuntimeError>;
    fn read_link(&self, path: &Path) -> Result<PathBuf, RuntimeError>;
}

pub struct LinuxFileSystemReader;

impl FileSystemReader for LinuxFileSystemReader {
    fn read_to_string(&self, path: &Path) -> Result<String, RuntimeError> {
        fs::read_to_string(path).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!("{}: {error}", path.display()))
        })
    }

    fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>, RuntimeError> {
        let entries = fs::read_dir(path).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!("{}: {error}", path.display()))
        })?;
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| RuntimeError::IOError(error.to_string()))?;
            paths.push(entry.path());
        }
        paths.sort();
        Ok(paths)
    }

    fn read_link(&self, path: &Path) -> Result<PathBuf, RuntimeError> {
        fs::read_link(path).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!("{}: {error}", path.display()))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedCommand {
    Lspci,
    Lsblk,
    Xrandr,
    NvidiaSmi,
}

impl AllowedCommand {
    pub const ALL: [Self; 4] = [Self::Lspci, Self::Lsblk, Self::Xrandr, Self::NvidiaSmi];

    pub const fn program(self) -> &'static str {
        match self {
            Self::Lspci => "lspci",
            Self::Lsblk => "lsblk",
            Self::Xrandr => "xrandr",
            Self::NvidiaSmi => "nvidia-smi",
        }
    }

    pub const fn arguments(self) -> &'static [&'static str] {
        match self {
            Self::Lspci => &["-mm", "-nn"],
            Self::Lsblk => &[
                "--json",
                "--bytes",
                "--output",
                "NAME,SIZE,TYPE,MODEL,TRAN,ROTA,RM,MOUNTPOINTS",
            ],
            Self::Xrandr => &["--query"],
            Self::NvidiaSmi => &[
                "--query-gpu=pci.device_id,driver_version,memory.total",
                "--format=csv,noheader,nounits",
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

pub trait CommandRunner: Send + Sync {
    fn run(&self, command: AllowedCommand) -> Result<CommandOutput, RuntimeError>;
}

pub struct StrictCommandRunner;

impl CommandRunner for StrictCommandRunner {
    fn run(&self, command: AllowedCommand) -> Result<CommandOutput, RuntimeError> {
        run_fixed_command(command.program(), command.arguments(), COMMAND_TIMEOUT)
    }
}

fn run_fixed_command(
    program: &str,
    arguments: &[&str],
    timeout: Duration,
) -> Result<CommandOutput, RuntimeError> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            RuntimeError::ResourceUnavailable(format!("unable to start {program}: {error}"))
        })?;

    let stdout = child.stdout.take().ok_or_else(|| {
        RuntimeError::ResourceUnavailable(format!("{program} stdout was unavailable"))
    })?;
    let stderr = child.stderr.take().ok_or_else(|| {
        RuntimeError::ResourceUnavailable(format!("{program} stderr was unavailable"))
    })?;

    let stdout_reader = thread::spawn(move || read_bounded(stdout, MAX_COMMAND_OUTPUT_BYTES));
    let stderr_reader = thread::spawn(move || read_bounded(stderr, MAX_COMMAND_OUTPUT_BYTES));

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
                "{program} timed out after {} milliseconds",
                timeout.as_millis()
            )));
        }
        thread::sleep(Duration::from_millis(10));
    };

    let (stdout, stdout_truncated) = join_reader(stdout_reader, program, "stdout")?;
    let (stderr, stderr_truncated) = join_reader(stderr_reader, program, "stderr")?;
    let stdout = String::from_utf8(stdout).map_err(|error| {
        RuntimeError::ResourceUnavailable(format!("{program} returned invalid UTF-8: {error}"))
    })?;
    let stderr = String::from_utf8(stderr).map_err(|error| {
        RuntimeError::ResourceUnavailable(format!("{program} stderr was invalid UTF-8: {error}"))
    })?;

    if !status.success() {
        let message = if stderr.trim().is_empty() {
            format!("{program} exited with {status}")
        } else {
            format!("{program} failed: {}", truncate_utf8(stderr.trim(), 240))
        };
        return Err(RuntimeError::ResourceUnavailable(message));
    }

    Ok(CommandOutput {
        stdout,
        stderr,
        truncated: stdout_truncated || stderr_truncated,
    })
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

pub struct LinuxSystemProbe {
    files: Box<dyn FileSystemReader>,
    commands: Box<dyn CommandRunner>,
}

impl Default for LinuxSystemProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxSystemProbe {
    pub fn new() -> Self {
        Self::with_sources(
            Box::new(LinuxFileSystemReader),
            Box::new(StrictCommandRunner),
        )
    }

    pub fn with_sources(
        files: Box<dyn FileSystemReader>,
        commands: Box<dyn CommandRunner>,
    ) -> Self {
        Self { files, commands }
    }

    fn probe_platform(&self) -> ProfileSection<PlatformInfo> {
        let os_release = match self.files.read_to_string(Path::new("/etc/os-release")) {
            Ok(value) => value,
            Err(error) => return ProfileSection::unavailable(error.to_string()),
        };
        let kernel_release = match self
            .files
            .read_to_string(Path::new("/proc/sys/kernel/osrelease"))
        {
            Ok(value) => value.trim().to_string(),
            Err(error) => return ProfileSection::unavailable(error.to_string()),
        };
        let values = parse_key_value_lines(&os_release, '=');
        let Some(os_name) = values.get("NAME").cloned() else {
            return ProfileSection::failed("/etc/os-release did not contain NAME");
        };

        ProfileSection::available(PlatformInfo {
            os_name,
            os_version: values.get("VERSION_ID").cloned(),
            kernel_release,
            architecture: std::env::consts::ARCH.to_string(),
            desktop_environment: std::env::var("XDG_CURRENT_DESKTOP")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .map(|value| truncate_utf8(value, 120)),
            session_type: std::env::var("XDG_SESSION_TYPE")
                .ok()
                .filter(|value| !value.trim().is_empty())
                .map(|value| truncate_utf8(value, 40)),
        })
    }

    fn probe_cpu(&self) -> ProfileSection<CpuInfo> {
        let cpuinfo = match self.files.read_to_string(Path::new("/proc/cpuinfo")) {
            Ok(value) => value,
            Err(error) => return ProfileSection::unavailable(error.to_string()),
        };

        match parse_cpu_info(
            &cpuinfo,
            self.files
                .read_to_string(Path::new(
                    "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
                ))
                .ok()
                .as_deref(),
        ) {
            Ok(value) => ProfileSection::available(value),
            Err(error) => ProfileSection::failed(error),
        }
    }

    fn probe_memory(&self) -> ProfileSection<MemoryInfo> {
        let meminfo = match self.files.read_to_string(Path::new("/proc/meminfo")) {
            Ok(value) => value,
            Err(error) => return ProfileSection::unavailable(error.to_string()),
        };
        match parse_memory_info(&meminfo) {
            Ok(value) => ProfileSection::available(value),
            Err(error) => ProfileSection::failed(error),
        }
    }

    fn probe_gpus(&self) -> ProfileSection<Vec<GpuInfo>> {
        let output = match self.commands.run(AllowedCommand::Lspci) {
            Ok(output) => output,
            Err(error) => return ProfileSection::unavailable(error.to_string()),
        };
        if output.truncated {
            return ProfileSection::failed("lspci output exceeded the capture limit");
        }
        let mut values = parse_lspci_gpus(&output.stdout);
        if values.is_empty() {
            return ProfileSection::unavailable("lspci reported no display controllers");
        }

        if values
            .iter()
            .any(|gpu| gpu.vendor_id.as_deref() == Some("10de"))
        {
            if let Ok(nvidia_output) = self.commands.run(AllowedCommand::NvidiaSmi) {
                if !nvidia_output.truncated {
                    enrich_nvidia_gpus(&mut values, &nvidia_output.stdout);
                }
            }
        }

        ProfileSection::available(values)
    }

    fn probe_storage(&self) -> ProfileSection<Vec<StorageDevice>> {
        let output = match self.commands.run(AllowedCommand::Lsblk) {
            Ok(output) => output,
            Err(error) => return ProfileSection::unavailable(error.to_string()),
        };
        if output.truncated {
            return ProfileSection::failed("lsblk output exceeded the capture limit");
        }
        match parse_lsblk(&output.stdout) {
            Ok(values) => ProfileSection::available(values),
            Err(error) => ProfileSection::failed(error),
        }
    }

    fn probe_batteries(&self) -> ProfileSection<Vec<BatteryInfo>> {
        let entries = match self.files.read_dir(Path::new("/sys/class/power_supply")) {
            Ok(entries) => entries,
            Err(error) => return ProfileSection::unavailable(error.to_string()),
        };
        let mut batteries = Vec::new();
        for entry in entries {
            let supply_type = self
                .files
                .read_to_string(&entry.join("type"))
                .unwrap_or_default();
            if supply_type.trim() != "Battery" {
                continue;
            }
            batteries.push(BatteryInfo {
                model: optional_trimmed(self.files.read_to_string(&entry.join("model_name")).ok()),
                status: optional_trimmed(self.files.read_to_string(&entry.join("status")).ok())
                    .unwrap_or_else(|| "unknown".to_string()),
                charge_percent: optional_number::<u8>(
                    self.files.read_to_string(&entry.join("capacity")).ok(),
                ),
                energy_full_mwh: micro_wh_to_milli_wh(optional_number::<u64>(
                    self.files.read_to_string(&entry.join("energy_full")).ok(),
                )),
                energy_design_mwh: micro_wh_to_milli_wh(optional_number::<u64>(
                    self.files
                        .read_to_string(&entry.join("energy_full_design"))
                        .ok(),
                )),
            });
        }
        ProfileSection::available(batteries)
    }

    fn probe_displays(&self) -> ProfileSection<Vec<DisplayInfo>> {
        let output = match self.commands.run(AllowedCommand::Xrandr) {
            Ok(output) => output,
            Err(error) => return ProfileSection::unavailable(error.to_string()),
        };
        if output.truncated {
            return ProfileSection::failed("xrandr output exceeded the capture limit");
        }
        let displays = parse_xrandr(&output.stdout);
        if displays.is_empty() {
            ProfileSection::unavailable("xrandr reported no display connectors")
        } else {
            ProfileSection::available(displays)
        }
    }

    fn probe_network(&self) -> ProfileSection<Vec<NetworkAdapter>> {
        let entries = match self.files.read_dir(Path::new("/sys/class/net")) {
            Ok(entries) => entries,
            Err(error) => return ProfileSection::unavailable(error.to_string()),
        };
        let mut adapters = Vec::new();
        for entry in entries {
            let Some(name) = entry.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let interface_type =
                optional_number::<u32>(self.files.read_to_string(&entry.join("type")).ok());
            if name == "lo" || interface_type == Some(772) {
                continue;
            }
            let kind = if name.starts_with("wl") || interface_type == Some(801) {
                "wireless"
            } else if name.starts_with("en") || name.starts_with("eth") || interface_type == Some(1)
            {
                "ethernet"
            } else {
                "other"
            };
            adapters.push(NetworkAdapter {
                name: truncate_utf8(name, 80),
                kind: kind.to_string(),
                operational_state: optional_trimmed(
                    self.files.read_to_string(&entry.join("operstate")).ok(),
                )
                .unwrap_or_else(|| "unknown".to_string()),
                speed_mbps: optional_number::<u64>(
                    self.files.read_to_string(&entry.join("speed")).ok(),
                ),
            });
        }
        adapters.sort_by(|left, right| left.name.cmp(&right.name));
        ProfileSection::available(adapters)
    }
}

impl SystemProbe for LinuxSystemProbe {
    fn fingerprint(&self) -> Result<HardwareFingerprint, RuntimeError> {
        let mut identifiers = Vec::new();
        for path in ["/etc/machine-id", "/sys/class/dmi/id/product_uuid"] {
            if let Ok(value) = self.files.read_to_string(Path::new(path)) {
                identifiers.push(value);
            }
        }

        if let Ok(entries) = self.files.read_dir(Path::new("/sys/class/net")) {
            for entry in entries {
                if let Ok(value) = self.files.read_to_string(&entry.join("address")) {
                    if value.trim() != "00:00:00:00:00:00" {
                        identifiers.push(value);
                    }
                }
            }
        }
        if let Ok(entries) = self.files.read_dir(Path::new("/sys/block")) {
            for entry in entries {
                if let Ok(value) = self.files.read_to_string(&entry.join("device/serial")) {
                    identifiers.push(value);
                }
            }
        }

        Ok(HardwareFingerprint::from_identifiers(identifiers))
    }

    fn probe(&self, captured_at_unix_seconds: u64) -> Result<MachineProfile, RuntimeError> {
        Ok(MachineProfile {
            schema_version: MACHINE_PROFILE_SCHEMA_VERSION,
            captured_at_unix_seconds,
            fingerprint: self.fingerprint()?,
            platform: self.probe_platform(),
            cpu: self.probe_cpu(),
            memory: self.probe_memory(),
            gpus: self.probe_gpus(),
            storage: self.probe_storage(),
            batteries: self.probe_batteries(),
            displays: self.probe_displays(),
            network: self.probe_network(),
        })
    }
}

fn parse_key_value_lines(
    content: &str,
    delimiter: char,
) -> std::collections::HashMap<String, String> {
    content
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(delimiter)?;
            let value = value.trim().trim_matches('"').to_string();
            Some((key.trim().to_string(), value))
        })
        .collect()
}

fn parse_cpu_info(cpuinfo: &str, max_frequency_khz: Option<&str>) -> Result<CpuInfo, String> {
    let mut model = None;
    let mut fallback_model = None;
    let mut logical_processors = 0_u32;
    let mut packages = HashSet::new();
    let mut cores = HashSet::new();
    let mut current_package = None;
    let mut maximum_reported_mhz = 0_f64;

    for line in cpuinfo.lines() {
        let line = line.trim();
        if line.is_empty() {
            current_package = None;
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "processor" => logical_processors = logical_processors.saturating_add(1),
            "model name" | "Hardware" => {
                if model.is_none() {
                    model = Some(truncate_utf8(value, 200));
                }
            }
            "CPU implementer" | "CPU architecture" | "vendor_id" => {
                if fallback_model.is_none() {
                    fallback_model = Some(format!(
                        "ARM/{} ({}: {})",
                        std::env::consts::ARCH,
                        key,
                        value
                    ));
                }
            }
            "physical id" => {
                current_package = Some(value.to_string());
                packages.insert(value.to_string());
            }
            "core id" => {
                cores.insert((
                    current_package.clone().unwrap_or_else(|| "0".to_string()),
                    value.to_string(),
                ));
            }
            "cpu MHz" => {
                if let Ok(mhz) = value.parse::<f64>() {
                    maximum_reported_mhz = maximum_reported_mhz.max(mhz);
                }
            }
            _ => {}
        }
    }

    if logical_processors == 0 {
        return Err("/proc/cpuinfo did not contain processor entries".to_string());
    }
    let model = model
        .or(fallback_model)
        .unwrap_or_else(|| format!("{} processor", std::env::consts::ARCH));

    let max_mhz = max_frequency_khz
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|khz| khz / 1_000)
        .filter(|mhz| *mhz > 0)
        .or_else(|| (maximum_reported_mhz > 0.0).then_some(maximum_reported_mhz.round() as u64));

    Ok(CpuInfo {
        model,
        physical_packages: (!packages.is_empty()).then_some(packages.len() as u32),
        physical_cores: (!cores.is_empty()).then_some(cores.len() as u32),
        logical_processors,
        max_mhz,
    })
}

fn parse_memory_info(meminfo: &str) -> Result<MemoryInfo, String> {
    let values = parse_key_value_lines(meminfo, ':');
    let total_kib = parse_meminfo_kib(values.get("MemTotal"))
        .ok_or_else(|| "/proc/meminfo did not contain MemTotal".to_string())?;
    let available_kib = parse_meminfo_kib(values.get("MemAvailable"))
        .ok_or_else(|| "/proc/meminfo did not contain MemAvailable".to_string())?;
    Ok(MemoryInfo {
        total_bytes: total_kib.saturating_mul(1_024),
        available_bytes: available_kib.saturating_mul(1_024),
    })
}

fn parse_meminfo_kib(value: Option<&String>) -> Option<u64> {
    value?.split_whitespace().next()?.parse().ok()
}

fn parse_lspci_gpus(output: &str) -> Vec<GpuInfo> {
    let mut gpus = Vec::new();
    for line in output.lines() {
        let fields = quoted_fields(line);
        if fields.len() < 3 {
            continue;
        }
        let class = &fields[0];
        if !class.contains("VGA compatible controller")
            && !class.contains("3D controller")
            && !class.contains("Display controller")
        {
            continue;
        }
        let vendor = clean_pci_label(&fields[1]);
        let device = clean_pci_label(&fields[2]);
        gpus.push(GpuInfo {
            name: truncate_utf8(format!("{vendor} {device}").trim(), 240),
            vendor_id: extract_hex_id(&fields[1]),
            device_id: extract_hex_id(&fields[2]),
            driver: None,
            dedicated_memory_bytes: None,
        });
    }
    gpus
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NvidiaGpuEvidence {
    device_id: String,
    driver: Option<String>,
    dedicated_memory_bytes: Option<u64>,
}

fn enrich_nvidia_gpus(gpus: &mut [GpuInfo], output: &str) {
    let evidence = parse_nvidia_smi(output);

    for index in 0..gpus.len() {
        if gpus[index].vendor_id.as_deref() != Some("10de") {
            continue;
        }
        let Some(device_id) = gpus[index].device_id.as_deref() else {
            continue;
        };

        let duplicate_gpu_count = gpus
            .iter()
            .filter(|gpu| {
                gpu.vendor_id.as_deref() == Some("10de")
                    && gpu.device_id.as_deref() == Some(device_id)
            })
            .count();
        if duplicate_gpu_count != 1 {
            continue;
        }

        let mut matches = evidence.iter().filter(|item| item.device_id == device_id);
        let Some(item) = matches.next() else {
            continue;
        };
        if matches.next().is_some() {
            continue;
        }

        gpus[index].driver = item.driver.clone();
        gpus[index].dedicated_memory_bytes = item.dedicated_memory_bytes;
    }
}

fn parse_nvidia_smi(output: &str) -> Vec<NvidiaGpuEvidence> {
    let mut evidence = Vec::new();

    for line in output.lines() {
        let mut fields = line.split(',').map(str::trim);
        let (Some(raw_device_id), Some(raw_driver), Some(raw_memory)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if fields.next().is_some() {
            continue;
        }

        let Some(device_id) = parse_nvidia_pci_device_id(raw_device_id) else {
            continue;
        };
        let driver = normalize_nvidia_driver(raw_driver);
        let dedicated_memory_bytes = raw_memory
            .parse::<u64>()
            .ok()
            .filter(|value| *value > 0)
            .map(|value| value.saturating_mul(MIB));

        if driver.is_none() && dedicated_memory_bytes.is_none() {
            continue;
        }

        evidence.push(NvidiaGpuEvidence {
            device_id,
            driver,
            dedicated_memory_bytes,
        });
    }

    evidence
}

fn parse_nvidia_pci_device_id(value: &str) -> Option<String> {
    let value = value
        .trim()
        .strip_prefix("0x")
        .or_else(|| value.trim().strip_prefix("0X"))?;
    if value.len() != 8 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }

    let encoded = u32::from_str_radix(value, 16).ok()?;
    if encoded & 0xffff != 0x10de {
        return None;
    }
    Some(format!("{:04x}", (encoded >> 16) & 0xffff))
}

fn normalize_nvidia_driver(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty()
        || value.eq_ignore_ascii_case("N/A")
        || value.len() > 80
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+'))
    {
        return None;
    }
    Some(value.to_string())
}

fn quoted_fields(line: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for character in line.chars() {
        match character {
            '"' if quoted => {
                values.push(current.clone());
                current.clear();
                quoted = false;
            }
            '"' => quoted = true,
            _ if quoted => current.push(character),
            _ => {}
        }
    }
    values
}

fn extract_hex_id(value: &str) -> Option<String> {
    value
        .split('[')
        .skip(1)
        .filter_map(|part| part.split(']').next())
        .filter(|candidate| {
            candidate.len() == 4
                && candidate
                    .chars()
                    .all(|character| character.is_ascii_hexdigit())
        })
        .last()
        .map(|value| value.to_ascii_lowercase())
}

fn clean_pci_label(value: &str) -> String {
    let mut output = String::new();
    let mut bracket = String::new();
    let mut in_bracket = false;
    for character in value.chars() {
        match character {
            '[' if !in_bracket => {
                in_bracket = true;
                bracket.clear();
            }
            ']' if in_bracket => {
                in_bracket = false;
                if !(bracket.len() == 4 && bracket.chars().all(|value| value.is_ascii_hexdigit())) {
                    output.push('[');
                    output.push_str(&bracket);
                    output.push(']');
                }
            }
            _ if in_bracket => bracket.push(character),
            _ => output.push(character),
        }
    }
    output.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Deserialize)]
struct LsblkRoot {
    #[serde(default)]
    blockdevices: Vec<LsblkDevice>,
}

#[derive(Deserialize)]
struct LsblkDevice {
    name: String,
    #[serde(default)]
    size: u64,
    #[serde(rename = "type")]
    device_type: String,
    model: Option<String>,
    tran: Option<String>,
    rota: Option<bool>,
    #[serde(default)]
    rm: bool,
    #[serde(default)]
    mountpoints: Vec<Option<String>>,
}

fn parse_lsblk(output: &str) -> Result<Vec<StorageDevice>, String> {
    let root: LsblkRoot =
        serde_json::from_str(output).map_err(|error| format!("invalid lsblk JSON: {error}"))?;
    let mut devices = root
        .blockdevices
        .into_iter()
        .filter(|device| {
            device.device_type == "disk" && !is_memory_backed_block_device(&device.name)
        })
        .map(|device| StorageDevice {
            kernel_name: truncate_utf8(device.name, 80),
            model: device
                .model
                .map(|value| truncate_utf8(value.trim(), 160))
                .filter(|value| !value.is_empty()),
            transport: device
                .tran
                .map(|value| truncate_utf8(value.trim(), 40))
                .filter(|value| !value.is_empty()),
            size_bytes: device.size,
            rotational: device.rota,
            removable: device.rm,
            mount_points: device
                .mountpoints
                .into_iter()
                .flatten()
                .map(|value| truncate_utf8(value, 240))
                .collect(),
        })
        .collect::<Vec<_>>();
    devices.sort_by(|left, right| left.kernel_name.cmp(&right.kernel_name));
    Ok(devices)
}

fn is_memory_backed_block_device(name: &str) -> bool {
    name.starts_with("zram") || name.starts_with("ram") || name.starts_with("loop")
}

fn parse_xrandr(output: &str) -> Vec<DisplayInfo> {
    let mut displays = Vec::new();
    let mut active_index = None;

    for line in output.lines() {
        let is_indented = line.chars().next().is_some_and(char::is_whitespace);
        if !is_indented {
            let mut fields = line.split_whitespace();
            let Some(connector) = fields.next() else {
                continue;
            };
            let Some(state) = fields.next() else {
                continue;
            };
            if state != "connected" && state != "disconnected" {
                active_index = None;
                continue;
            }
            let mut width = None;
            let mut height = None;
            if state == "connected" {
                for field in fields {
                    if let Some((parsed_width, parsed_height)) = parse_resolution_token(field) {
                        width = Some(parsed_width);
                        height = Some(parsed_height);
                        break;
                    }
                }
            }
            displays.push(DisplayInfo {
                connector: truncate_utf8(connector, 80),
                connected: state == "connected",
                current_width: width,
                current_height: height,
                refresh_millihz: None,
            });
            active_index = (state == "connected").then_some(displays.len() - 1);
            continue;
        }

        let Some(index) = active_index else {
            continue;
        };
        if !line.contains('*') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let resolution = fields.next();
        let refresh = fields.find(|field| field.contains('*'));
        if let Some((width, height)) = resolution.and_then(parse_resolution_token) {
            displays[index].current_width = Some(width);
            displays[index].current_height = Some(height);
        }
        if let Some(refresh) = refresh {
            let refresh = refresh.trim_end_matches(&['*', '+'][..]);
            if let Ok(hz) = refresh.parse::<f64>() {
                displays[index].refresh_millihz = Some((hz * 1_000.0).round() as u32);
            }
        }
    }

    displays
}

fn parse_resolution_token(value: &str) -> Option<(u32, u32)> {
    let geometry = value.split('+').next()?;
    let (width, height) = geometry.split_once('x')?;
    Some((width.parse().ok()?, height.parse().ok()?))
}

fn optional_trimmed(value: Option<String>) -> Option<String> {
    value
        .map(|value| truncate_utf8(value.trim(), 200))
        .filter(|value| !value.is_empty())
}

fn optional_number<T: std::str::FromStr>(value: Option<String>) -> Option<T> {
    value?.trim().parse().ok()
}

fn micro_wh_to_milli_wh(value: Option<u64>) -> Option<u64> {
    value.map(|value| value / 1_000)
}
