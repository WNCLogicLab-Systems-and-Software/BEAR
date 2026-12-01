use std::collections::BTreeSet;
use std::fmt::Write;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MACHINE_PROFILE_SCHEMA_VERSION: u32 = 1;
pub const MAX_PROFILE_MESSAGE_BYTES: usize = 240;
pub const MAX_PROFILE_RENDER_BYTES: usize = 16_384;
const MAX_DIFF_VALUE_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProfileSection<T> {
    Available { value: T },
    Unavailable { reason: String },
    Failed { error: String },
}

impl<T> ProfileSection<T> {
    pub fn available(value: T) -> Self {
        Self::Available { value }
    }

    pub fn unavailable(reason: impl AsRef<str>) -> Self {
        Self::Unavailable {
            reason: truncate_utf8(reason.as_ref(), MAX_PROFILE_MESSAGE_BYTES),
        }
    }

    pub fn failed(error: impl AsRef<str>) -> Self {
        Self::Failed {
            error: truncate_utf8(error.as_ref(), MAX_PROFILE_MESSAGE_BYTES),
        }
    }

    pub const fn status_label(&self) -> &'static str {
        match self {
            Self::Available { .. } => "available",
            Self::Unavailable { .. } => "unavailable",
            Self::Failed { .. } => "failed",
        }
    }

    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Available { value } => Some(value),
            Self::Unavailable { .. } | Self::Failed { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareFingerprint {
    pub digest: String,
    pub source_count: usize,
}

impl HardwareFingerprint {
    pub fn from_identifiers<I, S>(identifiers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let normalized = identifiers
            .into_iter()
            .map(|value| value.as_ref().trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .collect::<BTreeSet<_>>();

        if normalized.is_empty() {
            return Self {
                digest: String::new(),
                source_count: 0,
            };
        }

        let mut hasher = Sha256::new();
        hasher.update(b"bear-machine-profile-fingerprint-v1\0");
        for value in &normalized {
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value.as_bytes());
        }

        Self {
            digest: format!("{:x}", hasher.finalize()),
            source_count: normalized.len(),
        }
    }

    pub fn is_available(&self) -> bool {
        self.source_count > 0 && self.digest.len() == 64
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub os_name: String,
    pub os_version: Option<String>,
    pub kernel_release: String,
    pub architecture: String,
    pub desktop_environment: Option<String>,
    pub session_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuInfo {
    pub model: String,
    pub physical_packages: Option<u32>,
    pub physical_cores: Option<u32>,
    pub logical_processors: u32,
    pub max_mhz: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuInfo {
    pub name: String,
    pub vendor_id: Option<String>,
    pub device_id: Option<String>,
    pub driver: Option<String>,
    pub dedicated_memory_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageDevice {
    pub kernel_name: String,
    pub model: Option<String>,
    pub transport: Option<String>,
    pub size_bytes: u64,
    pub rotational: Option<bool>,
    pub removable: bool,
    pub mount_points: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryInfo {
    pub model: Option<String>,
    pub status: String,
    pub charge_percent: Option<u8>,
    pub energy_full_mwh: Option<u64>,
    pub energy_design_mwh: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub connector: String,
    pub connected: bool,
    pub current_width: Option<u32>,
    pub current_height: Option<u32>,
    pub refresh_millihz: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAdapter {
    pub name: String,
    pub kind: String,
    pub operational_state: String,
    pub speed_mbps: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineProfile {
    pub schema_version: u32,
    pub captured_at_unix_seconds: u64,
    pub fingerprint: HardwareFingerprint,
    pub platform: ProfileSection<PlatformInfo>,
    pub cpu: ProfileSection<CpuInfo>,
    pub memory: ProfileSection<MemoryInfo>,
    pub gpus: ProfileSection<Vec<GpuInfo>>,
    pub storage: ProfileSection<Vec<StorageDevice>>,
    pub batteries: ProfileSection<Vec<BatteryInfo>>,
    pub displays: ProfileSection<Vec<DisplayInfo>>,
    pub network: ProfileSection<Vec<NetworkAdapter>>,
}

impl MachineProfile {
    pub fn unprobed(captured_at_unix_seconds: u64, fingerprint: HardwareFingerprint) -> Self {
        Self {
            schema_version: MACHINE_PROFILE_SCHEMA_VERSION,
            captured_at_unix_seconds,
            fingerprint,
            platform: ProfileSection::unavailable("not probed"),
            cpu: ProfileSection::unavailable("not probed"),
            memory: ProfileSection::unavailable("not probed"),
            gpus: ProfileSection::unavailable("not probed"),
            storage: ProfileSection::unavailable("not probed"),
            batteries: ProfileSection::unavailable("not probed"),
            displays: ProfileSection::unavailable("not probed"),
            network: ProfileSection::unavailable("not probed"),
        }
    }

    pub fn diff(&self, candidate: &Self) -> MachineProfileDiff {
        MachineProfileDiff::between(self, candidate)
    }

    pub fn available_section_count(&self) -> usize {
        [
            self.platform.status_label(),
            self.cpu.status_label(),
            self.memory.status_label(),
            self.gpus.status_label(),
            self.storage.status_label(),
            self.batteries.status_label(),
            self.displays.status_label(),
            self.network.status_label(),
        ]
        .into_iter()
        .filter(|status| *status == "available")
        .count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MachineChangeCategory {
    Platform,
    Cpu,
    Memory,
    Gpu,
    Storage,
    Battery,
    Display,
    Network,
}

impl MachineChangeCategory {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Platform => "Platform",
            Self::Cpu => "CPU",
            Self::Memory => "Memory",
            Self::Gpu => "GPU",
            Self::Storage => "Storage",
            Self::Battery => "Battery",
            Self::Display => "Display",
            Self::Network => "Network",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineFieldChange {
    pub category: MachineChangeCategory,
    pub field: String,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MachineProfileDiff {
    categories: Vec<MachineChangeCategory>,
    summaries: Vec<String>,
    changes: Vec<MachineFieldChange>,
}

impl MachineProfileDiff {
    pub fn between(active: &MachineProfile, candidate: &MachineProfile) -> Self {
        let mut diff = Self::default();
        compare_section(
            &mut diff,
            MachineChangeCategory::Platform,
            "platform",
            &active.platform,
            &candidate.platform,
            "Platform changed",
        );
        compare_section(
            &mut diff,
            MachineChangeCategory::Cpu,
            "cpu",
            &active.cpu,
            &candidate.cpu,
            "CPU changed",
        );
        let memory_summary = match (active.memory.value(), candidate.memory.value()) {
            (Some(before), Some(after)) if before.total_bytes != after.total_bytes => {
                "Memory total changed"
            }
            _ => "Memory changed",
        };
        compare_section(
            &mut diff,
            MachineChangeCategory::Memory,
            "memory",
            &active.memory,
            &candidate.memory,
            memory_summary,
        );
        compare_section(
            &mut diff,
            MachineChangeCategory::Gpu,
            "gpus",
            &active.gpus,
            &candidate.gpus,
            list_summary("GPU", active.gpus.value(), candidate.gpus.value()),
        );
        compare_section(
            &mut diff,
            MachineChangeCategory::Storage,
            "storage",
            &active.storage,
            &candidate.storage,
            list_summary(
                "Storage device",
                active.storage.value(),
                candidate.storage.value(),
            ),
        );
        compare_section(
            &mut diff,
            MachineChangeCategory::Battery,
            "batteries",
            &active.batteries,
            &candidate.batteries,
            list_summary(
                "Battery",
                active.batteries.value(),
                candidate.batteries.value(),
            ),
        );
        compare_section(
            &mut diff,
            MachineChangeCategory::Display,
            "displays",
            &active.displays,
            &candidate.displays,
            list_summary(
                "Display",
                active.displays.value(),
                candidate.displays.value(),
            ),
        );
        compare_section(
            &mut diff,
            MachineChangeCategory::Network,
            "network",
            &active.network,
            &candidate.network,
            list_summary(
                "Network adapter",
                active.network.value(),
                candidate.network.value(),
            ),
        );
        diff
    }

    pub fn is_empty(&self) -> bool {
        self.categories.is_empty()
    }

    pub fn changed_category_count(&self) -> usize {
        self.categories.len()
    }

    pub fn changes(&self) -> &[MachineFieldChange] {
        &self.changes
    }

    pub fn render_summary(&self) -> String {
        if self.is_empty() {
            return "No hardware changes detected.".to_string();
        }

        let mut output = String::from("Pending hardware change:\n");
        for summary in &self.summaries {
            let _ = writeln!(output, "- {summary}");
        }
        truncate_utf8(output.trim_end(), MAX_PROFILE_RENDER_BYTES)
    }

    pub fn render_details(&self) -> String {
        if self.is_empty() {
            return self.render_summary();
        }

        let mut output = self.render_summary();
        output.push_str("\n\nDetailed changes:\n");
        for change in &self.changes {
            let _ = writeln!(
                output,
                "- {} {}\n  Before: {}\n  After:  {}",
                change.category.label(),
                change.field,
                truncate_utf8(&change.before, MAX_DIFF_VALUE_BYTES),
                truncate_utf8(&change.after, MAX_DIFF_VALUE_BYTES)
            );
        }
        truncate_utf8(&output, MAX_PROFILE_RENDER_BYTES)
    }
}

fn list_summary<T>(
    label: &'static str,
    before: Option<&Vec<T>>,
    after: Option<&Vec<T>>,
) -> &'static str {
    match (before, after) {
        (Some(before), Some(after)) if after.len() > before.len() => match label {
            "GPU" => "GPU added",
            "Storage device" => "Storage device added",
            "Battery" => "Battery added",
            "Display" => "Display added",
            "Network adapter" => "Network adapter added",
            _ => "Hardware item added",
        },
        (Some(before), Some(after)) if after.len() < before.len() => match label {
            "GPU" => "GPU removed",
            "Storage device" => "Storage device removed",
            "Battery" => "Battery removed",
            "Display" => "Display removed",
            "Network adapter" => "Network adapter removed",
            _ => "Hardware item removed",
        },
        _ => match label {
            "GPU" => "GPU changed",
            "Storage device" => "Storage changed",
            "Battery" => "Battery changed",
            "Display" => "Display changed",
            "Network adapter" => "Network changed",
            _ => "Hardware changed",
        },
    }
}

fn compare_section<T>(
    diff: &mut MachineProfileDiff,
    category: MachineChangeCategory,
    field: &str,
    before: &ProfileSection<T>,
    after: &ProfileSection<T>,
    summary: &str,
) where
    T: PartialEq + Serialize,
{
    if before == after {
        return;
    }

    diff.categories.push(category);
    diff.summaries.push(summary.to_string());

    let before_value = serde_json::to_value(before).unwrap_or(serde_json::Value::Null);
    let after_value = serde_json::to_value(after).unwrap_or(serde_json::Value::Null);
    collect_json_changes(
        diff,
        category,
        field.to_string(),
        &before_value,
        &after_value,
    );
}

fn collect_json_changes(
    diff: &mut MachineProfileDiff,
    category: MachineChangeCategory,
    path: String,
    before: &serde_json::Value,
    after: &serde_json::Value,
) {
    if before == after {
        return;
    }

    match (before, after) {
        (serde_json::Value::Object(before), serde_json::Value::Object(after)) => {
            let keys = before
                .keys()
                .chain(after.keys())
                .cloned()
                .collect::<BTreeSet<_>>();
            for key in keys {
                collect_json_changes(
                    diff,
                    category,
                    format!("{path}.{key}"),
                    before.get(&key).unwrap_or(&serde_json::Value::Null),
                    after.get(&key).unwrap_or(&serde_json::Value::Null),
                );
            }
        }
        _ => diff.changes.push(MachineFieldChange {
            category,
            field: path,
            before: render_json_value(before),
            after: render_json_value(after),
        }),
    }
}

fn render_json_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(value) => value.clone(),
        serde_json::Value::Null => "not available".to_string(),
        _ => serde_json::to_string(value).unwrap_or_else(|_| "unrenderable".to_string()),
    }
}

pub(crate) fn truncate_utf8(value: impl AsRef<str>, max_bytes: usize) -> String {
    let value = value.as_ref();
    if value.len() <= max_bytes {
        return value.to_string();
    }
    if max_bytes == 0 {
        return String::new();
    }

    let suffix = "…";
    let target = max_bytes.saturating_sub(suffix.len());
    let mut boundary = target.min(value.len());
    while boundary > 0 && !value.is_char_boundary(boundary) {
        boundary -= 1;
    }

    let mut truncated = value[..boundary].to_string();
    if suffix.len() <= max_bytes {
        truncated.push_str(suffix);
    }
    truncated
}
