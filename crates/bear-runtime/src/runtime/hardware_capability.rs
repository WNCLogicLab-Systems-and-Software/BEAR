use serde::{Deserialize, Serialize};

use crate::runtime::machine_profile::{
    CpuInfo, GpuInfo, MachineProfile, MemoryInfo, NetworkAdapter, ProfileSection, StorageDevice,
};

pub const HARDWARE_CAPABILITY_SCHEMA_VERSION: u32 = 1;
pub const CAPABILITY_RULESET_VERSION: u32 = 1;
const GIB: u64 = 1024 * 1024 * 1024;
const MAX_CAPABILITY_TEXT_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityTier {
    Unavailable,
    Limited,
    Basic,
    Capable,
    Strong,
    HighEnd,
}

impl CapabilityTier {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Limited => "limited",
            Self::Basic => "basic",
            Self::Capable => "capable",
            Self::Strong => "strong",
            Self::HighEnd => "high-end",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapabilityMeasurement {
    Count { label: String, value: u64 },
    Bytes { label: String, value: u64 },
    MegabitsPerSecond { label: String, value: u64 },
    Text { label: String, value: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceCapability {
    pub tier: CapabilityTier,
    pub proven: Vec<CapabilityMeasurement>,
    pub missing: Vec<String>,
    pub explanation: String,
    pub ruleset_version: u32,
}

impl ResourceCapability {
    fn new(
        tier: CapabilityTier,
        proven: Vec<CapabilityMeasurement>,
        missing: Vec<String>,
        explanation: impl AsRef<str>,
    ) -> Self {
        Self {
            tier,
            proven,
            missing: missing
                .into_iter()
                .map(|value| truncate_utf8(&value, MAX_CAPABILITY_TEXT_BYTES))
                .collect(),
            explanation: truncate_utf8(explanation.as_ref(), MAX_CAPABILITY_TEXT_BYTES),
            ruleset_version: CAPABILITY_RULESET_VERSION,
        }
    }

    fn unavailable(reason: impl AsRef<str>) -> Self {
        Self::new(
            CapabilityTier::Unavailable,
            Vec::new(),
            vec![reason.as_ref().to_string()],
            format!("Capability unavailable: {}.", reason.as_ref()),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareCapabilityProfile {
    pub schema_version: u32,
    pub source_fingerprint: String,
    pub source_captured_at_unix_seconds: u64,
    pub cpu: ResourceCapability,
    pub memory: ResourceCapability,
    pub gpu: ResourceCapability,
    pub storage: ResourceCapability,
    pub network: ResourceCapability,
}

pub fn derive_hardware_capability(profile: &MachineProfile) -> HardwareCapabilityProfile {
    HardwareCapabilityProfile {
        schema_version: HARDWARE_CAPABILITY_SCHEMA_VERSION,
        source_fingerprint: profile.fingerprint.digest.clone(),
        source_captured_at_unix_seconds: profile.captured_at_unix_seconds,
        cpu: classify_cpu(&profile.cpu),
        memory: classify_memory(&profile.memory),
        gpu: classify_gpus(&profile.gpus),
        storage: classify_storage(&profile.storage),
        network: classify_network(&profile.network),
    }
}

fn classify_cpu(section: &ProfileSection<CpuInfo>) -> ResourceCapability {
    let Some(cpu) = section.value() else {
        return ResourceCapability::unavailable(section_reason(
            section,
            "CPU evidence unavailable",
        ));
    };

    if cpu.logical_processors == 0 {
        return ResourceCapability::unavailable("logical processor count is zero");
    }

    let logical_tier = cpu_tier_from_logical(cpu.logical_processors);
    let physical_tier = cpu
        .physical_cores
        .map(cpu_tier_from_physical)
        .unwrap_or(CapabilityTier::Unavailable);
    let tier = logical_tier.max(physical_tier);

    let mut proven = vec![CapabilityMeasurement::Count {
        label: "logical processors".to_string(),
        value: u64::from(cpu.logical_processors),
    }];
    let mut missing = Vec::new();

    if let Some(cores) = cpu.physical_cores {
        proven.push(CapabilityMeasurement::Count {
            label: "physical cores".to_string(),
            value: u64::from(cores),
        });
    } else {
        missing.push("physical core count".to_string());
    }

    if let Some(max_mhz) = cpu.max_mhz {
        proven.push(CapabilityMeasurement::Count {
            label: "reported maximum MHz".to_string(),
            value: max_mhz,
        });
    } else {
        missing.push("maximum frequency".to_string());
    }

    ResourceCapability::new(
        tier,
        proven,
        missing,
        format!(
            "CPU capability is {} from {} logical processors{}.",
            tier.label(),
            cpu.logical_processors,
            cpu.physical_cores
                .map(|cores| format!(" and {cores} physical cores"))
                .unwrap_or_default()
        ),
    )
}

fn cpu_tier_from_logical(count: u32) -> CapabilityTier {
    match count {
        24.. => CapabilityTier::HighEnd,
        12..=23 => CapabilityTier::Strong,
        8..=11 => CapabilityTier::Capable,
        4..=7 => CapabilityTier::Basic,
        1..=3 => CapabilityTier::Limited,
        0 => CapabilityTier::Unavailable,
    }
}

fn cpu_tier_from_physical(count: u32) -> CapabilityTier {
    match count {
        12.. => CapabilityTier::HighEnd,
        6..=11 => CapabilityTier::Strong,
        4..=5 => CapabilityTier::Capable,
        2..=3 => CapabilityTier::Basic,
        1 => CapabilityTier::Limited,
        0 => CapabilityTier::Unavailable,
    }
}

fn classify_memory(section: &ProfileSection<MemoryInfo>) -> ResourceCapability {
    let Some(memory) = section.value() else {
        return ResourceCapability::unavailable(section_reason(
            section,
            "memory evidence unavailable",
        ));
    };

    if memory.total_bytes == 0 {
        return ResourceCapability::unavailable("installed memory total is zero");
    }

    let tier = match memory.total_bytes {
        bytes if bytes >= 64 * GIB => CapabilityTier::HighEnd,
        bytes if bytes >= 32 * GIB => CapabilityTier::Strong,
        bytes if bytes >= 16 * GIB => CapabilityTier::Capable,
        bytes if bytes >= 8 * GIB => CapabilityTier::Basic,
        _ => CapabilityTier::Limited,
    };

    ResourceCapability::new(
        tier,
        vec![CapabilityMeasurement::Bytes {
            label: "installed memory".to_string(),
            value: memory.total_bytes,
        }],
        Vec::new(),
        format!(
            "Memory capability is {} from {} GiB installed.",
            tier.label(),
            memory.total_bytes / GIB
        ),
    )
}

fn classify_gpus(section: &ProfileSection<Vec<GpuInfo>>) -> ResourceCapability {
    let Some(gpus) = section.value() else {
        return ResourceCapability::unavailable(section_reason(
            section,
            "GPU evidence unavailable",
        ));
    };

    if gpus.is_empty() {
        return ResourceCapability::unavailable("no GPU was detected");
    }

    let strongest = gpus
        .iter()
        .map(|gpu| (gpu_tier(gpu), gpu))
        .max_by_key(|(tier, _)| *tier)
        .expect("non-empty GPU list has a strongest entry");

    let (tier, gpu) = strongest;
    let mut proven = vec![CapabilityMeasurement::Count {
        label: "detected GPU devices".to_string(),
        value: gpus.len() as u64,
    }];
    let mut missing = Vec::new();

    proven.push(CapabilityMeasurement::Text {
        label: "strongest usable GPU".to_string(),
        value: truncate_utf8(&gpu.name, MAX_CAPABILITY_TEXT_BYTES),
    });

    if let Some(driver) = gpu
        .driver
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        proven.push(CapabilityMeasurement::Text {
            label: "driver".to_string(),
            value: truncate_utf8(driver, MAX_CAPABILITY_TEXT_BYTES),
        });
    } else {
        missing.push("GPU driver evidence".to_string());
    }

    if let Some(bytes) = gpu.dedicated_memory_bytes {
        proven.push(CapabilityMeasurement::Bytes {
            label: "dedicated GPU memory".to_string(),
            value: bytes,
        });
    } else {
        missing.push("dedicated GPU memory".to_string());
    }

    let explanation = if gpu
        .driver
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        "GPU capability is limited because driver evidence is unavailable.".to_string()
    } else if let Some(bytes) = gpu.dedicated_memory_bytes {
        format!(
            "GPU capability is {} from the strongest single usable device with {} GiB dedicated memory; memory is not aggregated across devices.",
            tier.label(),
            bytes / GIB
        )
    } else {
        "GPU capability is limited because dedicated GPU memory is unknown; the product name is not used to infer capacity.".to_string()
    };

    ResourceCapability::new(tier, proven, missing, explanation)
}

fn gpu_tier(gpu: &GpuInfo) -> CapabilityTier {
    if gpu
        .driver
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        return CapabilityTier::Limited;
    }

    match gpu.dedicated_memory_bytes {
        Some(bytes) if bytes >= 16 * GIB => CapabilityTier::HighEnd,
        Some(bytes) if bytes >= 8 * GIB => CapabilityTier::Strong,
        Some(bytes) if bytes >= 4 * GIB => CapabilityTier::Capable,
        Some(bytes) if bytes >= 2 * GIB => CapabilityTier::Basic,
        Some(_) | None => CapabilityTier::Limited,
    }
}

fn classify_storage(section: &ProfileSection<Vec<StorageDevice>>) -> ResourceCapability {
    let Some(devices) = section.value() else {
        return ResourceCapability::unavailable(section_reason(
            section,
            "storage evidence unavailable",
        ));
    };

    let eligible = devices
        .iter()
        .filter(|device| !device.removable)
        .collect::<Vec<_>>();
    if eligible.is_empty() {
        return ResourceCapability::unavailable("no non-removable storage was detected");
    }

    let total_bytes = eligible.iter().fold(0_u64, |total, device| {
        total.saturating_add(device.size_bytes)
    });
    let has_solid_state = eligible
        .iter()
        .any(|device| matches!(device.rotational, Some(false)));

    let tier = if total_bytes >= 1024 * GIB && has_solid_state {
        CapabilityTier::HighEnd
    } else if total_bytes >= 512 * GIB && has_solid_state {
        CapabilityTier::Strong
    } else if (total_bytes >= 256 * GIB && has_solid_state) || total_bytes >= 512 * GIB {
        CapabilityTier::Capable
    } else if total_bytes >= 128 * GIB {
        CapabilityTier::Basic
    } else {
        CapabilityTier::Limited
    };

    let mut proven = vec![
        CapabilityMeasurement::Bytes {
            label: "eligible non-removable capacity".to_string(),
            value: total_bytes,
        },
        CapabilityMeasurement::Count {
            label: "eligible devices".to_string(),
            value: eligible.len() as u64,
        },
    ];
    let mut missing = Vec::new();

    if has_solid_state {
        proven.push(CapabilityMeasurement::Text {
            label: "solid-state evidence".to_string(),
            value: "available".to_string(),
        });
    } else if eligible.iter().all(|device| device.rotational.is_none()) {
        missing.push("storage rotational-state evidence".to_string());
    }

    ResourceCapability::new(
        tier,
        proven,
        missing,
        format!(
            "Storage capability is {} from {} GiB of eligible non-removable capacity{}; mount paths are not retained.",
            tier.label(),
            total_bytes / GIB,
            if has_solid_state {
                " with solid-state evidence"
            } else {
                ""
            }
        ),
    )
}

fn classify_network(section: &ProfileSection<Vec<NetworkAdapter>>) -> ResourceCapability {
    let Some(adapters) = section.value() else {
        return ResourceCapability::unavailable(section_reason(
            section,
            "network evidence unavailable",
        ));
    };

    if adapters.is_empty() {
        return ResourceCapability::unavailable("no network adapter was detected");
    }

    let strongest_speed = adapters
        .iter()
        .filter_map(|adapter| adapter.speed_mbps)
        .max();
    let tier = match strongest_speed {
        Some(speed) if speed >= 10_000 => CapabilityTier::HighEnd,
        Some(speed) if speed >= 2_500 => CapabilityTier::Strong,
        Some(speed) if speed >= 1_000 => CapabilityTier::Capable,
        Some(speed) if speed >= 100 => CapabilityTier::Basic,
        Some(_) | None => CapabilityTier::Limited,
    };

    let mut proven = vec![CapabilityMeasurement::Count {
        label: "detected adapters".to_string(),
        value: adapters.len() as u64,
    }];
    let mut missing = Vec::new();

    if let Some(speed) = strongest_speed {
        proven.push(CapabilityMeasurement::MegabitsPerSecond {
            label: "strongest adapter link".to_string(),
            value: speed,
        });
    } else {
        missing.push("adapter link speed".to_string());
    }

    let explanation = strongest_speed.map_or_else(
        || {
            "Network capability is limited because adapter link speed is unknown; no internet-throughput claim is made."
                .to_string()
        },
        |speed| {
            format!(
                "Network capability is {} from a reported adapter link of {speed} Mbps; this is not measured internet performance.",
                tier.label()
            )
        },
    );

    ResourceCapability::new(tier, proven, missing, explanation)
}

fn section_reason<T>(section: &ProfileSection<T>, fallback: &str) -> String {
    match section {
        ProfileSection::Available { .. } => fallback.to_string(),
        ProfileSection::Unavailable { reason } => reason.clone(),
        ProfileSection::Failed { error } => error.clone(),
    }
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }

    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}
