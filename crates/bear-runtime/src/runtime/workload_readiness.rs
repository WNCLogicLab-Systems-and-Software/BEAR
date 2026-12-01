use serde::{Deserialize, Serialize};

use crate::runtime::hardware_capability::{CapabilityTier, HardwareCapabilityProfile};
use crate::runtime::machine_profile::MachineProfile;

pub const WORKLOAD_RULESET_VERSION: u32 = 1;
const MAX_WORKLOAD_TEXT_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadKind {
    Gaming,
    Development,
    Research,
    Media,
    LowPower,
}

impl WorkloadKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Gaming => "Gaming",
            Self::Development => "Development",
            Self::Research => "Research",
            Self::Media => "Media",
            Self::LowPower => "Low-Power",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadReadiness {
    Unsupported,
    Constrained,
    Ready,
    WellSuited,
}

impl WorkloadReadiness {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Constrained => "constrained",
            Self::Ready => "ready",
            Self::WellSuited => "well-suited",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadAssessment {
    pub workload: WorkloadKind,
    pub readiness: WorkloadReadiness,
    pub supports: Vec<String>,
    pub limits: Vec<String>,
    pub uncertain: Vec<String>,
    pub explanation: String,
    pub ruleset_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadAssessments {
    pub gaming: WorkloadAssessment,
    pub development: WorkloadAssessment,
    pub research: WorkloadAssessment,
    pub media: WorkloadAssessment,
    pub low_power: WorkloadAssessment,
}

pub fn assess_workloads(
    capability: &HardwareCapabilityProfile,
    machine: &MachineProfile,
) -> WorkloadAssessments {
    WorkloadAssessments {
        gaming: assess_gaming(capability),
        development: assess_development(capability),
        research: assess_research(capability),
        media: assess_media(capability),
        low_power: assess_low_power(capability, machine),
    }
}

fn assess_gaming(capability: &HardwareCapabilityProfile) -> WorkloadAssessment {
    let resources = [
        ("CPU", capability.cpu.tier),
        ("Memory", capability.memory.tier),
        ("GPU", capability.gpu.tier),
        ("Storage", capability.storage.tier),
    ];

    let readiness = if any_unavailable(&resources) {
        WorkloadReadiness::Unsupported
    } else if any_below(&resources, CapabilityTier::Basic) {
        WorkloadReadiness::Constrained
    } else if capability.cpu.tier >= CapabilityTier::Capable
        && capability.memory.tier >= CapabilityTier::Capable
        && capability.gpu.tier >= CapabilityTier::Strong
        && capability.storage.tier >= CapabilityTier::Capable
    {
        WorkloadReadiness::WellSuited
    } else if any_at_least(&resources, CapabilityTier::Capable) {
        WorkloadReadiness::Ready
    } else {
        WorkloadReadiness::Constrained
    };

    build_assessment(WorkloadKind::Gaming, readiness, &resources, &[])
}

fn assess_development(capability: &HardwareCapabilityProfile) -> WorkloadAssessment {
    let critical = [
        ("CPU", capability.cpu.tier),
        ("Memory", capability.memory.tier),
        ("Storage", capability.storage.tier),
    ];
    let supporting = [("GPU", capability.gpu.tier)];

    let readiness = if any_unavailable(&critical) {
        WorkloadReadiness::Unsupported
    } else if any_below(&critical, CapabilityTier::Basic) {
        WorkloadReadiness::Constrained
    } else if capability.cpu.tier >= CapabilityTier::Strong
        && capability.memory.tier >= CapabilityTier::Capable
        && capability.storage.tier >= CapabilityTier::Capable
    {
        WorkloadReadiness::WellSuited
    } else if any_at_least(&critical, CapabilityTier::Capable) {
        WorkloadReadiness::Ready
    } else {
        WorkloadReadiness::Constrained
    };

    build_assessment(WorkloadKind::Development, readiness, &critical, &supporting)
}

fn assess_research(capability: &HardwareCapabilityProfile) -> WorkloadAssessment {
    let critical = [
        ("CPU", capability.cpu.tier),
        ("Memory", capability.memory.tier),
        ("Storage", capability.storage.tier),
    ];
    let supporting = [("GPU accelerator", capability.gpu.tier)];

    let readiness = if any_unavailable(&critical) {
        WorkloadReadiness::Unsupported
    } else if any_below(&critical, CapabilityTier::Basic) {
        WorkloadReadiness::Constrained
    } else if capability.cpu.tier >= CapabilityTier::Strong
        && capability.memory.tier >= CapabilityTier::Strong
        && capability.storage.tier >= CapabilityTier::Capable
    {
        WorkloadReadiness::WellSuited
    } else if any_at_least(&critical, CapabilityTier::Capable) {
        WorkloadReadiness::Ready
    } else {
        WorkloadReadiness::Constrained
    };

    let mut assessment =
        build_assessment(WorkloadKind::Research, readiness, &critical, &supporting);
    if capability.gpu.tier >= CapabilityTier::Strong {
        assessment
            .supports
            .push("Strong GPU accelerator support is available for bounded local AI, simulation, or analysis workloads.".to_string());
    } else {
        assessment.limits.push(
            "Local accelerated AI, simulation, and analysis may be limited by GPU capability; general research remains independently assessed."
                .to_string(),
        );
    }
    bound_assessment(assessment)
}

fn assess_media(capability: &HardwareCapabilityProfile) -> WorkloadAssessment {
    let critical = [
        ("CPU", capability.cpu.tier),
        ("Memory", capability.memory.tier),
        ("Storage", capability.storage.tier),
    ];
    let supporting = [("GPU", capability.gpu.tier)];

    let mut readiness = if any_unavailable(&critical) {
        WorkloadReadiness::Unsupported
    } else if any_below(&critical, CapabilityTier::Basic) {
        WorkloadReadiness::Constrained
    } else if capability.cpu.tier >= CapabilityTier::Strong
        && capability.memory.tier >= CapabilityTier::Capable
        && capability.storage.tier >= CapabilityTier::Strong
        && capability.gpu.tier >= CapabilityTier::Capable
    {
        WorkloadReadiness::WellSuited
    } else if any_at_least(&critical, CapabilityTier::Capable) {
        WorkloadReadiness::Ready
    } else {
        WorkloadReadiness::Constrained
    };

    if capability.gpu.tier == CapabilityTier::Unavailable && readiness > WorkloadReadiness::Ready {
        readiness = WorkloadReadiness::Ready;
    }

    let mut assessment = build_assessment(WorkloadKind::Media, readiness, &critical, &supporting);
    if capability.gpu.tier == CapabilityTier::Unavailable {
        assessment.limits.push(
            "A usable GPU is unavailable, so hardware-accelerated editing and transcoding are limited."
                .to_string(),
        );
    }
    bound_assessment(assessment)
}

fn assess_low_power(
    capability: &HardwareCapabilityProfile,
    machine: &MachineProfile,
) -> WorkloadAssessment {
    let critical = [
        ("CPU", capability.cpu.tier),
        ("Memory", capability.memory.tier),
    ];
    let battery_present = machine
        .batteries
        .value()
        .is_some_and(|batteries| !batteries.is_empty());

    let readiness = if any_unavailable(&critical) {
        WorkloadReadiness::Unsupported
    } else if any_below(&critical, CapabilityTier::Basic) {
        WorkloadReadiness::Constrained
    } else if battery_present {
        WorkloadReadiness::WellSuited
    } else {
        WorkloadReadiness::Ready
    };

    let mut assessment = build_assessment(WorkloadKind::LowPower, readiness, &critical, &[]);
    if battery_present {
        assessment.supports.push(
            "Battery evidence is available for conservative power-aware recommendations."
                .to_string(),
        );
    } else {
        assessment.uncertain.push(
            "Battery evidence is unavailable; this does not claim processor efficiency or battery life."
                .to_string(),
        );
    }
    bound_assessment(assessment)
}

fn build_assessment(
    workload: WorkloadKind,
    readiness: WorkloadReadiness,
    critical: &[(&str, CapabilityTier)],
    supporting: &[(&str, CapabilityTier)],
) -> WorkloadAssessment {
    let mut supports = Vec::new();
    let mut limits = Vec::new();
    let mut uncertain = Vec::new();

    for (label, tier) in critical.iter().chain(supporting.iter()) {
        match tier {
            CapabilityTier::Unavailable => {
                uncertain.push(format!("{label} evidence is unavailable."))
            }
            CapabilityTier::Limited => limits.push(format!("{label} capability is limited.")),
            CapabilityTier::Basic => supports.push(format!("{label} capability is basic.")),
            CapabilityTier::Capable => supports.push(format!("{label} capability is capable.")),
            CapabilityTier::Strong => supports.push(format!("{label} capability is strong.")),
            CapabilityTier::HighEnd => supports.push(format!("{label} capability is high-end.")),
        }
    }

    bound_assessment(WorkloadAssessment {
        workload,
        readiness,
        supports,
        limits,
        uncertain,
        explanation: format!(
            "{} readiness is {}. The result preserves individual resource bottlenecks rather than averaging them into a score.",
            workload.label(),
            readiness.label()
        ),
        ruleset_version: WORKLOAD_RULESET_VERSION,
    })
}

fn any_unavailable(resources: &[(&str, CapabilityTier)]) -> bool {
    resources
        .iter()
        .any(|(_, tier)| *tier == CapabilityTier::Unavailable)
}

fn any_below(resources: &[(&str, CapabilityTier)], minimum: CapabilityTier) -> bool {
    resources.iter().any(|(_, tier)| *tier < minimum)
}

fn any_at_least(resources: &[(&str, CapabilityTier)], minimum: CapabilityTier) -> bool {
    resources.iter().any(|(_, tier)| *tier >= minimum)
}

fn bound_assessment(mut assessment: WorkloadAssessment) -> WorkloadAssessment {
    assessment.supports = assessment
        .supports
        .into_iter()
        .map(|value| truncate_utf8(&value, MAX_WORKLOAD_TEXT_BYTES))
        .collect();
    assessment.limits = assessment
        .limits
        .into_iter()
        .map(|value| truncate_utf8(&value, MAX_WORKLOAD_TEXT_BYTES))
        .collect();
    assessment.uncertain = assessment
        .uncertain
        .into_iter()
        .map(|value| truncate_utf8(&value, MAX_WORKLOAD_TEXT_BYTES))
        .collect();
    assessment.explanation = truncate_utf8(&assessment.explanation, MAX_WORKLOAD_TEXT_BYTES);
    assessment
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
