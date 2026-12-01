use serde::{Deserialize, Serialize};

use crate::runtime::error::RuntimeError;
use crate::runtime::profile_recommendation::{PressureLevel, PressureSnapshot};
use crate::runtime::resource_budget::{ApprovedResourceBudget, ResourceCapacities};
use crate::runtime::resource_manager::ResourceManager;

pub const OPERATING_PROFILE_RULESET_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatingProfile {
    Gaming,
    Development,
    Research,
    Media,
    LowPower,
}

impl OperatingProfile {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileAllocation {
    pub profile: OperatingProfile,
    pub ceilings: ResourceCapacities,
    pub ruleset_version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveAllowance {
    pub profile: OperatingProfile,
    pub capacities: ResourceCapacities,
    pub pressure_labels: Vec<String>,
    pub ruleset_version: u32,
}

pub fn allocation_for(
    profile: OperatingProfile,
    approved: &ApprovedResourceBudget,
) -> ProfileAllocation {
    let percentages = profile_percentages(profile);
    ProfileAllocation {
        profile,
        ceilings: ResourceCapacities {
            cpu_units: percent_optional(approved.approved.cpu_units, percentages.cpu),
            memory_bytes: percent_optional(approved.approved.memory_bytes, percentages.memory),
            gpu_memory_bytes: percent_optional(approved.approved.gpu_memory_bytes, percentages.gpu),
            storage_bytes: percent_optional(approved.approved.storage_bytes, percentages.storage),
            network_mbps: percent_optional(approved.approved.network_mbps, percentages.network),
        },
        ruleset_version: OPERATING_PROFILE_RULESET_VERSION,
    }
}

pub fn live_allowance(
    allocation: &ProfileAllocation,
    pressure: &PressureSnapshot,
    physical: &ResourceCapacities,
) -> LiveAllowance {
    let pressure_bounded = ResourceCapacities {
        cpu_units: reduce_optional(allocation.ceilings.cpu_units, pressure.cpu),
        memory_bytes: reduce_optional(allocation.ceilings.memory_bytes, pressure.memory),
        gpu_memory_bytes: reduce_optional(allocation.ceilings.gpu_memory_bytes, pressure.gpu),
        storage_bytes: allocation.ceilings.storage_bytes,
        network_mbps: allocation.ceilings.network_mbps,
    };

    LiveAllowance {
        profile: allocation.profile,
        capacities: pressure_bounded.clamp_to(physical),
        pressure_labels: pressure.labels(),
        ruleset_version: OPERATING_PROFILE_RULESET_VERSION,
    }
}

pub fn activate_profile(
    manager: &mut ResourceManager,
    allowance: &LiveAllowance,
) -> Result<(), RuntimeError> {
    manager.replace_capacities_atomically(&allowance.capacities)?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct ProfilePercentages {
    cpu: u64,
    memory: u64,
    gpu: u64,
    storage: u64,
    network: u64,
}

const fn profile_percentages(profile: OperatingProfile) -> ProfilePercentages {
    match profile {
        OperatingProfile::Gaming => ProfilePercentages {
            cpu: 70,
            memory: 60,
            gpu: 90,
            storage: 50,
            network: 80,
        },
        OperatingProfile::Development => ProfilePercentages {
            cpu: 70,
            memory: 75,
            gpu: 40,
            storage: 70,
            network: 50,
        },
        OperatingProfile::Research => ProfilePercentages {
            cpu: 90,
            memory: 90,
            gpu: 90,
            storage: 90,
            network: 60,
        },
        OperatingProfile::Media => ProfilePercentages {
            cpu: 80,
            memory: 75,
            gpu: 85,
            storage: 80,
            network: 50,
        },
        OperatingProfile::LowPower => ProfilePercentages {
            cpu: 35,
            memory: 50,
            gpu: 25,
            storage: 40,
            network: 40,
        },
    }
}

fn percent_optional(value: Option<u64>, percent: u64) -> Option<u64> {
    value.map(|value| ((u128::from(value) * u128::from(percent)) / 100) as u64)
}

fn reduce_optional(value: Option<u64>, pressure: PressureLevel) -> Option<u64> {
    let percent = match pressure {
        PressureLevel::Normal | PressureLevel::Unavailable => 100,
        PressureLevel::Elevated => 80,
        PressureLevel::High => 60,
    };
    percent_optional(value, percent)
}
