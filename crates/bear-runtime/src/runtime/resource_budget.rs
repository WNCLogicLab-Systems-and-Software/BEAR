use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::runtime::error::RuntimeError;
use crate::runtime::machine_profile::{MachineProfile, ProfileSection};

pub const RESOURCE_BUDGET_SCHEMA_VERSION: u32 = 1;
pub const RESOURCE_BUDGET_RULESET_VERSION: u32 = 1;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const MAX_BUDGET_EVIDENCE_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetResource {
    Cpu,
    Memory,
    Gpu,
    Storage,
    Network,
}

impl BudgetResource {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Cpu => "CPU",
            Self::Memory => "memory",
            Self::Gpu => "GPU memory",
            Self::Storage => "storage",
            Self::Network => "network adapter link",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ResourceCapacities {
    pub cpu_units: Option<u64>,
    pub memory_bytes: Option<u64>,
    pub gpu_memory_bytes: Option<u64>,
    pub storage_bytes: Option<u64>,
    pub network_mbps: Option<u64>,
}

impl ResourceCapacities {
    pub fn get(&self, resource: BudgetResource) -> Option<u64> {
        match resource {
            BudgetResource::Cpu => self.cpu_units,
            BudgetResource::Memory => self.memory_bytes,
            BudgetResource::Gpu => self.gpu_memory_bytes,
            BudgetResource::Storage => self.storage_bytes,
            BudgetResource::Network => self.network_mbps,
        }
    }

    pub fn set(&mut self, resource: BudgetResource, value: Option<u64>) {
        match resource {
            BudgetResource::Cpu => self.cpu_units = value,
            BudgetResource::Memory => self.memory_bytes = value,
            BudgetResource::Gpu => self.gpu_memory_bytes = value,
            BudgetResource::Storage => self.storage_bytes = value,
            BudgetResource::Network => self.network_mbps = value,
        }
    }

    pub fn clamp_to(&self, upper: &Self) -> Self {
        Self {
            cpu_units: clamp_optional(self.cpu_units, upper.cpu_units),
            memory_bytes: clamp_optional(self.memory_bytes, upper.memory_bytes),
            gpu_memory_bytes: clamp_optional(self.gpu_memory_bytes, upper.gpu_memory_bytes),
            storage_bytes: clamp_optional(self.storage_bytes, upper.storage_bytes),
            network_mbps: clamp_optional(self.network_mbps, upper.network_mbps),
        }
    }

    pub fn validate_not_above(&self, physical: &Self) -> Result<(), RuntimeError> {
        for resource in [
            BudgetResource::Cpu,
            BudgetResource::Memory,
            BudgetResource::Gpu,
            BudgetResource::Storage,
            BudgetResource::Network,
        ] {
            if let Some(value) = self.get(resource) {
                validate_not_above_physical(resource, physical, value)?;
            }
        }
        Ok(())
    }

    pub fn derived_model_memory_bytes(&self) -> Option<u64> {
        match (self.memory_bytes, self.gpu_memory_bytes) {
            (Some(memory), Some(gpu)) => Some(memory.min(gpu)),
            (Some(memory), None) => Some(memory),
            (None, Some(gpu)) => Some(gpu),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceBudgetProposal {
    pub schema_version: u32,
    pub ruleset_version: u32,
    pub source_fingerprint: String,
    pub source_captured_at_unix_seconds: u64,
    pub physical: ResourceCapacities,
    pub recommended: ResourceCapacities,
    pub overrides: BTreeMap<BudgetResource, u64>,
    pub created_at_unix_seconds: u64,
}

impl ResourceBudgetProposal {
    pub fn set_override(
        &mut self,
        resource: BudgetResource,
        value: u64,
    ) -> Result<(), RuntimeError> {
        validate_not_above_physical(resource, &self.physical, value)?;
        self.overrides.insert(resource, value);
        Ok(())
    }

    pub fn clear_override(&mut self, resource: BudgetResource) -> bool {
        self.overrides.remove(&resource).is_some()
    }

    pub fn effective_values(&self) -> ResourceCapacities {
        let mut effective = self.recommended.clone();
        for (resource, value) in &self.overrides {
            effective.set(*resource, Some(*value));
        }
        effective
    }

    pub fn approve(
        &self,
        now: u64,
        evidence: &str,
    ) -> Result<ApprovedResourceBudget, RuntimeError> {
        self.validate()?;
        let approved = self.effective_values();
        approved.validate_not_above(&self.physical)?;

        Ok(ApprovedResourceBudget {
            schema_version: RESOURCE_BUDGET_SCHEMA_VERSION,
            ruleset_version: RESOURCE_BUDGET_RULESET_VERSION,
            source_fingerprint: self.source_fingerprint.clone(),
            source_captured_at_unix_seconds: self.source_captured_at_unix_seconds,
            recommended: self.recommended.clone(),
            approved,
            overridden: self.overrides.keys().copied().collect(),
            approved_at_unix_seconds: now,
            evidence: truncate_utf8(evidence, MAX_BUDGET_EVIDENCE_BYTES),
        })
    }

    pub fn validate(&self) -> Result<(), RuntimeError> {
        if self.schema_version != RESOURCE_BUDGET_SCHEMA_VERSION {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "unsupported resource budget proposal schema {}",
                self.schema_version
            )));
        }
        if self.ruleset_version != RESOURCE_BUDGET_RULESET_VERSION {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "unsupported resource budget proposal ruleset {}",
                self.ruleset_version
            )));
        }
        self.recommended.validate_not_above(&self.physical)?;
        for (resource, value) in &self.overrides {
            validate_not_above_physical(*resource, &self.physical, *value)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedResourceBudget {
    pub schema_version: u32,
    pub ruleset_version: u32,
    pub source_fingerprint: String,
    pub source_captured_at_unix_seconds: u64,
    pub recommended: ResourceCapacities,
    pub approved: ResourceCapacities,
    pub overridden: BTreeSet<BudgetResource>,
    pub approved_at_unix_seconds: u64,
    pub evidence: String,
}

impl ApprovedResourceBudget {
    pub fn validate(&self) -> Result<(), RuntimeError> {
        if self.schema_version != RESOURCE_BUDGET_SCHEMA_VERSION {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "unsupported approved resource budget schema {}",
                self.schema_version
            )));
        }
        if self.ruleset_version != RESOURCE_BUDGET_RULESET_VERSION {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "unsupported approved resource budget ruleset {}",
                self.ruleset_version
            )));
        }
        if self.evidence.len() > MAX_BUDGET_EVIDENCE_BYTES {
            return Err(RuntimeError::InvalidConfiguration(
                "approved resource budget evidence exceeds the bounded limit".to_string(),
            ));
        }
        Ok(())
    }
}

pub fn propose_resource_budget(machine: &MachineProfile, now: u64) -> ResourceBudgetProposal {
    let physical = physical_capacities(machine);
    let recommended = recommended_capacities(&physical);

    ResourceBudgetProposal {
        schema_version: RESOURCE_BUDGET_SCHEMA_VERSION,
        ruleset_version: RESOURCE_BUDGET_RULESET_VERSION,
        source_fingerprint: machine.fingerprint.digest.clone(),
        source_captured_at_unix_seconds: machine.captured_at_unix_seconds,
        physical,
        recommended,
        overrides: BTreeMap::new(),
        created_at_unix_seconds: now,
    }
}

pub fn physical_capacities(machine: &MachineProfile) -> ResourceCapacities {
    let cpu_units = machine
        .cpu
        .value()
        .and_then(|cpu| (cpu.logical_processors > 0).then_some(u64::from(cpu.logical_processors)));
    let memory_bytes = machine
        .memory
        .value()
        .and_then(|memory| (memory.total_bytes > 0).then_some(memory.total_bytes));
    let gpu_memory_bytes = machine.gpus.value().and_then(|gpus| {
        gpus.iter()
            .filter_map(|gpu| gpu.dedicated_memory_bytes)
            .max()
    });
    let storage_bytes = machine.storage.value().and_then(|devices| {
        let eligible = devices.iter().filter(|device| !device.removable);
        let mut found = false;
        let total = eligible.fold(0_u64, |sum, device| {
            found = true;
            sum.saturating_add(device.size_bytes)
        });
        found.then_some(total)
    });
    let network_mbps = machine.network.value().and_then(|adapters| {
        adapters
            .iter()
            .filter_map(|adapter| adapter.speed_mbps)
            .max()
    });

    ResourceCapacities {
        cpu_units,
        memory_bytes,
        gpu_memory_bytes,
        storage_bytes,
        network_mbps,
    }
}

fn recommended_capacities(physical: &ResourceCapacities) -> ResourceCapacities {
    ResourceCapacities {
        cpu_units: physical.cpu_units.and_then(|value| {
            let reserve = ceil_percent(value, 25).ok()?.max(2);
            Some(subtract_floor_zero(value, reserve))
        }),
        memory_bytes: physical.memory_bytes.and_then(|value| {
            let reserve = ceil_percent(value, 30).ok()?.max(4 * GIB);
            Some(subtract_floor_zero(value, reserve))
        }),
        gpu_memory_bytes: physical.gpu_memory_bytes.and_then(|value| {
            let reserve = ceil_percent(value, 20).ok()?.max(512 * MIB);
            Some(subtract_floor_zero(value, reserve))
        }),
        storage_bytes: physical.storage_bytes.and_then(|value| {
            let reserve = ceil_percent(value, 10).ok()?.max(20 * GIB);
            let remaining = subtract_floor_zero(value, reserve);
            let working_space = ceil_percent(value, 10).ok()?;
            Some(working_space.min(remaining))
        }),
        network_mbps: physical.network_mbps.and_then(|value| {
            let reserve = ceil_percent(value, 25).ok()?.max(10);
            Some(subtract_floor_zero(value, reserve))
        }),
    }
}

pub fn ceil_percent(value: u64, percent: u64) -> Result<u64, RuntimeError> {
    let product = value.checked_mul(percent).ok_or_else(|| {
        RuntimeError::InvalidConfiguration(
            "resource budget percentage multiplication overflowed".to_string(),
        )
    })?;
    let rounded = product.checked_add(99).ok_or_else(|| {
        RuntimeError::InvalidConfiguration(
            "resource budget percentage rounding overflowed".to_string(),
        )
    })?;
    Ok(rounded / 100)
}

pub const fn subtract_floor_zero(value: u64, reserve: u64) -> u64 {
    value.saturating_sub(reserve)
}

pub fn validate_not_above_physical(
    resource: BudgetResource,
    physical: &ResourceCapacities,
    value: u64,
) -> Result<(), RuntimeError> {
    let Some(limit) = physical.get(resource) else {
        return Err(RuntimeError::ResourceUnavailable(format!(
            "{} capacity is unavailable and cannot receive budget authority",
            resource.label()
        )));
    };

    if value > limit {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "{} budget value {} exceeds detected physical capacity {}",
            resource.label(),
            value,
            limit
        )));
    }
    Ok(())
}

fn clamp_optional(value: Option<u64>, upper: Option<u64>) -> Option<u64> {
    match (value, upper) {
        (Some(value), Some(upper)) => Some(value.min(upper)),
        (Some(_), None) | (None, _) => None,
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

pub fn section_is_available<T>(section: &ProfileSection<T>) -> bool {
    matches!(section, ProfileSection::Available { .. })
}
