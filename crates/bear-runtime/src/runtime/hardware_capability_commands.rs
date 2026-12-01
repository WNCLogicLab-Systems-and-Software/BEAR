use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::runtime::error::RuntimeError;
use crate::runtime::hardware_capability::{
    CapabilityMeasurement, CapabilityTier, HardwareCapabilityProfile, ResourceCapability,
};
use crate::runtime::hardware_capability_runtime::{
    HARDWARE_CAPABILITY_SERVICE_NAME, HardwareCapabilityAccess, HardwareCapabilityRuntimeService,
};
use crate::runtime::machine_profile_runtime::MachineProfileAccess;
use crate::runtime::manager::RuntimeManager;
use crate::runtime::operating_profile::{
    OperatingProfile, activate_profile, allocation_for, live_allowance,
};
use crate::runtime::profile_automation::ProfileAutonomy;
use crate::runtime::profile_recommendation::PressureSnapshot;
use crate::runtime::profile_runtime::{PROFILE_RUNTIME_SERVICE_NAME, ProfileRuntimeService};
use crate::runtime::resource_budget::{
    ApprovedResourceBudget, BudgetResource, ResourceBudgetProposal, ResourceCapacities,
    physical_capacities,
};
use crate::runtime::resources::ResourceType;
use crate::runtime::workload_readiness::{WorkloadAssessment, WorkloadAssessments};

const MAX_COMMAND_RENDER_BYTES: usize = 16_384;
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

pub trait HardwareCapabilityCommandAccess {
    fn initialize_hardware_capability_authority(&mut self) -> Result<String, RuntimeError>;
    fn capability_status(&self) -> Result<String, RuntimeError>;
    fn capability_show(&self) -> Result<String, RuntimeError>;
    fn capability_workloads(&self) -> Result<String, RuntimeError>;
    fn capability_resources_status(&self) -> Result<String, RuntimeError>;
    fn capability_resource_proposal_show(&self) -> Result<String, RuntimeError>;
    fn capability_resource_override(
        &self,
        resource: BudgetResource,
        value: u64,
    ) -> Result<String, RuntimeError>;
    fn capability_resource_override_clear(
        &self,
        resource: BudgetResource,
    ) -> Result<String, RuntimeError>;
    fn capability_resource_proposal_approve(&mut self) -> Result<String, RuntimeError>;
    fn capability_resource_proposal_reject(&self) -> Result<String, RuntimeError>;
    fn operating_profile_status(&self) -> Result<String, RuntimeError>;
    fn operating_profile_recommendation(&self) -> Result<String, RuntimeError>;
    fn operating_profile_activate(
        &mut self,
        profile: OperatingProfile,
    ) -> Result<String, RuntimeError>;
    fn operating_profile_lock(&self, minutes: u64) -> Result<String, RuntimeError>;
    fn operating_profile_unlock(&self) -> Result<String, RuntimeError>;
    fn operating_profile_set_autonomy(
        &self,
        autonomy: ProfileAutonomy,
    ) -> Result<String, RuntimeError>;
}

impl HardwareCapabilityCommandAccess for RuntimeManager {
    fn initialize_hardware_capability_authority(&mut self) -> Result<String, RuntimeError> {
        let machine = self.machine_profile_active()?.cloned().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "approved machine profile is unavailable for capability derivation".to_string(),
            )
        })?;
        let now = current_epoch();
        capability_service(self)?.derive_from_machine(&machine, now)?;

        let approved = capability_service(self)?.approved_budget()?;
        let settings = profile_service(self)?.settings()?;
        if let Some(approved) = approved {
            apply_profile_authority(
                self,
                settings.active_profile,
                &approved,
                &physical_capacities(&machine),
            )?;
            Ok(format!(
                "Hardware capability authority loaded. Active profile: {}.",
                settings.active_profile.label()
            ))
        } else {
            Ok(
                "Hardware capability derived. No resource budget is approved; executable capability-derived authority remains zero."
                    .to_string(),
            )
        }
    }

    fn capability_status(&self) -> Result<String, RuntimeError> {
        let service = capability_service(self)?;
        let capability = service.capability_profile()?;
        let proposal = service.proposal()?;
        let approved = service.approved_budget()?;
        let available = available_resource_count(&capability);

        let mut output = String::new();
        writeln!(output, "\nHARDWARE CAPABILITY STATUS").ok();
        writeln!(output, "=========================================").ok();
        writeln!(
            output,
            "  Ruleset:             {}",
            capability.cpu.ruleset_version
        )
        .ok();
        writeln!(output, "  Resource evidence:   {available}/5 available").ok();
        writeln!(
            output,
            "  Budget proposal:     {}",
            if proposal.is_some() {
                "pending"
            } else {
                "none"
            }
        )
        .ok();
        writeln!(
            output,
            "  Approved authority:  {}",
            if approved.is_some() {
                "available"
            } else {
                "none"
            }
        )
        .ok();
        if approved.is_none() {
            writeln!(output, "  Executable authority: zero until approval").ok();
        }
        writeln!(output, "=========================================\n").ok();
        Ok(bound(output))
    }

    fn capability_show(&self) -> Result<String, RuntimeError> {
        let profile = capability_service(self)?.capability_profile()?;
        let mut output = String::new();
        writeln!(output, "\nHARDWARE CAPABILITY PROFILE").ok();
        writeln!(output, "=========================================").ok();
        render_resource(&mut output, "CPU", &profile.cpu);
        render_resource(&mut output, "Memory", &profile.memory);
        render_resource(&mut output, "GPU", &profile.gpu);
        render_resource(&mut output, "Storage", &profile.storage);
        render_resource(&mut output, "Network", &profile.network);
        writeln!(output, "=========================================\n").ok();
        Ok(bound(output))
    }

    fn capability_workloads(&self) -> Result<String, RuntimeError> {
        let workloads = capability_service(self)?.workload_assessments()?;
        Ok(render_workloads(&workloads))
    }

    fn capability_resources_status(&self) -> Result<String, RuntimeError> {
        let approved = capability_service(self)?.approved_budget()?;
        let proposal = capability_service(self)?.proposal()?;
        let mut output = String::new();
        writeln!(output, "\nRESOURCE AUTHORITY STATUS").ok();
        writeln!(output, "=========================================").ok();
        writeln!(
            output,
            "  Approved budget: {}",
            if approved.is_some() { "yes" } else { "no" }
        )
        .ok();
        writeln!(
            output,
            "  Pending proposal: {}",
            if proposal.is_some() { "yes" } else { "no" }
        )
        .ok();
        writeln!(output, "\nRuntime capacities:").ok();
        for resource in [
            ResourceType::CPU,
            ResourceType::Memory,
            ResourceType::GPU,
            ResourceType::Storage,
            ResourceType::Network,
            ResourceType::ModelMemory,
        ] {
            let state = self.resource_manager().get_state(resource).ok_or_else(|| {
                RuntimeError::ResourceUnavailable(format!(
                    "runtime resource {resource} is not registered"
                ))
            })?;
            writeln!(
                output,
                "  - {resource}: total={}, allocated={}, available={}{}",
                state.total_capacity(),
                state.allocated_amount(),
                state.available_amount(),
                if state.is_constrained() {
                    " (constrained)"
                } else {
                    ""
                }
            )
            .ok();
        }
        if let Some(approved) = approved {
            writeln!(output, "\nApproved machine ceiling:").ok();
            render_capacities(&mut output, &approved.approved);
        }
        writeln!(output, "=========================================\n").ok();
        Ok(bound(output))
    }

    fn capability_resource_proposal_show(&self) -> Result<String, RuntimeError> {
        let proposal = capability_service(self)?.proposal()?.ok_or_else(|| {
            RuntimeError::ResourceUnavailable("no resource budget proposal is pending".to_string())
        })?;
        Ok(render_proposal(&proposal))
    }

    fn capability_resource_override(
        &self,
        resource: BudgetResource,
        value: u64,
    ) -> Result<String, RuntimeError> {
        capability_service(self)?.set_override(resource, value)?;
        Ok(format!(
            "Pending {} override set to {}. It does not become executable authority until resources.proposal.approve.",
            resource.label(),
            format_resource_value(resource, value)
        ))
    }

    fn capability_resource_override_clear(
        &self,
        resource: BudgetResource,
    ) -> Result<String, RuntimeError> {
        if capability_service(self)?.clear_override(resource)? {
            Ok(format!(
                "Pending {} override cleared. The deterministic recommendation is restored in the pending proposal.",
                resource.label()
            ))
        } else {
            Ok(format!("No pending {} override was set.", resource.label()))
        }
    }

    fn capability_resource_proposal_approve(&mut self) -> Result<String, RuntimeError> {
        let approved = capability_service(self)?.approve_proposal(
            current_epoch(),
            "approved through exact resources.proposal.approve command",
        )?;
        let machine = self.machine_profile_active()?.cloned().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "approved machine profile is unavailable during budget activation".to_string(),
            )
        })?;
        let profile = profile_service(self)?.settings()?.active_profile;
        apply_profile_authority(self, profile, &approved, &physical_capacities(&machine))?;
        Ok(format!(
            "Resource budget approved. {} profile authority is now active beneath the approved machine ceiling.",
            profile.label()
        ))
    }

    fn capability_resource_proposal_reject(&self) -> Result<String, RuntimeError> {
        if capability_service(self)?.reject_proposal("exact_command_rejection")? {
            Ok(
                "Pending resource budget proposal rejected. The previous approved authority remains unchanged."
                    .to_string(),
            )
        } else {
            Ok("No resource budget proposal is pending.".to_string())
        }
    }

    fn operating_profile_status(&self) -> Result<String, RuntimeError> {
        let service = profile_service(self)?;
        let settings = service.settings()?;
        let mut output = String::new();
        writeln!(output, "\nOPERATING PROFILE STATUS").ok();
        writeln!(output, "=========================================").ok();
        writeln!(
            output,
            "  Active profile: {}",
            settings.active_profile.label()
        )
        .ok();
        writeln!(
            output,
            "  Autonomy:       {}",
            autonomy_label(settings.autonomy)
        )
        .ok();
        match settings.profile_lock {
            Some(lock) => writeln!(
                output,
                "  Lock:           {} until {}",
                lock.profile.label(),
                lock.expires_at_unix_seconds
            )
            .ok(),
            None => writeln!(output, "  Lock:           none").ok(),
        };
        match settings.manual_pause_until_unix_seconds {
            Some(until) => writeln!(output, "  Manual pause:   until {until}").ok(),
            None => writeln!(output, "  Manual pause:   none").ok(),
        };
        match settings.cooldown_until_unix_seconds {
            Some(until) => writeln!(output, "  Cooldown:       until {until}").ok(),
            None => writeln!(output, "  Cooldown:       none").ok(),
        };
        if let Some(warning) = service.load_warning()? {
            writeln!(output, "  Warning:        {warning}").ok();
        }
        writeln!(output, "=========================================\n").ok();
        Ok(bound(output))
    }

    fn operating_profile_recommendation(&self) -> Result<String, RuntimeError> {
        if let Some(recommendation) = profile_service(self)?.last_recommendation()? {
            let reasons = if recommendation.reason_codes.is_empty() {
                "none".to_string()
            } else {
                recommendation.reason_codes.join(", ")
            };
            Ok(format!(
                "Recommended profile: {}\nReasons: {reasons}\n{}",
                recommendation.profile.label(),
                recommendation.explanation
            ))
        } else {
            Ok(
                "No profile recommendation is currently available. A recommendation requires privacy-safe application, power, or pressure evidence."
                    .to_string(),
            )
        }
    }

    fn operating_profile_activate(
        &mut self,
        profile: OperatingProfile,
    ) -> Result<String, RuntimeError> {
        let approved = capability_service(self)?
            .approved_budget()?
            .ok_or_else(|| {
                RuntimeError::ResourceUnavailable(
                    "a resource budget must be approved before profile activation".to_string(),
                )
            })?;
        let machine = self.machine_profile_active()?.cloned().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "approved machine profile is unavailable during profile activation".to_string(),
            )
        })?;
        apply_profile_authority(self, profile, &approved, &physical_capacities(&machine))?;
        if let Err(error) =
            profile_service(self)?.record_manual_activation(profile, current_epoch())
        {
            return Err(RuntimeError::IOError(format!(
                "profile capacity activated, but automation-state persistence failed: {error}"
            )));
        }
        Ok(format!(
            "{} profile activated. Manual override pause is active for 30 minutes.",
            profile.label()
        ))
    }

    fn operating_profile_lock(&self, minutes: u64) -> Result<String, RuntimeError> {
        let active = profile_service(self)?.settings()?.active_profile;
        profile_service(self)?.lock_profile(active, minutes, current_epoch())?;
        Ok(format!(
            "{} profile locked for {minutes} minutes.",
            active.label()
        ))
    }

    fn operating_profile_unlock(&self) -> Result<String, RuntimeError> {
        if profile_service(self)?.unlock_profile()? {
            Ok("Operating profile lock cleared.".to_string())
        } else {
            Ok("No operating profile lock was active.".to_string())
        }
    }

    fn operating_profile_set_autonomy(
        &self,
        autonomy: ProfileAutonomy,
    ) -> Result<String, RuntimeError> {
        profile_service(self)?.set_autonomy(autonomy)?;
        Ok(format!(
            "Profile autonomy set to {}.",
            autonomy_label(autonomy)
        ))
    }
}

fn capability_service(
    runtime: &RuntimeManager,
) -> Result<&HardwareCapabilityRuntimeService, RuntimeError> {
    runtime
        .registry()
        .get(HARDWARE_CAPABILITY_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "hardware capability service is not registered".to_string(),
            )
        })?
        .service
        .as_any()
        .downcast_ref::<HardwareCapabilityRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "registered hardware capability service has an unexpected type".to_string(),
            )
        })
}

fn profile_service(runtime: &RuntimeManager) -> Result<&ProfileRuntimeService, RuntimeError> {
    runtime
        .registry()
        .get(PROFILE_RUNTIME_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "profile automation service is not registered".to_string(),
            )
        })?
        .service
        .as_any()
        .downcast_ref::<ProfileRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "registered profile automation service has an unexpected type".to_string(),
            )
        })
}

fn apply_profile_authority(
    runtime: &mut RuntimeManager,
    profile: OperatingProfile,
    approved: &ApprovedResourceBudget,
    physical: &ResourceCapacities,
) -> Result<(), RuntimeError> {
    let allocation = allocation_for(profile, approved);
    let allowance = live_allowance(&allocation, &PressureSnapshot::default(), physical);
    activate_profile(runtime.resource_manager_mut(), &allowance)
}

fn render_resource(output: &mut String, label: &str, resource: &ResourceCapability) {
    writeln!(output, "\n{label}: {}", resource.tier.label()).ok();
    writeln!(output, "  {}", resource.explanation).ok();
    for measurement in &resource.proven {
        match measurement {
            CapabilityMeasurement::Count { label, value } => {
                writeln!(output, "  - {label}: {value}").ok();
            }
            CapabilityMeasurement::Bytes { label, value } => {
                writeln!(output, "  - {label}: {}", format_bytes(*value)).ok();
            }
            CapabilityMeasurement::MegabitsPerSecond { label, value } => {
                writeln!(output, "  - {label}: {value} Mbps").ok();
            }
            CapabilityMeasurement::Text { label, value } => {
                writeln!(output, "  - {label}: {value}").ok();
            }
        }
    }
    for missing in &resource.missing {
        writeln!(output, "  - Unknown: {missing}").ok();
    }
}

fn render_workloads(workloads: &WorkloadAssessments) -> String {
    let mut output = String::new();
    writeln!(output, "\nWORKLOAD READINESS").ok();
    writeln!(output, "=========================================").ok();
    for workload in [
        &workloads.gaming,
        &workloads.development,
        &workloads.research,
        &workloads.media,
        &workloads.low_power,
    ] {
        render_workload(&mut output, workload);
    }
    writeln!(output, "=========================================\n").ok();
    bound(output)
}

fn render_workload(output: &mut String, workload: &WorkloadAssessment) {
    writeln!(
        output,
        "\n{}: {}",
        workload.workload.label(),
        workload.readiness.label()
    )
    .ok();
    writeln!(output, "  {}", workload.explanation).ok();
    for support in &workload.supports {
        writeln!(output, "  + {support}").ok();
    }
    for limit in &workload.limits {
        writeln!(output, "  - {limit}").ok();
    }
    for uncertain in &workload.uncertain {
        writeln!(output, "  ? {uncertain}").ok();
    }
}

fn render_proposal(proposal: &ResourceBudgetProposal) -> String {
    let mut output = String::new();
    writeln!(output, "\nPENDING RESOURCE BUDGET PROPOSAL").ok();
    writeln!(output, "=========================================").ok();
    writeln!(output, "\nPhysical capacity:").ok();
    render_capacities(&mut output, &proposal.physical);
    writeln!(output, "\nDeterministic recommendation:").ok();
    render_capacities(&mut output, &proposal.recommended);
    if !proposal.overrides.is_empty() {
        writeln!(output, "\nPending overrides:").ok();
        for (resource, value) in &proposal.overrides {
            writeln!(
                output,
                "  - {}: {}",
                resource.label(),
                format_resource_value(*resource, *value)
            )
            .ok();
        }
    }
    writeln!(output, "\nEffective values awaiting approval:").ok();
    render_capacities(&mut output, &proposal.effective_values());
    writeln!(
        output,
        "\nThis proposal is not executable authority until resources.proposal.approve."
    )
    .ok();
    writeln!(output, "=========================================\n").ok();
    bound(output)
}

fn render_capacities(output: &mut String, capacities: &ResourceCapacities) {
    writeln!(
        output,
        "  - CPU: {}",
        optional_value(capacities.cpu_units, |value| format!("{value} units"))
    )
    .ok();
    writeln!(
        output,
        "  - Memory: {}",
        optional_value(capacities.memory_bytes, format_bytes)
    )
    .ok();
    writeln!(
        output,
        "  - GPU memory: {}",
        optional_value(capacities.gpu_memory_bytes, format_bytes)
    )
    .ok();
    writeln!(
        output,
        "  - Storage working-space ceiling: {}",
        optional_value(capacities.storage_bytes, format_bytes)
    )
    .ok();
    writeln!(
        output,
        "  - Network adapter link: {}",
        optional_value(capacities.network_mbps, |value| format!("{value} Mbps"))
    )
    .ok();
}

fn optional_value<T>(value: Option<u64>, formatter: T) -> String
where
    T: FnOnce(u64) -> String,
{
    value
        .map(formatter)
        .unwrap_or_else(|| "unavailable".to_string())
}

fn format_resource_value(resource: BudgetResource, value: u64) -> String {
    match resource {
        BudgetResource::Cpu => format!("{value} units"),
        BudgetResource::Memory | BudgetResource::Gpu | BudgetResource::Storage => {
            format_bytes(value)
        }
        BudgetResource::Network => format!("{value} Mbps"),
    }
}

fn format_bytes(value: u64) -> String {
    if value >= GIB {
        format!("{:.2} GiB", value as f64 / GIB as f64)
    } else if value >= MIB {
        format!("{:.2} MiB", value as f64 / MIB as f64)
    } else {
        format!("{value} bytes")
    }
}

fn available_resource_count(profile: &HardwareCapabilityProfile) -> usize {
    [
        profile.cpu.tier,
        profile.memory.tier,
        profile.gpu.tier,
        profile.storage.tier,
        profile.network.tier,
    ]
    .into_iter()
    .filter(|tier| *tier != CapabilityTier::Unavailable)
    .count()
}

fn autonomy_label(value: ProfileAutonomy) -> &'static str {
    match value {
        ProfileAutonomy::Manual => "manual",
        ProfileAutonomy::Recommend => "recommend",
        ProfileAutonomy::Automatic => "automatic",
    }
}

fn bound(value: String) -> String {
    if value.len() <= MAX_COMMAND_RENDER_BYTES {
        return value;
    }
    let mut end = MAX_COMMAND_RENDER_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn current_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
