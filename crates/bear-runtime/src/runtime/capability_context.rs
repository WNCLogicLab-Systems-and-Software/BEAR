use std::fmt::Write;

use crate::runtime::error::RuntimeError;
use crate::runtime::hardware_capability::HardwareCapabilityProfile;
use crate::runtime::hardware_capability_runtime::{
    HARDWARE_CAPABILITY_SERVICE_NAME, HardwareCapabilityAccess, HardwareCapabilityRuntimeService,
};
use crate::runtime::manager::RuntimeManager;
use crate::runtime::profile_automation::{ProfileAutomationSettings, ProfileAutonomy};
use crate::runtime::profile_recommendation::PressureSnapshot;
use crate::runtime::profile_runtime::{PROFILE_RUNTIME_SERVICE_NAME, ProfileRuntimeService};
use crate::runtime::resource_budget::{ApprovedResourceBudget, ResourceCapacities};
use crate::runtime::workload_readiness::{WorkloadAssessment, WorkloadAssessments};

pub const MAX_CAPABILITY_CONTEXT_BYTES: usize = 8_192;
const GIB: u64 = 1024 * 1024 * 1024;
const MAX_LIMITS_PER_WORKLOAD: usize = 2;
const MAX_CONTEXT_VALUE_BYTES: usize = 192;

pub fn build_capability_context(runtime: &RuntimeManager) -> Result<Option<String>, RuntimeError> {
    let hardware = match runtime.registry().get(HARDWARE_CAPABILITY_SERVICE_NAME) {
        Some(entry) => entry
            .service
            .as_any()
            .downcast_ref::<HardwareCapabilityRuntimeService>()
            .ok_or_else(|| {
                RuntimeError::InvalidConfiguration(
                    "registered hardware capability service has an unexpected type".to_string(),
                )
            })?,
        None => return Ok(None),
    };
    let profile_service = match runtime.registry().get(PROFILE_RUNTIME_SERVICE_NAME) {
        Some(entry) => entry
            .service
            .as_any()
            .downcast_ref::<ProfileRuntimeService>()
            .ok_or_else(|| {
                RuntimeError::InvalidConfiguration(
                    "registered profile automation service has an unexpected type".to_string(),
                )
            })?,
        None => return Ok(None),
    };

    let capability = match hardware.capability_profile() {
        Ok(value) => value,
        Err(RuntimeError::ResourceUnavailable(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let workloads = hardware.workload_assessments().ok();
    let proposal_pending = hardware.proposal()?.is_some();
    let approved = hardware.approved_budget()?;
    let settings = profile_service.settings()?;

    Ok(Some(render_capability_context(
        &capability,
        workloads.as_ref(),
        proposal_pending,
        approved.as_ref(),
        &settings,
        &PressureSnapshot::default(),
    )))
}

pub fn render_capability_context(
    capability: &HardwareCapabilityProfile,
    workloads: Option<&WorkloadAssessments>,
    proposal_pending: bool,
    approved: Option<&ApprovedResourceBudget>,
    settings: &ProfileAutomationSettings,
    pressure: &PressureSnapshot,
) -> String {
    let mut output = String::new();
    output.push_str("CAPABILITY\n");
    output.push_str("- Per-resource classification (no universal score):\n");
    let _ = writeln!(output, "  - CPU: {}", capability.cpu.tier.label());
    let _ = writeln!(output, "  - Memory: {}", capability.memory.tier.label());
    let _ = writeln!(output, "  - GPU: {}", capability.gpu.tier.label());
    let _ = writeln!(output, "  - Storage: {}", capability.storage.tier.label());
    let _ = writeln!(
        output,
        "  - Network adapter link: {}",
        capability.network.tier.label()
    );

    output.push_str("- Workload readiness:\n");
    if let Some(workloads) = workloads {
        for assessment in [
            &workloads.gaming,
            &workloads.development,
            &workloads.research,
            &workloads.media,
            &workloads.low_power,
        ] {
            render_workload(&mut output, assessment);
        }
    } else {
        output.push_str("  - unavailable\n");
    }

    let _ = writeln!(
        output,
        "- Resource budget proposal pending: {}",
        yes_no(proposal_pending)
    );
    match approved {
        Some(approved) => {
            output.push_str("- Approved machine ceiling:\n");
            render_capacities(&mut output, &approved.approved);
        }
        None => {
            output.push_str("- Approved machine ceiling: none\n");
            output.push_str("- Capability-derived executable authority: zero\n");
        }
    }

    let _ = writeln!(
        output,
        "- Active profile: {}",
        settings.active_profile.label()
    );
    let _ = writeln!(
        output,
        "- Profile autonomy: {}",
        autonomy_label(settings.autonomy)
    );
    let _ = writeln!(
        output,
        "- Profile lock: {}",
        settings
            .profile_lock
            .as_ref()
            .map(|lock| format!(
                "{} until {}",
                lock.profile.label(),
                lock.expires_at_unix_seconds
            ))
            .unwrap_or_else(|| "none".to_string())
    );
    let _ = writeln!(
        output,
        "- Current pressure labels: {}",
        pressure.labels().join(", ")
    );
    output.push_str(
        "- Hardware specifications and runtime authority are deterministic runtime facts.\n",
    );
    output.push_str("- Budget approval, overrides, profile activation, locks, and autonomy changes require exact commands or explicit confirmation.\n");

    truncate_utf8(&output, MAX_CAPABILITY_CONTEXT_BYTES)
}

fn render_workload(output: &mut String, assessment: &WorkloadAssessment) {
    let _ = writeln!(
        output,
        "  - {}: {}",
        assessment.workload.label(),
        assessment.readiness.label()
    );
    for limit in assessment.limits.iter().take(MAX_LIMITS_PER_WORKLOAD) {
        let _ = writeln!(
            output,
            "    - limit: {}",
            truncate_utf8(limit, MAX_CONTEXT_VALUE_BYTES)
        );
    }
    for uncertain in assessment.uncertain.iter().take(MAX_LIMITS_PER_WORKLOAD) {
        let _ = writeln!(
            output,
            "    - uncertain: {}",
            truncate_utf8(uncertain, MAX_CONTEXT_VALUE_BYTES)
        );
    }
}

fn render_capacities(output: &mut String, capacities: &ResourceCapacities) {
    let _ = writeln!(
        output,
        "  - CPU: {}",
        capacities
            .cpu_units
            .map(|value| format!("{value} units"))
            .unwrap_or_else(|| "unavailable".to_string())
    );
    let _ = writeln!(
        output,
        "  - Memory: {}",
        format_optional_bytes(capacities.memory_bytes)
    );
    let _ = writeln!(
        output,
        "  - GPU memory: {}",
        format_optional_bytes(capacities.gpu_memory_bytes)
    );
    let _ = writeln!(
        output,
        "  - Storage working space: {}",
        format_optional_bytes(capacities.storage_bytes)
    );
    let _ = writeln!(
        output,
        "  - Network adapter link: {}",
        capacities
            .network_mbps
            .map(|value| format!("{value} Mbps"))
            .unwrap_or_else(|| "unavailable".to_string())
    );
}

fn format_optional_bytes(value: Option<u64>) -> String {
    value
        .map(|bytes| format!("{:.2} GiB", bytes as f64 / GIB as f64))
        .unwrap_or_else(|| "unavailable".to_string())
}

fn autonomy_label(value: ProfileAutonomy) -> &'static str {
    match value {
        ProfileAutonomy::Manual => "manual",
        ProfileAutonomy::Recommend => "recommend",
        ProfileAutonomy::Automatic => "automatic",
    }
}

const fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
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
