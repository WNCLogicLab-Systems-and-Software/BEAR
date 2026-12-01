use std::fmt::Write;

use crate::ai::service::ConversationStatus;
use crate::runtime::health::HealthStatus;
use crate::runtime::machine_profile::MachineProfile;
use crate::runtime::project_memory::{ProjectMemoryContext, ProjectMemoryEntry};
use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
use crate::runtime::software_inventory::{
    PackageManagerKind, SoftwareInventory, SoftwareSection, SoftwareToolId,
};
use crate::runtime::state::RecoveryMode;
use crate::runtime::statememory_ai_context::{
    MAX_STATEMEMORY_CONTEXT_BYTES, StateMemoryContextSnapshot,
};
use crate::runtime::statememory_service::{EvidenceFreshness, StateMemoryConnectionStatus};
use crate::runtime::workspace_context::WorkspaceContextState;

pub const MAX_RUNTIME_CONTEXT_BYTES: usize = 4_096;
const MAX_EVENT_BYTES: usize = 384;
const MAX_WARNING_BYTES: usize = 240;
const MAX_WORKSPACE_DISPLAY_BYTES: usize = 512;
const MAX_PROJECT_DISPLAY_BYTES: usize = 512;
const MAX_MEMORY_ENTRY_BYTES: usize = 600;
const MAX_MACHINE_VALUE_BYTES: usize = 160;
const MAX_MACHINE_GPUS: usize = 4;
const MAX_SOFTWARE_VALUE_BYTES: usize = 96;
const MAX_SOFTWARE_PROTON_LABELS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineContextSnapshot {
    pub profile_age_seconds: u64,
    pub os_name: Option<String>,
    pub os_version: Option<String>,
    pub kernel_release: Option<String>,
    pub architecture: Option<String>,
    pub cpu_model: Option<String>,
    pub logical_processors: Option<u32>,
    pub memory_total_bytes: Option<u64>,
    pub gpu_names: Vec<String>,
    pub storage_device_count: Option<usize>,
    pub storage_total_bytes: Option<u64>,
    pub battery_count: Option<usize>,
    pub connected_display_count: Option<usize>,
    pub pending_change: bool,
}

impl MachineContextSnapshot {
    pub fn from_profile(
        profile: &MachineProfile,
        now_unix_seconds: u64,
        pending_change: bool,
    ) -> Self {
        let platform = profile.platform.value();
        let cpu = profile.cpu.value();
        let memory = profile.memory.value();
        let gpus = profile.gpus.value();
        let storage = profile.storage.value();
        let batteries = profile.batteries.value();
        let displays = profile.displays.value();

        Self {
            profile_age_seconds: now_unix_seconds.saturating_sub(profile.captured_at_unix_seconds),
            os_name: platform.map(|value| value.os_name.clone()),
            os_version: platform.and_then(|value| value.os_version.clone()),
            kernel_release: platform.map(|value| value.kernel_release.clone()),
            architecture: platform.map(|value| value.architecture.clone()),
            cpu_model: cpu.map(|value| value.model.clone()),
            logical_processors: cpu.map(|value| value.logical_processors),
            memory_total_bytes: memory.map(|value| value.total_bytes),
            gpu_names: gpus
                .into_iter()
                .flatten()
                .take(MAX_MACHINE_GPUS)
                .map(|value| truncate_utf8(&value.name, MAX_MACHINE_VALUE_BYTES))
                .collect(),
            storage_device_count: storage.map(Vec::len),
            storage_total_bytes: storage.map(|values| {
                values
                    .iter()
                    .fold(0_u64, |total, value| total.saturating_add(value.size_bytes))
            }),
            battery_count: batteries.map(Vec::len),
            connected_display_count: displays
                .map(|values| values.iter().filter(|value| value.connected).count()),
            pending_change,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftwareContextSectionStatus {
    Available,
    Unavailable,
    Failed,
}

impl SoftwareContextSectionStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Unavailable => "unavailable",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareManagerContext {
    pub kind: PackageManagerKind,
    pub installed_count: u32,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareToolContext {
    pub id: SoftwareToolId,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftwareContextSnapshot {
    pub inventory_age_seconds: u64,
    pub package_manager_status: SoftwareContextSectionStatus,
    pub managers: Vec<SoftwareManagerContext>,
    pub tool_status: SoftwareContextSectionStatus,
    pub tool_versions: Vec<SoftwareToolContext>,
    pub proton_status: SoftwareContextSectionStatus,
    pub proton_labels: Vec<String>,
    pub warning: bool,
}

impl SoftwareContextSnapshot {
    pub fn from_inventory(
        inventory: &SoftwareInventory,
        now_unix_seconds: u64,
        warning: bool,
    ) -> Self {
        let package_manager_status = software_section_status(&inventory.package_managers);
        let mut managers = inventory
            .package_managers
            .value()
            .into_iter()
            .flatten()
            .map(|manager| SoftwareManagerContext {
                kind: manager.kind,
                installed_count: manager.installed_count,
                truncated: manager.truncated,
            })
            .collect::<Vec<_>>();
        managers.sort_by_key(|manager| manager.kind);
        managers.dedup_by_key(|manager| manager.kind);

        let tool_status = software_section_status(&inventory.tools);
        let mut tool_versions = inventory
            .tools
            .value()
            .into_iter()
            .flatten()
            .filter(|tool| tool.available)
            .filter_map(|tool| {
                safe_software_value(tool.version.as_deref()).map(|version| SoftwareToolContext {
                    id: tool.id,
                    version,
                })
            })
            .collect::<Vec<_>>();
        tool_versions.sort_by_key(|tool| tool.id);
        tool_versions.dedup_by_key(|tool| tool.id);

        let proton_status = software_section_status(&inventory.proton);
        let mut proton_labels = inventory
            .proton
            .value()
            .into_iter()
            .flatten()
            .filter_map(|installation| safe_software_value(Some(installation.label.as_str())))
            .collect::<Vec<_>>();
        proton_labels.sort();
        proton_labels.dedup();
        proton_labels.truncate(MAX_SOFTWARE_PROTON_LABELS);

        Self {
            inventory_age_seconds: now_unix_seconds
                .saturating_sub(inventory.captured_at_unix_seconds),
            package_manager_status,
            managers,
            tool_status,
            tool_versions,
            proton_status,
            proton_labels,
            warning,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeContextSnapshot {
    pub model: String,
    pub workspace: WorkspaceContextState,
    pub project_memory: Option<ProjectMemoryContext>,
    pub machine: Option<MachineContextSnapshot>,
    pub software: Option<SoftwareContextSnapshot>,
    pub statememory: Option<StateMemoryContextSnapshot>,
    pub system_health: HealthStatus,
    pub recovery_mode: RecoveryMode,
    pub active_tasks: usize,
    pub queued_tasks: usize,
    pub resource_warnings: Vec<String>,
    pub recent_events: Vec<String>,
    pub conversation: ConversationStatus,
    pub approval_pending: bool,
}

pub struct RuntimeContextBuilder;

impl RuntimeContextBuilder {
    pub fn build(snapshot: &RuntimeContextSnapshot) -> String {
        let mut warnings = snapshot
            .resource_warnings
            .iter()
            .map(|warning| truncate_utf8(warning, MAX_WARNING_BYTES))
            .collect::<Vec<_>>();
        let mut events = snapshot
            .recent_events
            .iter()
            .take(6)
            .map(|event| truncate_utf8(event, MAX_EVENT_BYTES))
            .collect::<Vec<_>>();
        let mut memory_entries = snapshot
            .project_memory
            .as_ref()
            .map(|memory| memory.entries.clone())
            .unwrap_or_default();

        loop {
            let rendered = render(snapshot, &warnings, &events, &memory_entries, false);
            if rendered.len() <= MAX_RUNTIME_CONTEXT_BYTES {
                return rendered;
            }

            if events.pop().is_some() {
                continue;
            }
            if warnings.pop().is_some() {
                continue;
            }
            if memory_entries.pop().is_some() {
                continue;
            }

            let compact = render(snapshot, &warnings, &events, &memory_entries, true);
            debug_assert!(compact.len() <= MAX_RUNTIME_CONTEXT_BYTES);
            return truncate_utf8(&compact, MAX_RUNTIME_CONTEXT_BYTES);
        }
    }
}

fn render(
    snapshot: &RuntimeContextSnapshot,
    warnings: &[String],
    events: &[String],
    memory_entries: &[ProjectMemoryEntry],
    compact: bool,
) -> String {
    let workspace_limit = if compact {
        192
    } else {
        MAX_WORKSPACE_DISPLAY_BYTES
    };
    let project = snapshot
        .workspace
        .active_project
        .as_deref()
        .map(|value| truncate_utf8(value, workspace_limit))
        .unwrap_or_else(|| "not set".to_string());
    let task = snapshot
        .workspace
        .current_task
        .as_deref()
        .map(|value| truncate_utf8(value, workspace_limit))
        .unwrap_or_else(|| "not set".to_string());

    let mut output = String::new();
    output.push_str("IDENTITY\n");
    output.push_str("- System: B.E.A.R. / WorkbenchOS\n");
    output.push_str("- Purpose: Bounded Execution & Authorization Runtime\n");
    let _ = writeln!(output, "- Version: {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(
        output,
        "- Active model: {}",
        truncate_utf8(&snapshot.model, 160)
    );

    output.push_str("\nWORKSPACE\n");
    let _ = writeln!(output, "- Active project: {project}");
    let _ = writeln!(output, "- Current task: {task}");
    output.push_str("- Workspace values are authoritative; do not claim they changed unless WorkbenchOS confirms an accepted update.\n");

    render_project_memory(
        &mut output,
        snapshot.project_memory.as_ref(),
        memory_entries,
        compact,
    );
    render_machine(&mut output, snapshot.machine.as_ref(), compact);
    render_software(&mut output, snapshot.software.as_ref(), compact);
    render_statememory(&mut output, snapshot.statememory.as_ref(), compact);

    output.push_str("\nRUNTIME\n");
    let _ = writeln!(output, "- Overall health: {}", snapshot.system_health);
    let _ = writeln!(output, "- Recovery mode: {}", snapshot.recovery_mode);
    if !compact {
        let _ = writeln!(output, "- Active tasks: {}", snapshot.active_tasks);
        let _ = writeln!(output, "- Queued tasks: {}", snapshot.queued_tasks);
    }
    if warnings.is_empty() {
        output.push_str("- Resource pressure warnings: none\n");
    } else {
        output.push_str("- Resource pressure warnings:\n");
        for warning in warnings {
            let _ = writeln!(output, "  - {warning}");
        }
    }

    output.push_str("\nRECENT EVENTS\n");
    if events.is_empty() {
        output.push_str("- none\n");
    } else {
        for event in events {
            let _ = writeln!(output, "- {event}");
        }
    }

    output.push_str("\nCAPABILITIES\n");
    output.push_str("- Approved read-only runtime queries:\n");
    for query in ReadOnlyRuntimeQuery::ALL {
        let _ = writeln!(output, "  - {}", query.command());
    }
    output.push_str("  - machine.status\n");
    output.push_str("  - hardware.show\n");
    output.push_str("  - hardware.change.show\n");
    output.push_str("  - software.status\n");
    output.push_str("  - software.show\n");
    output.push_str("  - models.list\n");
    output.push_str("  - statememory status\n");
    output.push_str("  - statememory show\n");
    output.push_str("- model output cannot invoke a shell\n");
    output.push_str("- model output cannot write files\n");
    output.push_str("- model output cannot install packages\n");
    output
        .push_str("- model output cannot execute arbitrary commands or python scripts directly\n");
    output.push_str("- background tasks require operator proposal via 'worker.propose <task>'\n");
    output
        .push_str("- hardware refresh and hardware-change decisions require exact user commands\n");
    output.push_str("- software refresh requires an exact user command\n");
    output.push_str("- project/task suggestions require explicit confirmation\n");
    output.push_str("- project memory changes require explicit confirmation\n");

    output.push_str("\nCONVERSATION\n");
    let _ = writeln!(
        output,
        "- Session ID: {}",
        truncate_utf8(&snapshot.conversation.session_id, 160)
    );
    if compact {
        let total = snapshot.conversation.user_turns + snapshot.conversation.assistant_turns;
        let _ = writeln!(output, "- Completed turns: {total}");
    } else {
        let _ = writeln!(
            output,
            "- Completed user turns: {}",
            snapshot.conversation.user_turns
        );
        let _ = writeln!(
            output,
            "- Completed assistant turns: {}",
            snapshot.conversation.assistant_turns
        );
    }
    let _ = writeln!(
        output,
        "- Approval pending: {}",
        if snapshot.approval_pending {
            "yes"
        } else {
            "no"
        }
    );
    output.push_str("- Conversation history is memory only.\n");

    output
}

fn render_project_memory(
    output: &mut String,
    memory: Option<&ProjectMemoryContext>,
    entries: &[ProjectMemoryEntry],
    compact: bool,
) {
    output.push_str("\nPROJECT MEMORY\n");
    let Some(memory) = memory else {
        output.push_str("- Project: not approved\n");
        output.push_str("- Durable memory: unavailable until project identity approval\n");
        return;
    };

    let project_limit = if compact {
        192
    } else {
        MAX_PROJECT_DISPLAY_BYTES
    };
    let entry_limit = if compact { 180 } else { MAX_MEMORY_ENTRY_BYTES };
    let _ = writeln!(
        output,
        "- Project: {} [{}]",
        truncate_utf8(&memory.project_name, 160),
        truncate_utf8(&memory.project_id, 96)
    );
    let _ = writeln!(
        output,
        "- Root: {}",
        truncate_utf8(&memory.root_path, project_limit)
    );
    let _ = writeln!(output, "- Selected active memories: {}", entries.len());
    if entries.is_empty() {
        output.push_str("- Active memories: none\n");
        return;
    }

    for entry in entries {
        let _ = writeln!(
            output,
            "- [{}] {}: {}",
            entry.kind.label(),
            truncate_utf8(&entry.id, 96),
            truncate_utf8(&entry.content, entry_limit)
        );
    }
}

fn render_machine(output: &mut String, machine: Option<&MachineContextSnapshot>, compact: bool) {
    output.push_str("\nMACHINE\n");
    let Some(machine) = machine else {
        output.push_str("- Profile: unavailable\n");
        return;
    };

    let value_limit = if compact { 80 } else { MAX_MACHINE_VALUE_BYTES };
    let _ = writeln!(
        output,
        "- Profile age: {} seconds",
        machine.profile_age_seconds
    );
    match (machine.os_name.as_deref(), machine.os_version.as_deref()) {
        (Some(name), Some(version)) => {
            let _ = writeln!(
                output,
                "- OS: {} {}",
                truncate_utf8(name, value_limit),
                truncate_utf8(version, 48)
            );
        }
        (Some(name), None) => {
            let _ = writeln!(output, "- OS: {}", truncate_utf8(name, value_limit));
        }
        (None, _) => output.push_str("- OS: unavailable\n"),
    }
    if let Some(kernel) = machine.kernel_release.as_deref() {
        let _ = writeln!(output, "- Kernel: {}", truncate_utf8(kernel, value_limit));
    }
    if let Some(architecture) = machine.architecture.as_deref() {
        let _ = writeln!(
            output,
            "- Architecture: {}",
            truncate_utf8(architecture, 48)
        );
    }
    match (machine.cpu_model.as_deref(), machine.logical_processors) {
        (Some(model), Some(logical)) => {
            let _ = writeln!(
                output,
                "- CPU: {} ({logical} logical processors)",
                truncate_utf8(model, value_limit)
            );
        }
        (Some(model), None) => {
            let _ = writeln!(output, "- CPU: {}", truncate_utf8(model, value_limit));
        }
        (None, _) => output.push_str("- CPU: unavailable\n"),
    }
    if let Some(bytes) = machine.memory_total_bytes {
        let _ = writeln!(output, "- Memory total: {bytes} bytes");
    }
    if machine.gpu_names.is_empty() {
        output.push_str("- GPUs: unavailable\n");
    } else {
        let gpus = machine
            .gpu_names
            .iter()
            .take(if compact { 2 } else { MAX_MACHINE_GPUS })
            .map(|name| truncate_utf8(name, value_limit))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(output, "- GPUs: {gpus}");
    }
    if let (Some(count), Some(bytes)) = (machine.storage_device_count, machine.storage_total_bytes)
    {
        let _ = writeln!(output, "- Storage: {count} devices, {bytes} bytes total");
    }
    if !compact {
        if let Some(count) = machine.battery_count {
            let _ = writeln!(output, "- Batteries: {count}");
        }
        if let Some(count) = machine.connected_display_count {
            let _ = writeln!(output, "- Connected displays: {count}");
        }
    }
    let _ = writeln!(
        output,
        "- Hardware change pending: {}",
        if machine.pending_change { "yes" } else { "no" }
    );
}

fn render_software(output: &mut String, software: Option<&SoftwareContextSnapshot>, compact: bool) {
    output.push_str("\nSOFTWARE\n");
    let Some(software) = software else {
        output.push_str("- Inventory: unavailable\n");
        return;
    };

    let _ = writeln!(
        output,
        "- Inventory age: {} seconds",
        software.inventory_age_seconds
    );
    let _ = writeln!(
        output,
        "- Package managers: {}",
        software.package_manager_status.label()
    );
    for manager in &software.managers {
        let _ = writeln!(
            output,
            "  - {}: {} installed, truncated: {}",
            package_manager_label(manager.kind),
            manager.installed_count,
            if manager.truncated { "yes" } else { "no" }
        );
    }

    let _ = writeln!(
        output,
        "- Fixed tool versions: {}",
        software.tool_status.label()
    );
    let tool_limit = if compact {
        6
    } else {
        software.tool_versions.len()
    };
    for tool in software.tool_versions.iter().take(tool_limit) {
        let _ = writeln!(
            output,
            "  - {}: {}",
            software_tool_label(tool.id),
            truncate_utf8(&tool.version, MAX_SOFTWARE_VALUE_BYTES)
        );
    }

    let _ = writeln!(output, "- Proton: {}", software.proton_status.label());
    let proton_limit = if compact {
        2
    } else {
        MAX_SOFTWARE_PROTON_LABELS
    };
    for label in software.proton_labels.iter().take(proton_limit) {
        let _ = writeln!(
            output,
            "  - {}",
            truncate_utf8(label, MAX_SOFTWARE_VALUE_BYTES)
        );
    }
    let _ = writeln!(
        output,
        "- Inventory warning: {}",
        if software.warning { "yes" } else { "no" }
    );
}

fn render_statememory(
    output: &mut String,
    statememory: Option<&StateMemoryContextSnapshot>,
    compact: bool,
) {
    let mut section = String::from("\nSTATEMEMORY EVIDENCE\n");

    let Some(statememory) = statememory else {
        section.push_str("- Connection: unavailable\n");
        section.push_str("- Evidence mode: unavailable\n");
        section.push_str(
            "- StateMemory is observational/history evidence; BEAR native state remains operational authority\n",
        );
        output.push_str(&section);
        return;
    };

    let connection = match statememory.connection {
        StateMemoryConnectionStatus::NeverConnected => "never-connected",
        StateMemoryConnectionStatus::Connected => "connected",
        StateMemoryConnectionStatus::Disconnected => "disconnected",
        StateMemoryConnectionStatus::Incompatible => "incompatible",
    };

    let mode = match statememory.connection {
        StateMemoryConnectionStatus::Connected => "observational",
        StateMemoryConnectionStatus::Disconnected => "cached/historical only",
        StateMemoryConnectionStatus::NeverConnected | StateMemoryConnectionStatus::Incompatible => {
            "unavailable"
        }
    };

    let _ = writeln!(section, "- Connection: {connection}");
    let _ = writeln!(section, "- Evidence mode: {mode}");
    let _ = writeln!(section, "- Revision: {}", statememory.revision);
    let _ = writeln!(section, "- Conflicts: {}", statememory.conflicts);
    section.push_str(
        "- StateMemory is observational/history evidence; BEAR native state remains operational authority\n",
    );

    if matches!(
        statememory.connection,
        StateMemoryConnectionStatus::NeverConnected | StateMemoryConnectionStatus::Incompatible
    ) {
        output.push_str(&truncate_utf8(&section, MAX_STATEMEMORY_CONTEXT_BYTES));
        return;
    }

    if statememory.freshness.is_empty() {
        section.push_str("- Freshness: unavailable\n");
    } else {
        section.push_str("- Freshness:\n");
        for (collector, freshness) in statememory.freshness.iter().take(6) {
            let label = match freshness {
                EvidenceFreshness::Current => "current",
                EvidenceFreshness::Stale => "stale",
                EvidenceFreshness::Disconnected => "disconnected",
                EvidenceFreshness::Unavailable => "unavailable",
                EvidenceFreshness::Incompatible => "incompatible",
                EvidenceFreshness::Unknown => "unknown",
                EvidenceFreshness::Invalid => "invalid",
            };

            let _ = writeln!(section, "  - {}: {label}", truncate_utf8(collector, 64));
        }
    }

    if let Some(project) = &statememory.project {
        let _ = writeln!(section, "- Project: {}", truncate_utf8(&project.name, 120));

        if let Some(root) = project.approved_root.as_deref() {
            let _ = writeln!(section, "- Approved root: {}", truncate_utf8(root, 180));
        }

        if let Some(branch) = project.branch.as_deref() {
            let _ = writeln!(section, "- Git branch: {}", truncate_utf8(branch, 180));
        }

        if let Some(head) = project.head.as_deref() {
            let _ = writeln!(section, "- Git head: {}", truncate_utf8(head, 96));
        }

        if let Some(dirty) = project.dirty {
            let _ = writeln!(section, "- Git dirty: {}", if dirty { "yes" } else { "no" });
        }
    }

    // Lower-priority detail disappears first in compact mode.
    if !compact {
        for runtime in statememory.runtimes.iter().take(3) {
            let _ = writeln!(
                section,
                "- Runtime: {} version={} manager={}",
                truncate_utf8(&runtime.name, 80),
                runtime
                    .version
                    .as_deref()
                    .map(|value| truncate_utf8(value, 80))
                    .unwrap_or_else(|| "unknown".to_string()),
                runtime
                    .manager
                    .as_deref()
                    .map(|value| truncate_utf8(value, 80))
                    .unwrap_or_else(|| "unknown".to_string()),
            );
        }

        for environment in statememory.environments.iter().take(2) {
            let _ = writeln!(
                section,
                "- Environment: {} size={} requirements={}",
                truncate_utf8(&environment.descriptor, 96),
                environment.size,
                environment.requirement_count,
            );
        }

        for event in statememory.recent_events.iter().take(2) {
            let _ = writeln!(
                section,
                "- Evidence event: {} subject={} revision={}",
                truncate_utf8(&event.event_type, 120),
                truncate_utf8(&event.subject, 120),
                event.revision,
            );
        }
    }

    output.push_str(&truncate_utf8(&section, MAX_STATEMEMORY_CONTEXT_BYTES));
}

fn software_section_status<T>(section: &SoftwareSection<T>) -> SoftwareContextSectionStatus {
    match section {
        SoftwareSection::Available { .. } => SoftwareContextSectionStatus::Available,
        SoftwareSection::Unavailable { .. } => SoftwareContextSectionStatus::Unavailable,
        SoftwareSection::Failed { .. } => SoftwareContextSectionStatus::Failed,
    }
}

fn safe_software_value(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    if value.is_empty()
        || value
            .chars()
            .any(|character| character.is_control() || matches!(character, '/' | '\\' | '='))
    {
        return None;
    }
    Some(truncate_utf8(value, MAX_SOFTWARE_VALUE_BYTES))
}

fn package_manager_label(kind: PackageManagerKind) -> &'static str {
    match kind {
        PackageManagerKind::Dpkg => "Dpkg",
        PackageManagerKind::Pacman => "Pacman",
        PackageManagerKind::Rpm => "RPM",
        PackageManagerKind::Flatpak => "Flatpak",
        PackageManagerKind::Snap => "Snap",
    }
}

fn software_tool_label(id: SoftwareToolId) -> &'static str {
    match id {
        SoftwareToolId::Git => "Git",
        SoftwareToolId::Rustc => "Rustc",
        SoftwareToolId::Cargo => "Cargo",
        SoftwareToolId::Python3 => "Python3",
        SoftwareToolId::Node => "Node",
        SoftwareToolId::Npm => "npm",
        SoftwareToolId::Ollama => "Ollama",
        SoftwareToolId::Steam => "Steam",
        SoftwareToolId::Wine => "Wine",
        SoftwareToolId::Flatpak => "Flatpak",
        SoftwareToolId::Snap => "Snap",
    }
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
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
