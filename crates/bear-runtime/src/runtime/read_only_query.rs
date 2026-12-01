use std::fmt::Write as FmtWrite;

use crate::runtime::manager::RuntimeManager;
use crate::runtime::resource_monitor::ResourceMonitor;
use crate::runtime::state::RecoveryMode;
use crate::runtime::statememory_service::StateMemoryAccess;

pub const MAX_RUNTIME_OBSERVATION_BYTES: usize = 16_384;

/// The complete set of runtime observations available to exact CLI commands and AI routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnlyRuntimeQuery {
    SystemStatus,
    ResourceStatus,
    SchedulerStatus,
    CapabilitiesList,
    StateStatus,
    ConfigurationShow,
    RecoveryStatus,
    StateMemoryStatus,
    StateMemoryEvidence,
    StateMemoryConflicts,
}

impl ReadOnlyRuntimeQuery {
    pub const ALL: [Self; 10] = [
        Self::SystemStatus,
        Self::ResourceStatus,
        Self::SchedulerStatus,
        Self::CapabilitiesList,
        Self::StateStatus,
        Self::ConfigurationShow,
        Self::RecoveryStatus,
        Self::StateMemoryStatus,
        Self::StateMemoryEvidence,
        Self::StateMemoryConflicts,
    ];

    pub const fn command(self) -> &'static str {
        match self {
            Self::SystemStatus => "system.status",
            Self::ResourceStatus => "resource.status",
            Self::SchedulerStatus => "scheduler.status",
            Self::CapabilitiesList => "capabilities.list",
            Self::StateStatus => "state.status",
            Self::ConfigurationShow => "configuration.show",
            Self::RecoveryStatus => "recovery.status",
            Self::StateMemoryStatus => "statememory.status",
            Self::StateMemoryEvidence => "statememory.evidence",
            Self::StateMemoryConflicts => "statememory.conflicts",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::SystemStatus => "overall health, lifecycle state, and registered services",
            Self::ResourceStatus => {
                "current CPU, memory, GPU, storage, network, and model-memory usage"
            }
            Self::SchedulerStatus => "scheduler state, queue depth, and task execution status",
            Self::CapabilitiesList => "registered WorkbenchOS capabilities and their descriptions",
            Self::StateStatus => "persistent runtime state, shutdown history, tasks, and grants",
            Self::ConfigurationShow => {
                "current runtime, resource, scheduler, and security configuration"
            }
            Self::RecoveryStatus => "recovery mode, crash count, and recovery recommendation",
            Self::StateMemoryStatus => {
                "StateMemory connection, revision, freshness, and conflict count"
            }
            Self::StateMemoryEvidence => {
                "bounded StateMemory observational evidence accepted by BEAR"
            }
            Self::StateMemoryConflicts => "current BEAR-vs-StateMemory evidence conflicts",
        }
    }

    /// Parse an exact, case-sensitive approved command name.
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|query| query.command() == value.trim())
    }

    /// Render a bounded, read-only snapshot of runtime state.
    pub fn render(self, runtime: &RuntimeManager) -> String {
        let output = match self {
            Self::SystemStatus => render_system_status(runtime),
            Self::ResourceStatus => ResourceMonitor::report(runtime.resource_manager()),
            Self::SchedulerStatus => runtime.scheduler().status_report(),
            Self::CapabilitiesList => render_capabilities(runtime),
            Self::StateStatus => render_state(runtime),
            Self::ConfigurationShow => render_configuration(runtime),
            Self::RecoveryStatus => render_recovery(runtime),
            Self::StateMemoryStatus => runtime.statememory_status().unwrap_or_else(|error| {
                format!(
                    "STATEMEMORY STATUS\n=========================================\nUnavailable: {error}\n"
                )
            }),
            Self::StateMemoryEvidence => runtime.statememory_show().unwrap_or_else(|error| {
                format!(
                    "STATEMEMORY EVIDENCE\n=========================================\nUnavailable: {error}\n"
                )
            }),
            Self::StateMemoryConflicts => {
                runtime.statememory_conflicts().unwrap_or_else(|error| {
                    format!(
                        "STATEMEMORY CONFLICTS\n=========================================\nUnavailable: {error}\n"
                    )
                })
            }
        };

        truncate_utf8(output, MAX_RUNTIME_OBSERVATION_BYTES)
    }
}

fn render_system_status(runtime: &RuntimeManager) -> String {
    let mut output = String::new();
    let _ = writeln!(output, "System status: {}", runtime.system_status());
    let _ = writeln!(output, "Lifecycle state: {}", runtime.lifecycle_state());
    output.push_str("\nRegistered Subsystems:\n");
    for service in runtime.registry().services() {
        let _ = writeln!(output, "  - {:14} Status: {}", service.name, service.status);
    }
    output
}

fn render_capabilities(runtime: &RuntimeManager) -> String {
    let mut output = String::new();
    output.push_str("\nAVAILABLE CAPABILITIES\n");
    output.push_str("=========================================\n");
    let registry = runtime.capability_manager().registry();

    output.push_str("\nFilesystem:\n");
    append_capabilities(&mut output, registry.list_all(), |id| {
        id.starts_with("filesystem.")
    });

    output.push_str("\nExecution:\n");
    append_capabilities(&mut output, registry.list_all(), |id| {
        id.starts_with("terminal.") || id.starts_with("python.")
    });

    output.push_str("\nAI & Hardware:\n");
    append_capabilities(&mut output, registry.list_all(), |id| {
        id.starts_with("model.") || id.starts_with("gpu.")
    });

    output.push_str("\nResearch & Network:\n");
    append_capabilities(&mut output, registry.list_all(), |id| {
        id.starts_with("research.") || id.starts_with("network.") || id.starts_with("storage.")
    });
    output.push_str("=========================================\n");
    output
}

fn append_capabilities<'a, F>(
    output: &mut String,
    capabilities: impl IntoIterator<Item = &'a crate::runtime::capability::Capability>,
    include: F,
) where
    F: Fn(&str) -> bool,
{
    for capability in capabilities {
        if include(capability.id()) {
            let _ = writeln!(
                output,
                "  {:20} ({})",
                capability.id(),
                capability.description()
            );
        }
    }
}

fn render_state(runtime: &RuntimeManager) -> String {
    let state = runtime.state_manager().state();
    let mut output = String::new();
    output.push_str("\nWORKBENCH STATE\n");
    output.push_str("=========================================\n");
    let _ = writeln!(output, "  System Status:      {}", state.system_status);
    let _ = writeln!(output, "  Last Boot:          {}", state.last_boot_time);
    let _ = writeln!(output, "  Last Shutdown:      {}", state.last_shutdown_time);
    let _ = writeln!(output, "  Shutdown Reason:    {}", state.shutdown_reason);
    let _ = writeln!(output, "  Clean Shutdown:     {}", state.clean_shutdown);
    let _ = writeln!(output, "  Recovery Mode:      {}", state.recovery_mode);
    let _ = writeln!(
        output,
        "  Services Tracked:   {}",
        state.service_states.len()
    );
    output.push('\n');
    let _ = writeln!(
        output,
        "  Tasks Completed:    {}",
        state.task_history.total_completed
    );
    let _ = writeln!(
        output,
        "  Tasks Failed:       {}",
        state.task_history.total_failed
    );
    if let Some(task) = &state.task_history.last_failed_task {
        let _ = writeln!(output, "  Last Failed Task:   {task}");
    }
    output.push('\n');
    let _ = writeln!(
        output,
        "  Grants Issued:      {}",
        state.capability_history.grants_issued
    );
    let _ = writeln!(
        output,
        "  Denied Requests:    {}",
        state.capability_history.denied_requests
    );
    let _ = writeln!(
        output,
        "  Revoked Grants:     {}",
        state.capability_history.revoked_grants
    );
    output.push_str("=========================================\n");
    output
}

fn render_configuration(runtime: &RuntimeManager) -> String {
    let config = runtime.configuration();
    let mut output = String::new();
    output.push_str("\nRUNTIME CONFIGURATION\n");
    output.push_str("=========================================\n");
    output.push_str("  Runtime:\n");
    let _ = writeln!(
        output,
        "    Auto Restart:         {}",
        config.runtime.auto_restart
    );
    let _ = writeln!(
        output,
        "    Safe Mode:            {}",
        config.runtime.safe_mode
    );
    let _ = writeln!(
        output,
        "    Logging Level:        {}",
        config.runtime.logging_level
    );
    output.push('\n');
    output.push_str("  Resources:\n");
    let _ = writeln!(
        output,
        "    CPU Limit:            {}%",
        config.resources.cpu_limit
    );
    let _ = writeln!(
        output,
        "    Memory Limit:         {}%",
        config.resources.memory_limit
    );
    let _ = writeln!(
        output,
        "    GPU Limit:            {}%",
        config.resources.gpu_limit
    );
    output.push('\n');
    output.push_str("  Scheduler:\n");
    let _ = writeln!(
        output,
        "    Max Parallel Tasks:   {}",
        config.scheduler.max_parallel_tasks
    );
    let _ = writeln!(
        output,
        "    Background Tasks:     {}",
        config.scheduler.allow_background_tasks
    );
    output.push('\n');
    output.push_str("  Security:\n");
    let _ = writeln!(
        output,
        "    Capability Policy:    {}",
        config.security.capability_policy
    );
    let _ = writeln!(
        output,
        "    Require Confirmation: {}",
        config.security.require_confirmation
    );
    output.push_str("=========================================\n");
    output
}

fn render_recovery(runtime: &RuntimeManager) -> String {
    let state_manager = runtime.state_manager();
    let mode = state_manager.recovery_mode();
    let mut output = String::new();
    output.push_str("\nRECOVERY STATUS\n");
    output.push_str("=========================================\n");
    let _ = writeln!(output, "  Recovery Mode:          {mode}");
    let _ = writeln!(
        output,
        "  Consecutive Crashes:    {}",
        state_manager.consecutive_crashes()
    );
    let _ = writeln!(
        output,
        "  State Initialized:      {}",
        state_manager.is_initialized()
    );

    match mode {
        RecoveryMode::Normal => {
            output.push_str("  Status:                 System operating normally\n");
        }
        RecoveryMode::Recovering => {
            output.push_str("  Status:                 Recovering from previous crash\n");
            output.push_str("  Action:                 Previous session state restored\n");
        }
        RecoveryMode::SafeMode => {
            output.push_str("  Status:                 SAFE MODE ACTIVE\n");
            output.push_str("  Action:                 Non-essential services disabled\n");
            output.push_str("  Recommendation:         Investigate repeated failures\n");
        }
        RecoveryMode::Failed => {
            output.push_str("  Status:                 RECOVERY FAILED\n");
            output.push_str("  Action:                 Manual intervention required\n");
        }
    }
    output.push_str("=========================================\n");
    output
}

fn truncate_utf8(mut output: String, limit: usize) -> String {
    if output.len() <= limit {
        return output;
    }

    const SUFFIX: &str = "\n[output truncated]";
    let mut cut = limit.saturating_sub(SUFFIX.len());
    while cut > 0 && !output.is_char_boundary(cut) {
        cut -= 1;
    }
    output.truncate(cut);
    output.push_str(SUFFIX);
    output
}
