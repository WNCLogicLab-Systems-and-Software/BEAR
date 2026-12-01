/// Deterministic command discovery and help system for BEAR DP1.
///
/// Operates completely independently of AI inference and provides categorized,
/// structured guidance validated against the runtime operation registry.

pub fn render_help(topic: Option<&str>) -> String {
    match topic.map(|t| t.trim().to_ascii_lowercase()).as_deref() {
        Some("system") | Some("inspection") => render_system_help(),
        Some("hardware") | Some("software") => render_hardware_software_help(),
        Some("resources") | Some("resource") => render_resources_help(),
        Some("profile") | Some("profiles") => render_profiles_help(),
        Some("ai") | Some("conversation") => render_ai_help(),
        Some("project") | Some("projects") | Some("memory") => render_project_help(),
        Some("agent") | Some("agents") | Some("worker") | Some("workers") => render_worker_help(),
        Some("statememory") => render_statememory_help(),
        Some("security") | Some("authority") => render_security_help(),
        Some("diagnostics") | Some("recovery") => render_diagnostics_help(),
        _ => render_general_help(),
    }
}

fn render_general_help() -> String {
    let mut out = String::new();
    out.push_str("===================================================================\n");
    out.push_str(" B.E.A.R. (Bounded Execution & Authorization Runtime) — Command Index\n");
    out.push_str("===================================================================\n\n");
    out.push_str("Categories (type 'help <category>' for detailed syntax):\n\n");
    out.push_str("  1. system      — Machine health, platform inspection, and status\n");
    out.push_str("  2. hardware    — Hardware topology, device diffs, and software tools\n");
    out.push_str("  3. resources   — Hardware capability tiers, budgets, and overrides\n");
    out.push_str("  4. profiles    — Power and performance operating profiles\n");
    out.push_str("  5. ai          — Local model conversations and session status\n");
    out.push_str("  6. project     — Persistent workspace context, tasks, and memory\n");
    out.push_str("  7. worker      — Sandboxed AI agent workers (Hermes) [DISABLED IN DP1 - Execution blocked]\n");
    out.push_str("  8. statememory — Observational system evidence and conflict tracking\n");
    out.push_str("  9. security    — Authority boundaries, change review, and approvals\n");
    out.push_str("  10. diagnostics— Host compatibility (doctor), demo, and recovery\n\n");
    out.push_str("Essential Commands:\n");
    out.push_str("  help               Show this command index\n");
    out.push_str("  host.check         Run structured host compatibility diagnostic\n");
    out.push_str("  capsule.demo       Run controlled harmless containment demonstration\n");
    out.push_str("  hardware.show      Inspect detected machine hardware\n");
    out.push_str("  capability.show    Display derived resource capability tiers\n");
    out.push_str("  project.set <name> Set active workspace project\n");
    out.push_str("  agent.list         List supported AI agent integrations\n");
    out.push_str("  statememory status Check StateMemory observational connection\n");
    out.push_str("  version            Display build provenance and security baseline\n");
    out.push_str("  exit               Flush state journal and shut down BEAR cleanly\n");
    out.push_str("===================================================================\n");
    out
}

pub fn render_truthful_capabilities(runtime: &crate::runtime::RuntimeManager) -> String {
    use crate::runtime::health::HealthStatus;
    use crate::runtime::machine_profile_runtime::{
        MACHINE_PROFILE_SERVICE_NAME, MachineProfileAccess,
    };
    use crate::runtime::operation_registry::{
        OperationId, OperationSafety, REGISTERED_OPERATIONS, operation_by_id,
    };
    use crate::runtime::statememory_service::STATEMEMORY_SERVICE_NAME;

    let total_ops = REGISTERED_OPERATIONS.len();
    let read_only_ops = REGISTERED_OPERATIONS
        .iter()
        .filter(|op| op.safety == OperationSafety::ReadOnly)
        .count();
    let user_action_ops = REGISTERED_OPERATIONS
        .iter()
        .filter(|op| op.safety == OperationSafety::UserInitiatedAction)
        .count();
    let mutation_ops = REGISTERED_OPERATIONS
        .iter()
        .filter(|op| op.safety == OperationSafety::Mutation)
        .count();

    let service_status = |name: &str| -> String {
        match runtime.registry().get(name) {
            Some(entry) => format!("registered: {}", entry.status),
            None => "not registered".to_string(),
        }
    };

    let mut out = String::new();
    out.push_str("BEAR CAPABILITY & RUNTIME STATUS\n");
    out.push_str("===================================================================\n");
    out.push_str(&format!(
        "Runtime System Status: {} (Lifecycle: {})\n",
        runtime.system_status(),
        runtime.lifecycle_state()
    ));
    out.push_str(&format!(
        "Registered Operations: {total_ops} total ({read_only_ops} read-only, {user_action_ops} user-action, {mutation_ops} mutation)\n"
    ));
    out.push_str(
        "Notice: Registered operation support is distinct from verified live dependency availability.\n\n",
    );

    out.push_str("1. AVAILABLE CAPABILITIES (Registered DP1 Operations & Service Evidence):\n");
    out.push_str(&format!(
        "   - Host Security Probe:       Kernel Landlock ABI 8, AppArmor, cgroups v2 (`host.check` - on-demand probe)\n"
    ));
    out.push_str(&format!(
        "   - Hardware & System Facts:   Machine profiles & topology (`{}`, `{}` | {})\n",
        operation_by_id(OperationId::HardwareShow).command_head,
        operation_by_id(OperationId::MachineStatus).command_head,
        service_status(MACHINE_PROFILE_SERVICE_NAME)
    ));
    out.push_str(&format!(
        "   - Capability & Resource:     Capability tiers & budgets (`{}`, `{}` | {})\n",
        operation_by_id(OperationId::CapabilityShow).command_head,
        operation_by_id(OperationId::ResourcesStatus).command_head,
        service_status(crate::runtime::HARDWARE_CAPABILITY_SERVICE_NAME)
    ));
    out.push_str(&format!(
        "   - Operating Profiles:        Power & performance profiles (`{}` | {})\n",
        operation_by_id(OperationId::ProfileStatus).command_head,
        service_status(crate::runtime::PROFILE_RUNTIME_SERVICE_NAME)
    ));
    out.push_str(&format!(
        "   - Workspace & Project:       Workspace & project memory (`{}`, `{}` | StateManager initialized: {})\n",
        operation_by_id(OperationId::ProjectShow).command_head,
        operation_by_id(OperationId::ProjectMemoryShow).command_head,
        runtime.state_manager().is_initialized()
    ));
    out.push_str(&format!(
        "   - Local Model Inspection:    Local inference provider probe (`{}` | {})\n",
        operation_by_id(OperationId::ModelsList).command_head,
        service_status("AISystemService")
    ));
    out.push_str(&format!(
        "   - Software & App Discovery:  Desktop apps & Steam inventory (`{}`, `{}` | {}, {})\n",
        operation_by_id(OperationId::SoftwareShow).command_head,
        operation_by_id(OperationId::SteamStatus).command_head,
        service_status(crate::runtime::SOFTWARE_INVENTORY_SERVICE_NAME),
        service_status(crate::runtime::CONSUMER_CAPABILITY_SERVICE_NAME)
    ));
    out.push_str(&format!(
        "   - StateMemory Evidence:      Observational coprocessor status (`{}` | {})\n\n",
        operation_by_id(OperationId::StateMemoryStatus).command_head,
        service_status(STATEMEMORY_SERVICE_NAME)
    ));

    out.push_str("2. DEGRADED CAPABILITIES & UNVERIFIED DEPENDENCIES:\n");
    let mut degraded_items = Vec::new();
    if runtime.system_status() != HealthStatus::Healthy {
        degraded_items.push(format!(
            "   - Runtime System Health: {} (Lifecycle: {})",
            runtime.system_status(),
            runtime.lifecycle_state()
        ));
    }
    for entry in runtime.registry().services() {
        if entry.status != HealthStatus::Healthy {
            degraded_items.push(format!(
                "   - Registered Service '{}': status is {}",
                entry.name, entry.status
            ));
        }
    }
    if let Ok(Some(_)) = runtime.machine_profile_pending() {
        degraded_items.push(
            "   - Hardware Profile: Pending hardware differences awaiting review (`hardware.change.show`)"
                .to_string(),
        );
    }
    match runtime.ai_provider() {
        None => {
            degraded_items.push("   - Local AI Provider: Not registered in runtime".to_string());
        }
        Some(provider) if provider.provider_kind() == "none" => {
            degraded_items.push(
                "   - Local AI Provider: Disabled (BEAR_AI_PROVIDER=none); deterministic offline operations remain available"
                    .to_string(),
            );
        }
        Some(provider) if provider.provider_kind() == "mock" => {
            degraded_items.push(
                "   - Local AI Provider: In-process mock fixture active (not live neural inference)"
                    .to_string(),
            );
        }
        Some(provider) => {
            degraded_items.push(format!(
                "   - Local AI Provider ({}): Endpoint availability unverified until `{}` probe runs",
                provider.provider_kind(),
                operation_by_id(OperationId::ModelsList).command_head
            ));
        }
    }
    if let Some(sm_svc) = runtime.statememory_service() {
        match sm_svc.detailed_connection_state_typed() {
            crate::runtime::statememory_service::DetailedConnectionState::ConnectedAndCurrent => {}
            crate::runtime::statememory_service::DetailedConnectionState::ConnectedButStale
            | crate::runtime::statememory_service::DetailedConnectionState::MixedCollectorFreshness => {
                degraded_items.push(
                    "   - StateMemory: Connected with stale or mixed collector observations".to_string(),
                );
            }
            crate::runtime::statememory_service::DetailedConnectionState::ConnectedNoEvidence => {
                degraded_items.push(
                    "   - StateMemory: Connected but no collector evidence received yet".to_string(),
                );
            }
            crate::runtime::statememory_service::DetailedConnectionState::DisconnectedWithCachedEvidence => {
                degraded_items.push(
                    "   - StateMemory: Disconnected from live stream; operating on validated cached snapshot"
                        .to_string(),
                );
            }
            crate::runtime::statememory_service::DetailedConnectionState::MalformedOrIncompatible => {
                degraded_items.push(
                    "   - StateMemory: Protocol incompatible or malformed; isolated from runtime evidence"
                        .to_string(),
                );
            }
            crate::runtime::statememory_service::DetailedConnectionState::Unavailable => {
                degraded_items.push(
                    "   - StateMemory: Live stream unavailable; independent operation".to_string(),
                );
            }
            crate::runtime::statememory_service::DetailedConnectionState::NotConfigured => {
                degraded_items.push(
                    "   - StateMemory: Not configured; independent operation".to_string(),
                );
            }
        }
    } else {
        degraded_items
            .push("   - StateMemory: Not registered in runtime; independent operation".to_string());
    }

    if degraded_items.is_empty() {
        out.push_str(
            "   - No degraded runtime services detected among checked local services; on-demand external probes (`host.check`, `models.list`) remain separate.\n\n",
        );
    } else {
        for item in degraded_items {
            out.push_str(&item);
            out.push('\n');
        }
        out.push('\n');
    }

    out.push_str("3. DISABLED IN BEAR DP1 (Gated Pending Qualification):\n");
    out.push_str(
        "   - Worker Task Proposal:      `worker.propose` (PermissionDenied - Gated in DP1)\n",
    );
    out.push_str(
        "   - Worker Task Execution:     `worker.run` / approvals (PermissionDenied - Gated in DP1)\n",
    );
    out.push_str(
        "   - Worker Session Reports:    `worker.report` (PermissionDenied - Gated in DP1)\n",
    );
    out.push_str(
        "   - Worker Task Termination:   `worker.stop` (PermissionDenied - Gated in DP1)\n",
    );
    out.push_str(
        "   - Worker Quarantine:         `worker.quarantine` (PermissionDenied - Gated in DP1)\n\n",
    );

    out.push_str("4. UNSUPPORTED INTEGRATIONS [static DP1 scope declaration]:\n");
    out.push_str(
        "   - ClaudeCode:                Phase 3 design prototype (Not available in DP1)\n",
    );
    out.push_str(
        "   - Codex:                     Phase 3 design prototype (Not available in DP1)\n\n",
    );

    out.push_str("5. PLANNED FUNCTIONALITY (Future Releases) [static DP1 scope declaration]:\n");
    out.push_str("   - Qualified autonomous background worker execution in isolated capsules\n");
    out.push_str("   - Multi-agent coordination and evaluation workflows\n");
    out.push_str("===================================================================\n");
    out
}

fn render_system_help() -> String {
    let mut out = String::new();
    out.push_str("=== System & Inspection Commands ===\n");
    out.push_str("  hello                     Print greeting and runtime readiness\n");
    out.push_str("  system.check              Perform quick subsystem health probe\n");
    out.push_str("  machine.status            Inspect machine profile cache and age\n");
    out.push_str("  tools.list                List registered runtime tool definitions\n");
    out
}

fn render_hardware_software_help() -> String {
    let mut out = String::new();
    out.push_str("=== Hardware & Software Inventory Commands ===\n");
    out.push_str(
        "  hardware.show             Render full hardware hierarchy (CPU, GPU, RAM, Disk)\n",
    );
    out.push_str("  hardware.refresh          Re-probe host hardware and detect changes\n");
    out.push_str("  hardware.change.show      Display pending hardware diff requiring approval\n");
    out.push_str("  hardware.change.approve   Accept and activate pending hardware changes\n");
    out.push_str("  hardware.change.reject    Reject pending hardware change\n");
    out.push_str("  software.status           Show package inventory timestamp and tool count\n");
    out.push_str(
        "  software.show             List installed packages (dpkg/pacman/rpm) and tools\n",
    );
    out.push_str("  software.refresh          Re-probe installed software packages and tools\n");
    out.push_str("  application.status <name> Inspect status of a known desktop application\n");
    out.push_str(
        "  application.launch <name> Request authorized launch of a desktop application\n",
    );
    out.push_str("  steam.status              Inspect Steam client integration status\n");
    out.push_str("  steam.libraries           List discovered Steam game library directories\n");
    out.push_str("  game.status <name>        Inspect status of a known Steam game\n");
    out.push_str("  game.launch <name>        Request authorized launch of a Steam game\n");
    out
}

fn render_resources_help() -> String {
    let mut out = String::new();
    out.push_str("=== Capability Authority & Resource Budget Commands ===\n");
    out.push_str("  capability.status         Inspect capability evaluation engine status\n");
    out.push_str(
        "  capability.show           Display classified capability tiers across resources\n",
    );
    out.push_str("  capability.workloads      Inspect readiness for AI, Compilation, Gaming\n");
    out.push_str(
        "  resources.status          Display active resource budget and authority state\n",
    );
    out.push_str("  resources.proposal.show   Review proposed resource budget\n");
    out.push_str("  resources.proposal.approve Commit proposed resource budget\n");
    out.push_str("  resources.proposal.reject  Reject proposed resource budget\n");
    out.push_str("  resources.override <r> <v> Set manual resource override (e.g., memory 4096)\n");
    out.push_str("  resources.override.clear   Clear manual resource override\n");
    out
}

fn render_profiles_help() -> String {
    let mut out = String::new();
    out.push_str("=== Operating Profile & Autonomy Commands ===\n");
    out.push_str("  profile.status            Inspect active profile and governor settings\n");
    out.push_str("  profile.recommend         Display recommended profile based on capabilities\n");
    out.push_str(
        "  profile.activate <name>   Activate profile: battery, quiet, balanced, performance\n",
    );
    out.push_str("  profile.lock <minutes>    Lock active profile against automatic transitions\n");
    out.push_str("  profile.unlock            Release active profile lock\n");
    out.push_str("  profile.autonomy.set <l>  Set autonomy policy: manual, advisory, autonomous\n");
    out
}

fn render_ai_help() -> String {
    let mut out = String::new();
    out.push_str("=== AI & Conversation Commands ===\n");
    out.push_str("  conversation.new          Start a new AI conversation session\n");
    out.push_str(
        "  conversation.status       Show current AI session ID, model, and turn counts\n",
    );
    out.push_str("  models.list               List locally discovered AI models in Ollama\n");
    out.push_str(
        "  <natural language input>  Chat with local AI model (default: qwen3.5:9b-q4_K_M)\n",
    );
    out.push_str("\nLocal Provider Setup:\n");
    out.push_str("  To use Ollama: start 'ollama serve' and run 'ollama run qwen3.5:9b-q4_K_M'\n");
    out.push_str("  Offline testing: export BEAR_AI_PROVIDER=mock\n");
    out
}

fn render_project_help() -> String {
    let mut out = String::new();
    out.push_str("=== Workspace Context & Project Memory Commands ===\n");
    out.push_str("  project.set <name>        Set active workspace project\n");
    out.push_str("  project.show              Display active workspace project\n");
    out.push_str("  project.clear             Clear active workspace project\n");
    out.push_str("  task.set <description>    Set current task in progress\n");
    out.push_str("  task.show                 Display current task\n");
    out.push_str("  task.clear                Clear current task\n");
    out.push_str("  plan.show                 Display active proposed execution plan\n");
    out.push_str("  plan.clear                Clear active proposed plan\n");
    out.push_str("  memory.project.status     Inspect project memory store status\n");
    out.push_str("  memory.project.show       Display active project memories\n");
    out.push_str("  memory.project.archive    Archive all current project memories\n");
    out.push_str("  memory.project.root       Display directory where project memories reside\n");
    out.push_str(
        "  memory.project.remember <kind> <text>  Save durable memory (fact/goal/decision)\n",
    );
    out.push_str("  memory.project.supersede <id> <kind> <text> Replace existing memory record\n");
    out.push_str("  memory.project.forget <id> Delete specified memory record\n");
    out
}

fn render_worker_help() -> String {
    let mut out = String::new();
    out.push_str("=== Sandboxed AI Worker Commands (Hermes) ===\n");
    out.push_str("  STATUS: Execution disabled in BEAR DP1 Developer Preview (Unqualified)\n\n");
    out.push_str("  agent.list                List supported agent integrations and status\n");
    out.push_str(
        "  agent.hermes.status       Check for detected Hermes installation/environment\n",
    );
    out.push_str("  worker.status             Inspect worker execution state and gate status\n");
    out.push_str(
        "  worker.report             Display evaluated session report and modified files\n",
    );
    out.push_str("  worker.stop               Cleanly terminate active owned worker capsule\n");
    out.push_str(
        "  worker.quarantine         Quarantine active worker capsule on security anomaly\n",
    );
    out.push_str("\nExecution Gate Notice:\n");
    out.push_str(
        "  Background AI worker execution is disabled in this DP1 Developer Preview release.\n",
    );
    out.push_str(
        "  Commands that initiate or approve worker launches fail closed with actionable\n",
    );
    out.push_str("  diagnostics until qualification is completed in a future release.\n");
    out
}

fn render_statememory_help() -> String {
    let mut out = String::new();
    out.push_str("=== StateMemory Observability Commands ===\n");
    out.push_str(
        "  statememory status        Inspect StateMemory connection and evidence freshness\n",
    );
    out.push_str("  statememory show          Display observed evidence records and revisions\n");
    out.push_str(
        "  statememory conflicts     Show detected software and package state conflicts\n",
    );
    out.push_str("\nObservational Boundary:\n");
    out.push_str(
        "  StateMemory provides system observation and provenance recording. It operates\n",
    );
    out.push_str(
        "  passively and never grants execution authority or alters security boundaries.\n",
    );
    out
}

fn render_security_help() -> String {
    let mut out = String::new();
    out.push_str("=== Authority & Security Commands ===\n");
    out.push_str("  hardware.change.approve   Accept detected hardware changes\n");
    out.push_str("  hardware.change.reject    Reject detected hardware changes\n");
    out.push_str("  resources.proposal.approve Commit proposed resource budget\n");
    out.push_str("  resources.proposal.reject  Reject proposed resource budget\n");
    out.push_str("  yes / no                  Approve or reject currently pending proposal\n");
    out
}

fn render_diagnostics_help() -> String {
    let mut out = String::new();
    out.push_str("=== Diagnostics, Recovery & Session Control ===\n");
    out.push_str(
        "  host.check                Run structured host containment & capability probe\n",
    );
    out.push_str(
        "  capsule.demo              Run safe containment demonstration in disposable storage\n",
    );
    out.push_str(
        "  version                   Print build identity, Git SHA, and security baseline\n",
    );
    out.push_str("  exit                      Flush state journal and shut down session\n");
    out.push_str("\nCLI Launch Options:\n");
    out.push_str("  ./bin/bear                Launch interactive REPL\n");
    out.push_str("  ./bin/bear --version      Print version and provenance\n");
    out.push_str(
        "  ./bin/bear --recovery-status Inspect state journal recovery without execution\n",
    );
    out.push_str(
        "  ./bin/bear --service      Run background surface daemon over Unix domain socket\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn general_help_contains_all_ten_categories() {
        let help = render_help(None);
        assert!(help.contains("1. system"));
        assert!(help.contains("2. hardware"));
        assert!(help.contains("3. resources"));
        assert!(help.contains("4. profiles"));
        assert!(help.contains("5. ai"));
        assert!(help.contains("6. project"));
        assert!(help.contains("7. worker"));
        assert!(help.contains("8. statememory"));
        assert!(help.contains("9. security"));
        assert!(help.contains("10. diagnostics"));
    }

    #[test]
    fn subtopic_help_dispatches_cleanly() {
        assert!(render_help(Some("system")).contains("System & Inspection"));
        assert!(render_help(Some("hardware")).contains("Hardware & Software"));
        assert!(render_help(Some("resources")).contains("Capability Authority"));
        assert!(render_help(Some("profile")).contains("Operating Profile"));
        assert!(render_help(Some("ai")).contains("AI & Conversation"));
        assert!(render_help(Some("project")).contains("Workspace Context"));
        assert!(render_help(Some("worker")).contains("Sandboxed AI Worker"));
        assert!(render_help(Some("statememory")).contains("StateMemory Observability"));
        assert!(render_help(Some("security")).contains("Authority & Security"));
        assert!(render_help(Some("diagnostics")).contains("Diagnostics, Recovery"));
    }
}
