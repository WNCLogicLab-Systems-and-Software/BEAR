use std::io::{self, Write};
use std::time::{SystemTime, UNIX_EPOCH};

mod ai;
mod cli;
mod logger;
mod runtime;
mod service;
mod tools;

use cli::{
    CliInput, HybridRoute, parse_cli_input, process_pending_approval_input,
    process_project_memory_cli_input, process_streaming_ai_turn, route_ai_input,
};
use runtime::operation_registry::OperationId;
use runtime::pending_approval::render_pending_approval;
use runtime::statememory_service::StateMemoryAccess;
use runtime::{
    ConsumerCapabilityAccess, HardwareCapabilityCommandAccess, MachineProfileAccess,
    ProfileSignalCoordinator, RuntimeManager, SoftwareInventoryAccess, authorize_user_action,
};
#[cfg(test)]
use runtime::{StateMemoryPaths, StateMemoryRuntimeService};

#[cfg(test)]
fn register_statememory_runtime(runtime: &mut RuntimeManager, paths: StateMemoryPaths) {
    runtime.register(Box::new(StateMemoryRuntimeService::with_paths(paths)));
}

fn dispatch_statememory_cli(
    runtime: &RuntimeManager,
    input: &CliInput,
) -> Option<Result<String, runtime::RuntimeError>> {
    match input {
        CliInput::StateMemoryStatus => Some(runtime.statememory_status()),
        CliInput::StateMemoryShow => Some(runtime.statememory_show()),
        CliInput::StateMemoryConflicts => Some(runtime.statememory_conflicts()),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchMode {
    Interactive,
    Service,
    Version,
    Help,
    RecoveryStatus,
    Doctor { json: bool },
}

fn launch_mode_from_args<I, S>(args: I) -> Result<LaunchMode, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args = args
        .into_iter()
        .map(|argument| argument.as_ref().to_string())
        .collect::<Vec<_>>();

    match args.as_slice() {
        [] => Ok(LaunchMode::Interactive),
        [argument] if argument == "--service" => Ok(LaunchMode::Service),
        [argument] if argument == "--version" || argument == "-v" || argument == "version" => {
            Ok(LaunchMode::Version)
        }
        [argument] if argument == "--help" || argument == "-h" || argument == "help" => {
            Ok(LaunchMode::Help)
        }
        [argument] if argument == "--recovery-status" => Ok(LaunchMode::RecoveryStatus),
        [argument] if argument == "doctor" => Ok(LaunchMode::Doctor { json: false }),
        [arg1, arg2] if arg1 == "doctor" && arg2 == "--json" => {
            Ok(LaunchMode::Doctor { json: true })
        }
        [argument] => Err(format!("Unknown argument: {argument}")),
        _ => Err("Only one launch-mode argument may be supplied.".to_string()),
    }
}

fn main() {
    let mode = match launch_mode_from_args(std::env::args().skip(1)) {
        Ok(mode) => mode,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };

    match mode {
        LaunchMode::Help => {
            println!("{}", cli::render_help(None));
        }
        LaunchMode::Version => {
            println!("{}", service::build_identity::build_identity_text());
        }
        LaunchMode::Service => {
            std::process::exit(run_surface_service());
        }
        LaunchMode::Interactive => std::process::exit(run_interactive()),
        LaunchMode::RecoveryStatus => std::process::exit(run_recovery_status()),
        LaunchMode::Doctor { json } => std::process::exit(cli::doctor::run_doctor_cli(json)),
    }
}

fn run_recovery_status() -> i32 {
    let storage = runtime::database::FileStateStorage::new(
        runtime::storage_root::default_state_storage_root(),
    );
    match runtime::state_manager::recovery_status(&storage) {
        Ok(report) => {
            println!("{report}");
            0
        }
        Err(error) => {
            eprintln!("BEAR recovery metadata unavailable: {error}");
            1
        }
    }
}

fn run_surface_service() -> i32 {
    let shutdown_signals = match service::server::ProcessShutdownSignals::install() {
        Ok(signals) => signals,
        Err(error) => {
            eprintln!("BEAR signal handler setup error: {error}");
            return 1;
        }
    };

    let mut host = match service::runtime_host::RuntimeHost::new_default() {
        Ok(host) => host,
        Err(error) => {
            eprintln!("BEAR runtime configuration error: {error}");
            return 1;
        }
    };

    let mut server = match service::server::SurfaceServer::bind_default(host.runtime().event_bus())
    {
        Ok(server) => server,
        Err(error) => {
            drop(host);
            eprintln!("BEAR Surface service error: {error}");
            return 1;
        }
    };

    if let Err(error) = host.start() {
        let _ = server.shutdown_socket();
        drop(server);
        drop(host);
        eprintln!("BEAR startup error: {error}");
        return 1;
    }
    eprintln!("event=service.started");

    match host
        .runtime_mut()
        .initialize_hardware_capability_authority()
    {
        Ok(output) => println!("{output}"),
        Err(error) => println!("Hardware capability initialization warning: {error}"),
    }

    let result = server.serve_with_shutdown(&mut host, &shutdown_signals.waiter());
    let _ = server.shutdown_socket();
    drop(server);

    host.stop();
    let shutdown_failed = host.runtime().lifecycle_state() == runtime::LifecycleState::Failed;
    drop(host);
    eprintln!("event=service.stopped clean_shutdown={}", !shutdown_failed);

    match result {
        Ok(()) if shutdown_failed => 1,
        Ok(()) => 0,
        Err(error) => {
            eprintln!("BEAR Surface service error: {error}");
            1
        }
    }
}

fn run_interactive() -> i32 {
    println!("============================================================");
    println!(
        " B.E.A.R. — Bounded Execution & Authorization Runtime v{}",
        service::build_identity::PACKAGE_VERSION
    );
    println!(" Starting runtime service...");
    println!("============================================================");

    let first_run = runtime::first_run::FirstRunAdvisor::is_first_run();

    let mut host = match service::runtime_host::RuntimeHost::new_default() {
        Ok(host) => host,
        Err(error) => {
            eprintln!("BEAR runtime configuration error: {error}");
            return 1;
        }
    };

    if let Err(error) = host.start() {
        eprintln!("BEAR startup error: {error}");
        return 1;
    }
    println!("BEAR runtime online.");

    if first_run {
        println!(
            "{}",
            runtime::first_run::FirstRunAdvisor::render_welcome_with_runtime(host.runtime())
        );
    }

    let intent_provider = host.intent_provider_handle();
    let runtime = host.runtime_mut();

    print_machine_profile_pending_notice(runtime);

    match runtime.initialize_hardware_capability_authority() {
        Ok(output) => println!("{output}"),
        Err(error) => println!("Hardware capability initialization warning: {error}"),
    }

    print_resource_proposal_pending_notice(runtime);

    loop {
        print!("bear> ");
        if let Err(error) = io::stdout().flush() {
            eprintln!("Failed to write prompt: {error}");
            break;
        }

        let mut input = String::new();
        match io::stdin().read_line(&mut input) {
            Ok(0) => {
                break;
            }
            Ok(_) => {}
            Err(error) => {
                eprintln!("Failed to read input: {error}");
                continue;
            }
        }

        let trimmed = input.trim();
        if trimmed == "exit" {
            break;
        }

        if runtime.pending_approval().is_some()
            && (trimmed.eq_ignore_ascii_case("yes") || trimmed.eq_ignore_ascii_case("no"))
        {
            if let Some(runtime::pending_approval::PendingApproval::WorkerTaskProposal(proposal)) =
                runtime.pending_approval().cloned()
            {
                if trimmed.eq_ignore_ascii_case("yes") {
                    match runtime.accept_pending_approval() {
                        Ok(Some(
                            runtime::pending_approval::ApprovalOutcome::WorkerTaskApproved(
                                authorized_proposal,
                            ),
                        )) => {
                            match runtime::agent_worker_workflow::execute_approved_worker_task(
                                runtime,
                                &authorized_proposal,
                            ) {
                                Ok(output) => println!("{output}"),
                                Err(error) => println!("Worker launch failed: {error}"),
                            }
                        }
                        Ok(_) => println!("Worker task proposal was not approved."),
                        Err(error) => println!("Worker task approval failed: {error}"),
                    }
                } else {
                    let _ = runtime.reject_pending_approval();
                    println!("Rejected worker task proposal: {}", proposal.proposal_id);
                }
                continue;
            }

            match process_pending_approval_input(trimmed, runtime) {
                Ok(output) => println!("{output}"),
                Err(error) => println!("Unable to process approval: {error}"),
            }
            continue;
        }

        match parse_cli_input(&input) {
            CliInput::Empty => {}
            CliInput::Exit => break,
            CliInput::Help(topic) => {
                if let Some(topic) = topic {
                    println!("{}", cli::render_help(Some(&topic)));
                } else {
                    println!("{}", cli::help::render_truthful_capabilities(runtime));
                }
            }
            CliInput::Version => println!("{}", service::build_identity::build_identity_text()),
            CliInput::HostCheck => println!(
                "{}",
                runtime::containment_probe::LinuxContainmentProbe::new()
                    .render_host_compatibility_report_with_statememory(
                        runtime.statememory_service()
                    )
            ),
            CliInput::CapsuleDemo => {
                println!(
                    "{}",
                    runtime::containment_demo::run_containment_demo(runtime)
                );
            }
            CliInput::AgentList => {
                println!("{}", runtime::agent_worker_workflow::render_agent_list());
            }
            CliInput::AgentHermesStatus => {
                println!("{}", runtime::agent_worker_workflow::render_hermes_status());
            }
            CliInput::ModelsList => {
                match cli::intent_dispatch::execute_read(OperationId::ModelsList, runtime) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Unable to inspect local AI models: {error}"),
                }
            }

            CliInput::WorkerPropose(task) => {
                match runtime::agent_worker_workflow::propose_worker_task(runtime, &task) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Worker proposal failed: {error}"),
                }
            }
            CliInput::WorkerStatus => {
                println!(
                    "{}",
                    runtime::agent_worker_workflow::render_worker_status(runtime)
                );
            }
            CliInput::WorkerReport => {
                match runtime::agent_worker_workflow::read_worker_report(None) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Error reading report: {error}"),
                }
            }
            CliInput::WorkerStop => match runtime::agent_worker_workflow::stop_worker(runtime) {
                Ok(output) => println!("{output}"),
                Err(error) => println!("Error stopping worker: {error}"),
            },
            CliInput::WorkerQuarantine => {
                match runtime::agent_worker_workflow::quarantine_worker(runtime) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Error quarantining worker: {error}"),
                }
            }
            CliInput::Hello => println!("Hello. How can I assist?"),
            CliInput::ToolsList => tools::list_tools(),
            CliInput::SystemCheck => tools::system::status(),
            CliInput::MachineStatus => print_result(
                runtime.machine_profile_status(),
                "Unable to read machine profile status",
            ),
            CliInput::HardwareShow => {
                match cli::intent_dispatch::execute_read(OperationId::HardwareShow, runtime) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Unable to read hardware profile: {error}"),
                }
            }

            CliInput::HardwareRefresh => match runtime.refresh_machine_profile() {
                Ok(outcome) => {
                    println!("Machine profile refresh: {}", outcome.label());
                    print_machine_profile_pending_notice(runtime);
                    if let Err(error) = runtime.initialize_hardware_capability_authority() {
                        println!("Unable to rederive hardware capability: {error}");
                    }
                    print_resource_proposal_pending_notice(runtime);
                }
                Err(error) => println!("Unable to refresh machine profile: {error}"),
            },
            CliInput::HardwareChangeShow => print_result(
                runtime.machine_profile_pending_diff(),
                "Unable to show hardware change",
            ),
            CliInput::HardwareChangeApprove => match runtime.approve_machine_profile_change() {
                Ok(Some(_)) => {
                    println!("Hardware profile change approved and activated.");
                    match runtime.initialize_hardware_capability_authority() {
                        Ok(output) => println!("{output}"),
                        Err(error) => println!("Unable to derive replacement capability: {error}"),
                    }
                    print_resource_proposal_pending_notice(runtime);
                }
                Ok(None) => println!("No hardware profile change is pending approval."),
                Err(error) => println!("Unable to approve hardware profile change: {error}"),
            },
            CliInput::HardwareChangeReject => match runtime.reject_machine_profile_change() {
                Ok(Some(_)) => println!("Hardware profile change rejected."),
                Ok(None) => println!("No hardware profile change is pending approval."),
                Err(error) => println!("Unable to reject hardware profile change: {error}"),
            },
            CliInput::SoftwareStatus => print_result(
                runtime.software_inventory_status(),
                "Unable to read software inventory status",
            ),
            CliInput::SoftwareShow => print_result(
                runtime.software_inventory_show(),
                "Unable to read software inventory",
            ),
            CliInput::SoftwareRefresh => match runtime.refresh_software_inventory() {
                Ok(outcome) => println!("Software inventory refresh: {outcome}"),
                Err(error) => println!("Unable to refresh software inventory: {error}"),
            },
            CliInput::ApplicationStatus(target) => print_result(
                runtime.application_status(&target),
                "Unable to read application status",
            ),
            CliInput::ApplicationLaunch(target) => print_result(
                execute_exact_consumer_action(
                    runtime,
                    OperationId::ApplicationLaunch,
                    &target,
                    trimmed,
                ),
                "Unable to launch application",
            ),
            CliInput::SteamStatus => print_result(
                runtime.steam_status(),
                "Unable to read Steam integration status",
            ),
            CliInput::SteamLibraries => {
                print_result(runtime.steam_libraries(), "Unable to read Steam libraries")
            }
            CliInput::GameStatus(target) => {
                print_result(runtime.game_status(&target), "Unable to read game status")
            }
            CliInput::GameLaunch(target) => print_result(
                execute_exact_consumer_action(runtime, OperationId::GameLaunch, &target, trimmed),
                "Unable to launch game",
            ),
            CliInput::CapabilityStatus => print_result(
                runtime.capability_status(),
                "Unable to read hardware capability status",
            ),
            CliInput::CapabilityShow => print_result(
                runtime.capability_show(),
                "Unable to read hardware capabilities",
            ),
            CliInput::CapabilityWorkloads => print_result(
                runtime.capability_workloads(),
                "Unable to read workload readiness",
            ),
            CliInput::ResourcesStatus => print_result(
                runtime.capability_resources_status(),
                "Unable to read resource authority status",
            ),
            CliInput::ResourcesProposalShow => print_result(
                runtime.capability_resource_proposal_show(),
                "Unable to show resource budget proposal",
            ),
            CliInput::ResourcesProposalApprove => {
                match runtime.capability_resource_proposal_approve() {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Unable to approve resource budget proposal: {error}"),
                }
            }
            CliInput::ResourcesProposalReject => print_result(
                runtime.capability_resource_proposal_reject(),
                "Unable to reject resource budget proposal",
            ),
            CliInput::ResourcesOverride { resource, value } => print_result(
                runtime.capability_resource_override(resource, value),
                "Unable to set resource override",
            ),
            CliInput::ResourcesOverrideClear { resource } => print_result(
                runtime.capability_resource_override_clear(resource),
                "Unable to clear resource override",
            ),
            CliInput::ProfileStatus => print_result(
                runtime.operating_profile_status(),
                "Unable to read operating profile status",
            ),
            CliInput::ProfileRecommend => print_result(
                runtime.operating_profile_recommendation(),
                "Unable to read operating profile recommendation",
            ),
            CliInput::ProfileActivate(profile) => {
                match runtime.activate_profile_manually_transactional(profile, current_epoch()) {
                    Ok(()) => println!(
                        "{} profile activated. Manual override pause is active for 30 minutes.",
                        profile.label()
                    ),
                    Err(error) => println!("Unable to activate operating profile: {error}"),
                }
            }
            CliInput::ProfileLock(minutes) => print_result(
                runtime.operating_profile_lock(minutes),
                "Unable to lock operating profile",
            ),
            CliInput::ProfileUnlock => print_result(
                runtime.operating_profile_unlock(),
                "Unable to unlock operating profile",
            ),
            CliInput::ProfileAutonomySet(autonomy) => print_result(
                runtime.operating_profile_set_autonomy(autonomy),
                "Unable to change operating profile autonomy",
            ),
            CliInput::StateMemoryStatus => {
                match cli::intent_dispatch::execute_read(OperationId::StateMemoryStatus, runtime) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Unable to read StateMemory status: {error}"),
                }
            }
            state_input @ (CliInput::StateMemoryShow | CliInput::StateMemoryConflicts) => {
                if let Some(result) = dispatch_statememory_cli(runtime, &state_input) {
                    print_result(result, "Unable to read StateMemory");
                }
            }
            CliInput::ReadOnlyQuery(query) => {
                print!("{}", runtime.execute_read_only_query(query));
            }
            CliInput::ProjectSet(value) => match runtime.set_active_project(&value) {
                Ok(()) => println!(
                    "Active project: {}",
                    runtime
                        .workspace_context()
                        .active_project
                        .as_deref()
                        .unwrap_or("not set")
                ),
                Err(error) => println!("Unable to set active project: {error}"),
            },
            CliInput::ProjectShow => {
                match cli::intent_dispatch::execute_read(OperationId::ProjectShow, runtime) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Unable to show development project awareness: {error}"),
                }
            }

            CliInput::ProjectClear => match runtime.clear_active_project() {
                Ok(()) => println!("Active project: not set"),
                Err(error) => println!("Unable to clear active project: {error}"),
            },
            CliInput::TaskSet(value) => match runtime.set_current_task(&value) {
                Ok(()) => println!(
                    "Current task: {}",
                    runtime
                        .workspace_context()
                        .current_task
                        .as_deref()
                        .unwrap_or("not set")
                ),
                Err(error) => println!("Unable to set current task: {error}"),
            },
            CliInput::TaskShow => println!(
                "Current task: {}",
                runtime
                    .workspace_context()
                    .current_task
                    .as_deref()
                    .unwrap_or("not set")
            ),
            CliInput::TaskClear => match runtime.clear_current_task() {
                Ok(()) => println!("Current task: not set"),
                Err(error) => println!("Unable to clear current task: {error}"),
            },
            CliInput::PlanShow => match runtime.active_plan() {
                Some(plan) => println!("{}", plan.render()),
                None => println!("No active proposed plan."),
            },
            CliInput::PlanClear => match runtime.clear_active_plan() {
                Some(plan) => println!("Cleared proposed plan: {}", plan.id()),
                None => println!("No active proposed plan to clear."),
            },
            CliInput::ConversationNew => match runtime.new_ai_conversation() {
                Ok(status) => println!("New conversation started: {}", status.session_id),
                Err(error) => println!("Unable to start a new conversation: {error}"),
            },
            CliInput::ConversationStatus => match runtime.ai_conversation_status() {
                Ok(status) => {
                    println!("\nCONVERSATION STATUS");
                    println!("=========================================");
                    println!("  Session ID:       {}", status.session_id);
                    println!("  Model:            {}", status.model);
                    println!("  User Turns:       {}", status.user_turns);
                    println!("  Assistant Turns:  {}", status.assistant_turns);
                    println!("  History:          memory only");
                    println!("=========================================\n");
                }
                Err(error) => println!("Unable to read conversation status: {error}"),
            },
            memory_input @ (CliInput::MemoryProjectStatus
            | CliInput::MemoryProjectShow
            | CliInput::MemoryProjectArchive
            | CliInput::MemoryProjectRoot
            | CliInput::MemoryProjectRemember { .. }
            | CliInput::MemoryProjectSupersede { .. }
            | CliInput::MemoryProjectForget { .. }) => {
                match process_project_memory_cli_input(memory_input, runtime) {
                    Ok(output) => println!("{output}"),
                    Err(error) => println!("Unable to process project memory command: {error}"),
                }
            }
            CliInput::Invalid(message) => println!("{message}"),
            CliInput::Ai(command) => {
                match route_ai_input(command, runtime, intent_provider.as_ref()) {
                    HybridRoute::Handled(output) => println!("{output}"),
                    HybridRoute::Conversation(command) => {
                        let mut stdout = io::stdout();
                        match process_streaming_ai_turn(&command, runtime, &mut stdout) {
                            Ok(_) => {
                                println!();
                                if let Some(pending) = runtime.pending_approval() {
                                    println!("{}", render_pending_approval(pending));
                                }
                            }
                            Err(error) => {
                                println!();
                                println!("AI request failed: {error}");
                            }
                        }
                    }
                }
            }
        }
    }
    runtime.stop_all();
    if runtime.lifecycle_state() == runtime::LifecycleState::Failed {
        return 1;
    }
    println!("BEAR shutting down.");
    0
}

fn execute_exact_consumer_action(
    runtime: &mut RuntimeManager,
    operation: OperationId,
    target: &str,
    original_user_turn: &str,
) -> Result<String, runtime::RuntimeError> {
    let action = authorize_user_action(operation, target, original_user_turn)
        .map_err(|error| runtime::RuntimeError::PermissionDenied(error.to_string()))?;
    match operation {
        OperationId::ApplicationLaunch => runtime.application_launch(action),
        OperationId::GameLaunch => runtime.game_launch(action),
        _ => Err(runtime::RuntimeError::PermissionDenied(
            "exact consumer action is not a registered launch operation".to_string(),
        )),
    }
}

fn print_result(result: Result<String, runtime::RuntimeError>, label: &str) {
    match result {
        Ok(output) => println!("{}", output.trim_end()),
        Err(error) => println!("{label}: {error}"),
    }
}

fn print_machine_profile_pending_notice(runtime: &RuntimeManager) {
    let has_pending_change = runtime.machine_profile_pending().ok().flatten().is_some();
    if !has_pending_change {
        return;
    }

    println!(
        "\nBEAR detected a hardware profile change. The previous profile remains authoritative."
    );
    if let Ok(status) = runtime.machine_profile_status() {
        println!("{}", status.trim_end());
    }
    println!("Review details: hardware.change.show");
    println!("Approve change: hardware.change.approve");
    println!("Reject change:  hardware.change.reject\n");
}

fn print_resource_proposal_pending_notice(runtime: &RuntimeManager) {
    if runtime.capability_resource_proposal_show().is_err() {
        return;
    }
    println!("\nBEAR has a non-authoritative resource budget proposal.");
    println!("Review proposal: resources.proposal.show");
    println!("Approve proposal: resources.proposal.approve");
    println!("Reject proposal:  resources.proposal.reject\n");
}

fn current_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod b0a_launch_mode_tests {
    use super::*;

    #[test]
    fn no_argument_preserves_interactive_mode() {
        assert_eq!(
            launch_mode_from_args(std::iter::empty::<&str>()).unwrap(),
            LaunchMode::Interactive
        );
    }

    #[test]
    fn service_argument_selects_service_mode() {
        assert_eq!(
            launch_mode_from_args(["--service"]).unwrap(),
            LaunchMode::Service
        );
    }

    #[test]
    fn version_argument_selects_identity_only_mode() {
        assert_eq!(
            launch_mode_from_args(["--version"]).unwrap(),
            LaunchMode::Version
        );
    }

    #[test]
    fn recovery_status_argument_selects_diagnostic_only_mode() {
        assert_eq!(
            launch_mode_from_args(["--recovery-status"]).unwrap(),
            LaunchMode::RecoveryStatus
        );
        assert!(launch_mode_from_args(["--recovery-status", "--service"]).is_err());
    }

    #[test]
    fn unknown_argument_fails_closed() {
        assert!(launch_mode_from_args(["--unknown"]).is_err());
    }

    #[test]
    fn multiple_launch_arguments_fail_closed() {
        assert!(launch_mode_from_args(["--service", "--version"]).is_err());
        assert!(launch_mode_from_args(["ai", "question"]).is_err());
        assert!(launch_mode_from_args(["surface", "chat", "--json"]).is_err());
    }

    #[test]
    fn doctor_launch_arguments_are_supported_and_bounded() {
        assert_eq!(
            launch_mode_from_args(["doctor"]).unwrap(),
            LaunchMode::Doctor { json: false }
        );
        assert_eq!(
            launch_mode_from_args(["doctor", "--json"]).unwrap(),
            LaunchMode::Doctor { json: true }
        );
        assert!(launch_mode_from_args(["doctor", "--unknown"]).is_err());
    }
}
