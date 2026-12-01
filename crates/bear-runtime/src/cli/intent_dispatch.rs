use crate::runtime::consumer_capability_runtime::ConsumerCapabilityAccess;
use crate::runtime::error::RuntimeError;
use crate::runtime::hardware_capability_commands::HardwareCapabilityCommandAccess;
use crate::runtime::intent_resolution::{IntentDecision, ReadConfidence};
use crate::runtime::machine_profile_runtime::MachineProfileAccess;
use crate::runtime::manager::RuntimeManager;
use crate::runtime::operation_registry::{OperationId, OperationSafety, operation_by_id};
use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
use crate::runtime::software_inventory_runtime::SoftwareInventoryAccess;
use crate::runtime::user_action_authority::{UserActionAuthorityError, authorize_user_action};
use crate::tools;

const CORRECTION_FOOTER: &str = "Were you looking for something else?";

pub fn dispatch_intent_decision(
    decision: IntentDecision,
    runtime: &mut RuntimeManager,
) -> Result<Option<String>, RuntimeError> {
    dispatch_intent_decision_inner(decision, None, runtime)
}

pub fn dispatch_intent_decision_for_turn(
    decision: IntentDecision,
    original_user_turn: &str,
    runtime: &mut RuntimeManager,
) -> Result<Option<String>, RuntimeError> {
    dispatch_intent_decision_inner(decision, Some(original_user_turn), runtime)
}

fn dispatch_intent_decision_inner(
    decision: IntentDecision,
    original_user_turn: Option<&str>,
    runtime: &mut RuntimeManager,
) -> Result<Option<String>, RuntimeError> {
    match decision {
        IntentDecision::Conversation => Ok(None),
        IntentDecision::RefuseMutation {
            suggested_command, ..
        } => Ok(Some(render_mutation_refusal(suggested_command.as_deref()))),
        IntentDecision::ExecuteRead {
            operation,
            confidence,
            ..
        } => {
            ensure_read_only(operation)?;
            let body = execute_read(operation, runtime)?;
            Ok(Some(render_interpreted_read(operation, confidence, &body)))
        }
        IntentDecision::ExecuteReadWithTarget {
            operation,
            target,
            confidence,
            ..
        } => {
            ensure_read_only(operation)?;
            let body = execute_targeted_read(operation, &target, runtime)?;
            Ok(Some(render_interpreted_read(operation, confidence, &body)))
        }
        IntentDecision::ExecuteUserAction {
            operation, target, ..
        } => {
            let turn = original_user_turn.ok_or_else(|| {
                RuntimeError::PermissionDenied(
                    "UserInitiatedAction requires the original human turn".to_string(),
                )
            })?;
            let action =
                authorize_user_action(operation, &target, turn).map_err(authority_error)?;
            let body = match operation {
                OperationId::ApplicationLaunch => runtime.application_launch(action)?,
                OperationId::GameLaunch => runtime.game_launch(action)?,
                _ => {
                    return Err(RuntimeError::PermissionDenied(
                        "registered UserInitiatedAction has no trusted consumer dispatcher"
                            .to_string(),
                    ));
                }
            };
            Ok(Some(format!(
                "I understood this as an explicit user action: {}\n\n{}\n\n{CORRECTION_FOOTER}",
                operation_by_id(operation).command_head,
                body.trim_end()
            )))
        }
    }
}

fn ensure_read_only(operation: OperationId) -> Result<(), RuntimeError> {
    let registered = operation_by_id(operation);
    if registered.safety != OperationSafety::ReadOnly {
        return Err(RuntimeError::PermissionDenied(format!(
            "Adaptive intent attempted to execute non-read-only operation '{}'",
            registered.command_head
        )));
    }
    Ok(())
}

fn render_interpreted_read(
    operation: OperationId,
    confidence: ReadConfidence,
    body: &str,
) -> String {
    let registered = operation_by_id(operation);
    let notice = match confidence {
        ReadConfidence::High => format!("I understood this as: {}", registered.command_head),
        ReadConfidence::Interpreted => {
            format!("I interpreted your request as: {}", registered.command_head)
        }
    };
    format!("{notice}\n\n{}\n\n{CORRECTION_FOOTER}", body.trim_end())
}

fn execute_targeted_read(
    operation: OperationId,
    target: &str,
    runtime: &mut RuntimeManager,
) -> Result<String, RuntimeError> {
    match operation {
        OperationId::ApplicationStatus => runtime.application_status(target),
        OperationId::GameStatus => runtime.game_status(target),
        _ => Err(RuntimeError::PermissionDenied(
            "targeted adaptive read is not registered for this operation".to_string(),
        )),
    }
}

pub(crate) fn execute_read(
    operation: OperationId,
    runtime: &mut RuntimeManager,
) -> Result<String, RuntimeError> {
    let output = match operation {
        OperationId::SystemStatus => {
            runtime.execute_read_only_query(ReadOnlyRuntimeQuery::SystemStatus)
        }
        OperationId::ResourceStatus => {
            runtime.execute_read_only_query(ReadOnlyRuntimeQuery::ResourceStatus)
        }
        OperationId::SchedulerStatus => {
            runtime.execute_read_only_query(ReadOnlyRuntimeQuery::SchedulerStatus)
        }
        OperationId::CapabilitiesList => {
            runtime.execute_read_only_query(ReadOnlyRuntimeQuery::CapabilitiesList)
        }
        OperationId::StateStatus => {
            runtime.execute_read_only_query(ReadOnlyRuntimeQuery::StateStatus)
        }
        OperationId::ConfigurationShow => {
            runtime.execute_read_only_query(ReadOnlyRuntimeQuery::ConfigurationShow)
        }
        OperationId::RecoveryStatus => {
            runtime.execute_read_only_query(ReadOnlyRuntimeQuery::RecoveryStatus)
        }
        OperationId::MachineStatus => runtime.machine_profile_status()?,
        OperationId::HardwareShow => {
            let mut report = runtime.machine_profile_show()?;
            let resource_report = crate::runtime::resource_monitor::ResourceMonitor::report(
                runtime.resource_manager(),
            );
            report.push_str(
                "\n\nRUNTIME MANAGED RESOURCE BUDGETS (BEAR Resource Manager)\n=========================================\n",
            );
            report.push_str("Note: Metrics below reflect BEAR internal allocation counters and budget ceilings, not raw hardware sensor readings.\n");
            report.push_str("Live measurements: unavailable (live dynamic hardware metrics unprivileged in DP1).\n");
            report.push_str(&resource_report);
            report
        }

        OperationId::HardwareChangeShow => runtime.machine_profile_pending_diff()?,
        OperationId::SoftwareStatus => runtime.software_inventory_status()?,
        OperationId::SoftwareShow => runtime.software_inventory_show()?,
        OperationId::SteamStatus => runtime.steam_status()?,
        OperationId::SteamLibraries => runtime.steam_libraries()?,
        OperationId::CapabilityStatus => runtime.capability_status()?,
        OperationId::CapabilityShow => runtime.capability_show()?,
        OperationId::CapabilityWorkloads => runtime.capability_workloads()?,
        OperationId::ResourcesStatus => runtime.capability_resources_status()?,
        OperationId::ResourcesProposal => runtime.capability_resource_proposal_show()?,
        OperationId::ProfileStatus => runtime.operating_profile_status()?,
        OperationId::ProfileRecommend => runtime.operating_profile_recommendation()?,
        OperationId::ProjectMemoryStatus => runtime.project_memory_status()?,
        OperationId::ProjectMemoryShow => {
            crate::runtime::project_awareness::render_development_project_awareness(runtime)
        }
        OperationId::ProjectMemoryArchive => runtime.project_memory_archive_view()?,
        OperationId::ProjectMemoryRoot => runtime.project_memory_root_status()?,
        OperationId::ProjectShow => {
            crate::runtime::project_awareness::render_development_project_awareness(runtime)
        }
        OperationId::TaskShow => format!(
            "Current task: {}",
            runtime
                .workspace_context()
                .current_task
                .as_deref()
                .unwrap_or("not set")
        ),
        OperationId::PlanShow => runtime
            .active_plan()
            .map(|plan| plan.render())
            .unwrap_or_else(|| "No active proposed plan.".to_string()),
        OperationId::ConversationStatus => render_conversation_status(runtime)?,
        OperationId::ToolsList => tools::render_tools(),
        OperationId::SystemCheck => tools::system::render_status(),
        OperationId::StateMemoryStatus => {
            runtime.execute_read_only_query(ReadOnlyRuntimeQuery::StateMemoryStatus)
        }
        OperationId::ModelsList => {
            crate::runtime::local_intelligence::inspect_local_intelligence(runtime).render()
        }
        OperationId::Help => crate::cli::help::render_truthful_capabilities(runtime),
        OperationId::ApplicationStatus
        | OperationId::GameStatus
        | OperationId::ApplicationLaunch
        | OperationId::GameLaunch
        | OperationId::ProjectSet
        | OperationId::ProjectClear
        | OperationId::TaskSet
        | OperationId::TaskClear
        | OperationId::PlanClear
        | OperationId::ConversationNew
        | OperationId::ProjectMemoryRemember
        | OperationId::ProjectMemorySupersede
        | OperationId::ProjectMemoryForget => {
            return Err(RuntimeError::PermissionDenied(
                "operation cannot be dispatched through the parameterless read path".to_string(),
            ));
        }
    };

    Ok(output)
}

fn authority_error(error: UserActionAuthorityError) -> RuntimeError {
    let message = match error {
        UserActionAuthorityError::OperationNotUserInitiatedAction => {
            "operation is not a registered UserInitiatedAction"
        }
        UserActionAuthorityError::MissingExplicitActionIntent => {
            "explicit action intent is absent from the original human turn"
        }
        UserActionAuthorityError::UngroundedTarget => {
            "action target is not grounded in the original human turn"
        }
        UserActionAuthorityError::UnsafeTarget => "unsafe target rejected before execution",
        UserActionAuthorityError::UnsafeExecutionMaterial => {
            "unsafe execution material rejected before execution"
        }
    };
    RuntimeError::PermissionDenied(message.to_string())
}

fn render_conversation_status(runtime: &RuntimeManager) -> Result<String, RuntimeError> {
    let status = runtime.ai_conversation_status()?;
    Ok(format!(
        "CONVERSATION STATUS\n\
=========================================\n\
  Session ID:       {}\n\
  Model:            {}\n\
  User Turns:       {}\n\
  Assistant Turns:  {}\n\
  History:          memory only\n\
=========================================",
        status.session_id, status.model, status.user_turns, status.assistant_turns
    ))
}

fn render_mutation_refusal(suggested_command: Option<&str>) -> String {
    let mut output = String::from(
        "I understood this as a request to change WorkbenchOS state.\n\n\
BEAR does not automatically execute inferred state-changing actions.",
    );

    if let Some(command) = suggested_command {
        output.push_str("\n\nSuggested exact command:\n");
        output.push_str(command);
    }

    output
}
