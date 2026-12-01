use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::ai::provider::SharedAIProvider;
use crate::ai::response::AIResponse;
use crate::ai::service::AIService;
use crate::cli::ai_command::{AICommand, AICommandError, build_runtime_request, format_response};
use crate::cli::input::CliInput;
use crate::runtime::capability_context::build_capability_context;
use crate::runtime::error::RuntimeError;
use crate::runtime::manager::RuntimeManager;
use crate::runtime::pending_approval::{
    render_approval_outcome, render_pending_approval, render_rejected_approval,
};
use crate::runtime::project_memory::{MemorySource, ProjectMemoryMutation, ProjectMemoryProposal};
use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Parse an interactive AI command entered by the user.
pub fn parse_ai_command(input: &str) -> Result<AICommand, AICommandError> {
    AICommand::from_input(input)
}

/// Route a parsed command through the runtime-owned AI service.
pub fn process_command(
    command: &AICommand,
    runtime: &mut RuntimeManager,
) -> Result<String, AICommandError> {
    let request = build_runtime_request(command, next_request_id());
    let response = runtime
        .submit_ai_request(request)
        .map_err(AICommandError::Runtime)?;

    Ok(format_response(&response))
}

/// Route one exact project-memory CLI command through the approval boundary.
pub fn process_project_memory_cli_input(
    input: CliInput,
    runtime: &mut RuntimeManager,
) -> Result<String, RuntimeError> {
    let proposal = match input {
        CliInput::MemoryProjectStatus => return runtime.project_memory_status(),
        CliInput::MemoryProjectShow => return runtime.project_memory_active_view(),
        CliInput::MemoryProjectArchive => return runtime.project_memory_archive_view(),
        CliInput::MemoryProjectRoot => return runtime.project_memory_root_status(),
        CliInput::MemoryProjectRemember { kind, content } => ProjectMemoryProposal {
            mutation: ProjectMemoryMutation::Remember { kind, content },
            source: MemorySource::ExplicitUserCommand,
        },
        CliInput::MemoryProjectSupersede {
            memory_id,
            kind,
            content,
        } => ProjectMemoryProposal {
            mutation: ProjectMemoryMutation::Supersede {
                memory_id,
                kind,
                content,
            },
            source: MemorySource::ExplicitUserCommand,
        },
        CliInput::MemoryProjectForget { memory_id } => ProjectMemoryProposal {
            mutation: ProjectMemoryMutation::Forget { memory_id },
            source: MemorySource::ExplicitUserCommand,
        },
        _ => {
            return Err(RuntimeError::InvalidConfiguration(
                "Expected a project-memory CLI command".to_string(),
            ));
        }
    };

    runtime.propose_project_memory(proposal)?;
    runtime
        .pending_approval()
        .map(render_pending_approval)
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "Project-memory proposal did not create an approval".to_string(),
            )
        })
}

/// Apply an explicit yes/no response to the one unified pending approval.
pub fn process_pending_approval_input(
    input: &str,
    runtime: &mut RuntimeManager,
) -> Result<String, RuntimeError> {
    if input.trim().eq_ignore_ascii_case("yes") {
        let Some(outcome) = runtime.accept_pending_approval()? else {
            return Ok("No approval is pending.".to_string());
        };

        let mut output = render_approval_outcome(&outcome);
        if let Some(next) = runtime.pending_approval() {
            output.push_str("\n\n");
            output.push_str(&render_pending_approval(next));
        }
        return Ok(output);
    }

    if input.trim().eq_ignore_ascii_case("no") {
        return Ok(runtime
            .reject_pending_approval()
            .as_ref()
            .map(render_rejected_approval)
            .unwrap_or_else(|| "No approval is pending.".to_string()));
    }

    Err(RuntimeError::InvalidConfiguration(
        "Approval response must be yes or no".to_string(),
    ))
}

/// Preflight, optionally observe approved runtime state, inject layered context,
/// and stream one transactional AI turn.
pub fn process_streaming_ai_turn<W: Write>(
    command: &AICommand,
    runtime: &mut RuntimeManager,
    writer: &mut W,
) -> Result<AIResponse, AICommandError> {
    let mut runtime_context = runtime.build_ai_runtime_context()?;
    if let Some(capability_context) = build_capability_context(runtime)? {
        runtime_context.push_str("\n\n");
        runtime_context.push_str(&capability_context);
    }
    let preflight = runtime
        .preflight_ai_turn_with_context(&command.request, &runtime_context)
        .unwrap_or_default();
    let observation = preflight.query.map(|query| {
        let output = runtime.execute_read_only_query(query);
        format_runtime_observation(query, &output)
    });

    let model = runtime.ai_model_name()?.to_string();
    write!(writer, "AIResponse[{model}]: ")?;
    writer.flush()?;

    let conversation_checkpoint = runtime.ai_conversation_checkpoint()?;
    let request = build_runtime_request(command, next_request_id());
    let mut output_error: Option<String> = None;
    let mut on_chunk = |chunk: &str| {
        if output_error.is_some() {
            return;
        }
        if let Err(error) = writer
            .write_all(chunk.as_bytes())
            .and_then(|_| writer.flush())
        {
            output_error = Some(error.to_string());
        }
    };

    let response = runtime.stream_ai_conversation_with_context(
        request,
        runtime_context,
        observation,
        &mut on_chunk,
    )?;
    if let Some(error) = output_error {
        runtime.restore_ai_conversation(conversation_checkpoint)?;
        return Err(AICommandError::Output(error));
    }

    let approval_lane_open = runtime.pending_approval().is_none();
    if approval_lane_open {
        if let Some(suggestion) = preflight.suggestion {
            runtime.set_pending_workspace_suggestion(suggestion);
        } else if let Some(proposal) = preflight.memory_proposal {
            runtime
                .propose_project_memory(proposal)
                .map_err(AICommandError::Runtime)?;
        }
    }

    if let Some(candidate) = preflight.plan_candidate {
        runtime
            .propose_plan(candidate)
            .map_err(AICommandError::Runtime)?;
    }

    Ok(response)
}

pub fn process_command_with_provider(
    command: &AICommand,
    provider: SharedAIProvider,
) -> Result<AIResponse, AICommandError> {
    let mut service = AIService::new(provider);
    let request = build_runtime_request(command, next_request_id());
    service
        .process_request(request)
        .map_err(AICommandError::Runtime)
}

fn format_runtime_observation(query: ReadOnlyRuntimeQuery, output: &str) -> String {
    format!(
        "WorkbenchOS executed the approved read-only query `{}`.\nUse this result when answering the user:\n{}",
        query.command(),
        output
    )
}

fn next_request_id() -> String {
    let sequence = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    format!("cli-{sequence}")
}
