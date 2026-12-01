use crate::ai::intent_classifier::classify_registered_intent;
use crate::ai::provider::AIProvider;
use crate::cli::ai_command::AICommand;
use crate::cli::intent_dispatch::{dispatch_intent_decision, dispatch_intent_decision_for_turn};
use crate::runtime::intent_resolution::{
    IntentCandidate, IntentDecision, decide_intent, resolve_command_typo, resolve_registered_alias,
};
use crate::runtime::manager::RuntimeManager;
use crate::runtime::operation_registry::OperationId;
use crate::runtime::user_action_authority::is_explicit_surface_action_request;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HybridRoute {
    Handled(String),
    Conversation(AICommand),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SurfaceRoute {
    Handled(String),
    Conversation(AICommand),
    EffectDenied { operation: OperationId },
    EffectDeniedUnclassified,
}

pub fn route_ai_input(
    command: AICommand,
    runtime: &mut RuntimeManager,
    provider: &dyn AIProvider,
) -> HybridRoute {
    if let Some(candidate) = resolve_command_typo(&command.request) {
        return route_candidate(candidate, command, runtime);
    }

    if let Some(candidate) = resolve_registered_alias(&command.request) {
        return route_candidate(candidate, command, runtime);
    }

    match classify_registered_intent(provider, &command.request) {
        Ok(Some(candidate)) => route_candidate(candidate, command, runtime),
        Ok(None) | Err(_) => HybridRoute::Conversation(command),
    }
}

pub fn route_surface_ai_input(
    command: AICommand,
    runtime: &mut RuntimeManager,
    provider: &dyn AIProvider,
) -> SurfaceRoute {
    if let Some(candidate) = resolve_command_typo(&command.request) {
        return route_surface_candidate(candidate, command, runtime);
    }

    if let Some(candidate) = resolve_registered_alias(&command.request) {
        return route_surface_candidate(candidate, command, runtime);
    }

    let fail_closed_action = is_explicit_surface_action_request(&command.request);

    match classify_registered_intent(provider, &command.request) {
        Ok(Some(candidate)) => {
            let route = route_surface_candidate(candidate, command, runtime);
            if fail_closed_action && matches!(route, SurfaceRoute::Conversation(_)) {
                SurfaceRoute::EffectDeniedUnclassified
            } else {
                route
            }
        }
        Ok(None) | Err(_) if fail_closed_action => SurfaceRoute::EffectDeniedUnclassified,
        Ok(None) | Err(_) => SurfaceRoute::Conversation(command),
    }
}

fn route_candidate(
    candidate: IntentCandidate,
    command: AICommand,
    runtime: &mut RuntimeManager,
) -> HybridRoute {
    let original_user_turn = command.request.clone();
    match dispatch_intent_decision_for_turn(decide_intent(candidate), &original_user_turn, runtime)
    {
        Ok(Some(output)) => HybridRoute::Handled(output),
        Ok(None) => HybridRoute::Conversation(command),
        Err(error) => HybridRoute::Handled(format!(
            "Unable to execute the interpreted BEAR operation: {error}"
        )),
    }
}

fn route_surface_candidate(
    candidate: IntentCandidate,
    command: AICommand,
    runtime: &mut RuntimeManager,
) -> SurfaceRoute {
    let decision = decide_intent(candidate);

    match decision {
        IntentDecision::ExecuteUserAction { operation, .. }
        | IntentDecision::RefuseMutation { operation, .. } => {
            SurfaceRoute::EffectDenied { operation }
        }
        IntentDecision::Conversation => SurfaceRoute::Conversation(command),
        read_only_decision @ IntentDecision::ExecuteRead { .. }
        | read_only_decision @ IntentDecision::ExecuteReadWithTarget { .. } => {
            match dispatch_intent_decision(read_only_decision, runtime) {
                Ok(Some(output)) => SurfaceRoute::Handled(output),
                Ok(None) => SurfaceRoute::Conversation(command),
                Err(error) => SurfaceRoute::Handled(format!(
                    "Unable to execute the interpreted BEAR operation: {error}"
                )),
            }
        }
    }
}
