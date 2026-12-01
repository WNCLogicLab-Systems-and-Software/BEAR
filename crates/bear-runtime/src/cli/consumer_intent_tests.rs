#[cfg(test)]
mod tests {
    use crate::ai::provider::MockAIProvider;
    use crate::cli::ai_command::AICommand;
    use crate::cli::intent_dispatch::dispatch_intent_decision_for_turn;
    use crate::cli::intent_router::{HybridRoute, route_ai_input};
    use crate::runtime::intent_resolution::{IntentDecision, ResolutionSource};
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::operation_registry::OperationId;

    #[test]
    fn wrong_high_confidence_launch_classification_cannot_authorize_presence_question() {
        let mut runtime = RuntimeManager::new();
        let decision = IntentDecision::ExecuteUserAction {
            operation: OperationId::ApplicationLaunch,
            target: "Steam".to_string(),
            source: ResolutionSource::AiClassifier,
        };

        let error = dispatch_intent_decision_for_turn(decision, "Do I have Steam?", &mut runtime)
            .expect_err("presence question must not authorize launch");

        assert!(error.to_string().contains("explicit action intent"));
    }

    #[test]
    fn unsafe_path_target_is_rejected_before_runtime_launch_resolution() {
        let mut runtime = RuntimeManager::new();
        let decision = IntentDecision::ExecuteUserAction {
            operation: OperationId::ApplicationLaunch,
            target: "/tmp/evil".to_string(),
            source: ResolutionSource::AiClassifier,
        };

        let error = dispatch_intent_decision_for_turn(decision, "Run /tmp/evil", &mut runtime)
            .expect_err("path target must fail closed");

        assert!(error.to_string().contains("unsafe target"));
        assert!(!error.to_string().contains("consumer capability service"));
    }

    #[test]
    fn launch_options_are_rejected_before_game_inventory_or_launcher() {
        let mut runtime = RuntimeManager::new();
        let decision = IntentDecision::ExecuteUserAction {
            operation: OperationId::GameLaunch,
            target: "Skyrim".to_string(),
            source: ResolutionSource::AiClassifier,
        };

        let error = dispatch_intent_decision_for_turn(
            decision,
            "Launch Skyrim with --some-option",
            &mut runtime,
        )
        .expect_err("arbitrary options must fail closed");

        assert!(error.to_string().contains("unsafe execution material"));
    }

    #[test]
    fn router_passes_original_human_turn_to_action_gate() {
        let provider = MockAIProvider::new(
            r#"{"operation":"application_launch","confidence":100,"arguments":"Steam"}"#,
        );
        let mut runtime = RuntimeManager::new();

        let route = route_ai_input(AICommand::new("Do I have Steam?"), &mut runtime, &provider);

        assert!(matches!(
            route,
            HybridRoute::Handled(output) if output.contains("explicit action intent")
        ));
    }

    #[test]
    fn valid_explicit_action_passes_authority_gate_before_runtime_dependency_error() {
        let provider = MockAIProvider::new(
            r#"{"operation":"application_launch","confidence":95,"arguments":"Steam"}"#,
        );
        let mut runtime = RuntimeManager::new();

        let route = route_ai_input(
            AICommand::new("Open Steam for me."),
            &mut runtime,
            &provider,
        );

        assert!(matches!(
            route,
            HybridRoute::Handled(output)
                if output.contains("Software inventory service is not registered")
        ));
    }
}
