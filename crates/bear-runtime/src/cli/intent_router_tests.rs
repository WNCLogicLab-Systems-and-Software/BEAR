#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::ai::provider::{AIProvider, MockAIProvider};
    use crate::ai::service::AIService;
    use crate::cli::ai_command::AICommand;
    use crate::cli::intent_router::{
        HybridRoute, SurfaceRoute, route_ai_input, route_surface_ai_input,
    };
    use crate::runtime::database::FileStateStorage;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::manager::RuntimeManager;

    #[test]
    fn offline_typo_resolution_runs_before_provider_classification() {
        let provider = UnavailableCountingProvider::default();
        let (mut runtime, storage_root) = isolated_runtime("offline-typo");

        let route = route_ai_input(
            AICommand::new("emory.project.show"),
            &mut runtime,
            &provider,
        );

        let HybridRoute::Handled(output) = route else {
            panic!("typo should have been handled offline");
        };
        assert!(output.contains("I understood this as: memory.project.show"));
        assert!(output.contains("No approved project memory"));
        assert_eq!(provider.health_checks.load(Ordering::Relaxed), 0);

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn offline_mutation_typo_is_refused_without_model_or_state_change() {
        let provider = UnavailableCountingProvider::default();
        let (mut runtime, storage_root) = isolated_runtime("offline-mutation");
        let workspace_before = runtime.workspace_context().clone();

        let route = route_ai_input(
            AICommand::new("memory.project.forgt memory-000001"),
            &mut runtime,
            &provider,
        );

        let HybridRoute::Handled(output) = route else {
            panic!("mutation typo should have been refused offline");
        };
        assert!(output.contains("does not automatically execute"));
        assert!(output.contains("memory.project.forget memory-000001"));
        assert_eq!(provider.health_checks.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.workspace_context(), &workspace_before);
        assert!(runtime.project_memory().is_none());
        assert!(runtime.pending_approval().is_none());

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn phase23_authority_queries_resolve_before_provider_classification() {
        for request in [
            "show the authoritative hardware capability profile",
            "show workload readiness for this computer",
            "show the current approved resource authority",
            "show the pending resource budget proposal",
            "show the operating profile status",
        ] {
            let provider = UnavailableCountingProvider::default();
            let (mut runtime, storage_root) = isolated_runtime("phase23-authority");
            let route = route_ai_input(AICommand::new(request), &mut runtime, &provider);
            assert!(
                matches!(route, HybridRoute::Handled(_)),
                "{request} must resolve through BEAR before AI classification"
            );
            assert_eq!(provider.health_checks.load(Ordering::Relaxed), 0);
            fs::remove_dir_all(storage_root).unwrap();
        }
    }

    #[test]
    fn surface_explicit_action_requests_fail_closed_when_classifier_is_unavailable() {
        for request in [
            "Open Steam for me.",
            "Launch Skyrim",
            "Please start Firefox",
            "Can you open Steam?",
        ] {
            let provider = UnavailableCountingProvider::default();
            let (mut runtime, storage_root) = isolated_runtime("surface-action-failclosed");

            let route = route_surface_ai_input(AICommand::new(request), &mut runtime, &provider);

            assert_eq!(
                route,
                SurfaceRoute::EffectDeniedUnclassified,
                "{request} must fail closed at the Surface boundary"
            );
            assert_eq!(
                provider.health_checks.load(Ordering::Relaxed),
                1,
                "{request} should fail closed after classifier unavailability"
            );

            fs::remove_dir_all(storage_root).unwrap();
        }
    }

    #[test]
    fn surface_negative_or_conversational_action_words_do_not_trigger_fail_closed_fallback() {
        for request in [
            "Do not launch Steam",
            "How do I run unit tests?",
            "Why won't Steam open?",
        ] {
            let provider = UnavailableCountingProvider::default();
            let (mut runtime, storage_root) = isolated_runtime("surface-action-conversation");
            let command = AICommand::new(request);

            assert_eq!(
                route_surface_ai_input(command.clone(), &mut runtime, &provider),
                SurfaceRoute::Conversation(command),
                "{request} must remain eligible for ordinary conversation"
            );
            assert_eq!(
                provider.health_checks.load(Ordering::Relaxed),
                1,
                "{request} should reach normal classifier fallback"
            );

            fs::remove_dir_all(storage_root).unwrap();
        }
    }

    #[test]
    fn natural_language_read_uses_registered_ai_candidate() {
        let provider = MockAIProvider::new(
            r#"{"operation":"project_memory_show","confidence":91,"arguments":null}"#,
        );
        let (mut runtime, storage_root) = isolated_runtime("natural-read");

        let route = route_ai_input(
            AICommand::new("what does this project remember?"),
            &mut runtime,
            &provider,
        );

        let HybridRoute::Handled(output) = route else {
            panic!("registered read should have been handled");
        };
        assert!(output.contains("I understood this as: memory.project.show"));
        assert!(output.contains("No approved project memory"));
        assert!(output.ends_with("Were you looking for something else?"));

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn medium_confidence_read_is_handled_with_interpretation_wording() {
        let provider =
            MockAIProvider::new(r#"{"operation":"project_show","confidence":70,"arguments":null}"#);
        let (mut runtime, storage_root) = isolated_runtime("medium-read");

        let route = route_ai_input(
            AICommand::new("which project are we using?"),
            &mut runtime,
            &provider,
        );

        let HybridRoute::Handled(output) = route else {
            panic!("medium-confidence read should be handled");
        };
        assert!(output.starts_with("I interpreted your request as: project.show"));
        assert!(output.contains("Active project: not set"));

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn low_confidence_classification_returns_to_conversation() {
        let provider = MockAIProvider::new(
            r#"{"operation":"project_memory_show","confidence":69,"arguments":null}"#,
        );
        let (mut runtime, storage_root) = isolated_runtime("low-confidence");
        let command = AICommand::new("maybe something about memory");

        assert_eq!(
            route_ai_input(command.clone(), &mut runtime, &provider),
            HybridRoute::Conversation(command)
        );

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn unavailable_provider_returns_ordinary_language_to_conversation() {
        let provider = UnavailableCountingProvider::default();
        let (mut runtime, storage_root) = isolated_runtime("provider-unavailable");
        let command = AICommand::new("explain the scheduler architecture");

        assert_eq!(
            route_ai_input(command.clone(), &mut runtime, &provider),
            HybridRoute::Conversation(command)
        );
        assert_eq!(provider.health_checks.load(Ordering::Relaxed), 1);

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn inferred_mutation_is_refused_without_creating_an_approval() {
        let provider = MockAIProvider::new(
            r#"{"operation":"project_memory_forget","confidence":96,"arguments":"memory-000001"}"#,
        );
        let (mut runtime, storage_root) = isolated_runtime("mutation-refusal");
        let workspace_before = runtime.workspace_context().clone();

        let route = route_ai_input(
            AICommand::new("forget memory-000001"),
            &mut runtime,
            &provider,
        );

        let HybridRoute::Handled(output) = route else {
            panic!("mutation should have been refused");
        };
        assert!(output.contains("does not automatically execute"));
        assert!(output.contains("memory.project.forget memory-000001"));
        assert_eq!(runtime.workspace_context(), &workspace_before);
        assert!(runtime.project_memory().is_none());
        assert!(runtime.pending_approval().is_none());

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn negative_human_language_cannot_authorize_ai_proposed_consumer_launches() {
        for (response, turn) in [
            (
                r#"{"operation":"application_launch","confidence":100,"arguments":"Steam"}"#,
                "Do not launch Steam",
            ),
            (
                r#"{"operation":"game_launch","confidence":100,"arguments":"Skyrim"}"#,
                "Do not launch Skyrim",
            ),
        ] {
            let provider = MockAIProvider::new(response);
            let (mut runtime, storage_root) = isolated_runtime("negative-launch");

            let route = route_ai_input(AICommand::new(turn), &mut runtime, &provider);

            let HybridRoute::Handled(output) = route else {
                panic!("negative launch language must fail closed");
            };
            assert!(output.contains("Unable to execute the interpreted BEAR operation"));
            assert!(output.contains("explicit action intent"));

            fs::remove_dir_all(storage_root).unwrap();
        }
    }

    #[test]
    fn handled_read_does_not_change_ai_conversation_history() {
        let classifier =
            MockAIProvider::new(r#"{"operation":"project_show","confidence":95,"arguments":null}"#);
        let (mut runtime, storage_root) = isolated_runtime("history");
        runtime.register(Box::new(AIService::new(Arc::new(MockAIProvider::new(
            "conversation",
        )))));
        let before = runtime.ai_conversation_status().unwrap();

        let route = route_ai_input(
            AICommand::new("show the active project"),
            &mut runtime,
            &classifier,
        );

        assert!(matches!(route, HybridRoute::Handled(_)));
        let after = runtime.ai_conversation_status().unwrap();
        assert_eq!(before.user_turns, after.user_turns);
        assert_eq!(before.assistant_turns, after.assistant_turns);
        assert_eq!(before.session_id, after.session_id);

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn selected_real_handler_error_is_handled_without_ai_fallback() {
        let provider = MockAIProvider::new(
            r#"{"operation":"conversation_status","confidence":95,"arguments":null}"#,
        );
        let (mut runtime, storage_root) = isolated_runtime("handler-error");

        let route = route_ai_input(
            AICommand::new("show conversation status"),
            &mut runtime,
            &provider,
        );

        let HybridRoute::Handled(output) = route else {
            panic!("selected handler error must not fall through to conversation");
        };
        assert!(output.contains("Unable to execute the interpreted BEAR operation"));
        assert!(output.contains("AI service is not registered"));

        fs::remove_dir_all(storage_root).unwrap();
    }

    fn isolated_runtime(label: &str) -> (RuntimeManager, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "workbenchos-intent-router-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        (
            RuntimeManager::with_storage(Box::new(FileStateStorage::new(&root))),
            root,
        )
    }

    #[derive(Default)]
    struct UnavailableCountingProvider {
        health_checks: AtomicUsize,
    }

    impl AIProvider for UnavailableCountingProvider {
        fn generate(&self, _prompt: &str) -> Result<String, RuntimeError> {
            panic!("generate must not run for an unavailable provider")
        }

        fn model_name(&self) -> &str {
            "unavailable"
        }

        fn health_check(&self) -> bool {
            self.health_checks.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}
