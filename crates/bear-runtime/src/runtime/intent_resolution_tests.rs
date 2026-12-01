#[cfg(test)]
mod tests {
    use crate::runtime::intent_resolution::{
        AI_READ_HIGH_CONFIDENCE, DETERMINISTIC_MIN_CONFIDENCE, DETERMINISTIC_MIN_MARGIN,
        IntentCandidate, IntentDecision, ReadConfidence, ResolutionSource, decide_intent,
        resolve_command_typo,
    };
    use crate::runtime::operation_registry::{OperationId, OperationSafety, operation_by_id};

    #[test]
    fn obvious_read_only_omission_resolves_offline() {
        let candidate = resolve_command_typo("emory.project.show").unwrap();
        assert_eq!(candidate.operation, OperationId::ProjectMemoryShow);
        assert_eq!(candidate.source, ResolutionSource::DeterministicTypo);
        assert!(candidate.confidence >= DETERMINISTIC_MIN_CONFIDENCE);
        assert_eq!(candidate.arguments, None);
        assert_eq!(
            operation_by_id(candidate.operation).safety,
            OperationSafety::ReadOnly
        );
    }

    #[test]
    fn adjacent_transposition_resolves_when_the_match_is_unique() {
        let candidate = resolve_command_typo("memory.project.shwo").unwrap();
        assert_eq!(candidate.operation, OperationId::ProjectMemoryShow);
        assert!(candidate.confidence >= DETERMINISTIC_MIN_CONFIDENCE);
    }

    #[test]
    fn software_read_typos_resolve_offline_but_refresh_does_not() {
        assert_eq!(
            resolve_command_typo("softwre.status").unwrap().operation,
            OperationId::SoftwareStatus
        );
        assert_eq!(
            resolve_command_typo("software.shwo").unwrap().operation,
            OperationId::SoftwareShow
        );
        assert_eq!(resolve_command_typo("software.refesh"), None);
    }

    #[test]
    fn parameterized_consumer_read_keeps_grounded_target() {
        let candidate = IntentCandidate {
            operation: OperationId::GameStatus,
            confidence: 95,
            source: ResolutionSource::AiClassifier,
            arguments: Some("Skyrim".to_string()),
        };
        assert!(matches!(
            decide_intent(candidate),
            IntentDecision::ExecuteReadWithTarget {
                operation: OperationId::GameStatus,
                target,
                ..
            } if target == "Skyrim"
        ));
    }

    #[test]
    fn parameterized_consumer_read_without_target_is_rejected() {
        assert!(matches!(
            decide_intent(IntentCandidate {
                operation: OperationId::ApplicationStatus,
                confidence: 95,
                source: ResolutionSource::AiClassifier,
                arguments: None,
            }),
            IntentDecision::Conversation
        ));
    }

    #[test]
    fn parameterless_read_rejects_arguments() {
        assert!(matches!(
            decide_intent(IntentCandidate {
                operation: OperationId::SteamStatus,
                confidence: 95,
                source: ResolutionSource::AiClassifier,
                arguments: Some("Steam".to_string()),
            }),
            IntentDecision::Conversation
        ));
    }

    #[test]
    fn user_action_candidate_carries_only_grounded_target_not_authority() {
        assert!(matches!(
            decide_intent(IntentCandidate {
                operation: OperationId::ApplicationLaunch,
                confidence: 100,
                source: ResolutionSource::AiClassifier,
                arguments: Some("Steam".to_string()),
            }),
            IntentDecision::ExecuteUserAction {
                operation: OperationId::ApplicationLaunch,
                target,
                source: ResolutionSource::AiClassifier,
            } if target == "Steam"
        ));
    }

    #[test]
    fn user_action_without_target_returns_to_conversation() {
        assert!(matches!(
            decide_intent(IntentCandidate {
                operation: OperationId::GameLaunch,
                confidence: 100,
                source: ResolutionSource::AiClassifier,
                arguments: None,
            }),
            IntentDecision::Conversation
        ));
    }

    #[test]
    fn deterministic_typo_never_authorizes_user_action() {
        let candidate =
            resolve_command_typo("application.lauch Steam").expect("close typo should classify");
        assert_eq!(candidate.operation, OperationId::ApplicationLaunch);
        assert!(matches!(
            decide_intent(candidate),
            IntentDecision::Conversation
        ));
    }

    #[test]
    fn unrelated_prose_and_parameterless_read_arguments_do_not_resolve() {
        assert_eq!(resolve_command_typo("tell me a story"), None);
        assert_eq!(resolve_command_typo("memory.project.shwo now"), None);
    }

    #[test]
    fn oversized_command_heads_and_arguments_are_rejected_before_matching() {
        let oversized_head = format!("memory.{}", "x".repeat(200));
        let oversized_arguments = format!("memory.project.forgt {}", "x".repeat(1_100));
        assert_eq!(resolve_command_typo(&oversized_head), None);
        assert_eq!(resolve_command_typo(&oversized_arguments), None);
    }

    #[test]
    fn control_characters_in_offline_arguments_are_rejected() {
        assert_eq!(
            resolve_command_typo("memory.project.forgt memory-000001\nextra"),
            None
        );
    }

    #[test]
    fn obvious_mutation_typo_is_classified_with_grounded_arguments() {
        let candidate = resolve_command_typo("memory.project.forgt memory-000001").unwrap();
        assert_eq!(candidate.operation, OperationId::ProjectMemoryForget);
        assert_eq!(candidate.source, ResolutionSource::DeterministicTypo);
        assert_eq!(candidate.arguments.as_deref(), Some("memory-000001"));
        assert_eq!(
            operation_by_id(candidate.operation).safety,
            OperationSafety::Mutation
        );
    }

    #[test]
    fn mutation_typo_without_arguments_is_still_classified_for_safe_refusal() {
        let candidate = resolve_command_typo("memory.project.forgt").unwrap();
        assert_eq!(candidate.operation, OperationId::ProjectMemoryForget);
        assert_eq!(candidate.arguments, None);
    }

    #[test]
    fn near_tied_candidates_do_not_auto_resolve() {
        assert_eq!(DETERMINISTIC_MIN_MARGIN, 8);
        assert_eq!(resolve_command_typo("memory.project.froget"), None);
    }

    #[test]
    fn matching_is_case_insensitive_and_trims_outer_whitespace() {
        let candidate = resolve_command_typo("  EMORY.PROJECT.SHOW  ").unwrap();
        assert_eq!(candidate.operation, OperationId::ProjectMemoryShow);
        assert_eq!(candidate.arguments, None);
    }

    #[test]
    fn ai_read_confidence_boundaries_are_exact() {
        assert!(matches!(read_decision(69), IntentDecision::Conversation));
        assert!(matches!(
            read_decision(70),
            IntentDecision::ExecuteRead {
                confidence: ReadConfidence::Interpreted,
                ..
            }
        ));
        assert!(matches!(
            read_decision(84),
            IntentDecision::ExecuteRead {
                confidence: ReadConfidence::Interpreted,
                ..
            }
        ));
        assert_eq!(AI_READ_HIGH_CONFIDENCE, 85);
        assert!(matches!(
            read_decision(85),
            IntentDecision::ExecuteRead {
                confidence: ReadConfidence::High,
                ..
            }
        ));
        assert!(matches!(
            read_decision(100),
            IntentDecision::ExecuteRead {
                confidence: ReadConfidence::High,
                ..
            }
        ));
    }

    #[test]
    fn deterministic_read_is_always_high_after_matcher_acceptance() {
        let decision = decide_intent(resolve_command_typo("emory.project.show").unwrap());
        assert!(matches!(
            decision,
            IntentDecision::ExecuteRead {
                operation: OperationId::ProjectMemoryShow,
                confidence: ReadConfidence::High,
                source: ResolutionSource::DeterministicTypo,
            }
        ));
    }

    #[test]
    fn no_confidence_score_executes_a_mutation() {
        for confidence in [70, 84, 85, 100] {
            assert!(matches!(
                mutation_decision(OperationId::ProjectClear, confidence, None),
                IntentDecision::RefuseMutation {
                    operation: OperationId::ProjectClear,
                    ..
                }
            ));
        }
    }

    #[test]
    fn low_confidence_mutation_returns_to_conversation() {
        assert!(matches!(
            mutation_decision(OperationId::ProjectClear, 69, None),
            IntentDecision::Conversation
        ));
    }

    #[test]
    fn grounded_workspace_mutations_receive_exact_suggestions() {
        assert_suggestion(
            OperationId::ProjectSet,
            Some(" WorkbenchOS "),
            Some("project.set WorkbenchOS"),
        );
        assert_suggestion(
            OperationId::TaskSet,
            Some("Implement resolver"),
            Some("task.set Implement resolver"),
        );
        assert_suggestion(OperationId::ProjectClear, None, Some("project.clear"));
        assert_suggestion(OperationId::TaskClear, None, Some("task.clear"));
        assert_suggestion(OperationId::PlanClear, None, Some("plan.clear"));
        assert_suggestion(OperationId::ConversationNew, None, Some("conversation.new"));
    }

    #[test]
    fn grounded_project_memory_mutations_receive_exact_suggestions() {
        assert_suggestion(
            OperationId::ProjectMemoryForget,
            Some("memory-000001"),
            Some("memory.project.forget memory-000001"),
        );
        assert_suggestion(
            OperationId::ProjectMemoryRemember,
            Some("architecture Use central storage"),
            Some("memory.project.remember architecture Use central storage"),
        );
        assert_suggestion(
            OperationId::ProjectMemorySupersede,
            Some("memory-000001 architecture Use versioned storage"),
            Some("memory.project.supersede memory-000001 architecture Use versioned storage"),
        );
    }

    #[test]
    fn invalid_or_missing_mutation_arguments_are_never_invented() {
        for (operation, arguments) in [
            (OperationId::ProjectSet, None),
            (OperationId::TaskSet, Some("\n")),
            (OperationId::ProjectClear, Some("unexpected")),
            (OperationId::ProjectMemoryForget, Some("memory-one")),
            (OperationId::ProjectMemoryRemember, Some("unknown content")),
            (
                OperationId::ProjectMemorySupersede,
                Some("memory-000001 unknown replacement"),
            ),
            (
                OperationId::ProjectMemoryRemember,
                Some("architecture first line\nsecond line"),
            ),
        ] {
            assert_suggestion(operation, arguments, None);
        }
    }

    #[test]
    fn invalid_confidence_is_rejected() {
        assert!(matches!(
            decide_intent(IntentCandidate {
                operation: OperationId::ProjectMemoryShow,
                confidence: 101,
                source: ResolutionSource::AiClassifier,
                arguments: None,
            }),
            IntentDecision::Conversation
        ));
    }

    fn read_decision(confidence: u8) -> IntentDecision {
        decide_intent(IntentCandidate {
            operation: OperationId::ProjectMemoryShow,
            confidence,
            source: ResolutionSource::AiClassifier,
            arguments: None,
        })
    }

    fn mutation_decision(
        operation: OperationId,
        confidence: u8,
        arguments: Option<&str>,
    ) -> IntentDecision {
        decide_intent(IntentCandidate {
            operation,
            confidence,
            source: ResolutionSource::AiClassifier,
            arguments: arguments.map(str::to_string),
        })
    }

    fn assert_suggestion(operation: OperationId, arguments: Option<&str>, expected: Option<&str>) {
        let decision = mutation_decision(operation, 95, arguments);
        let IntentDecision::RefuseMutation {
            suggested_command, ..
        } = decision
        else {
            panic!("mutation must be refused");
        };
        assert_eq!(suggested_command.as_deref(), expected);
    }
}
