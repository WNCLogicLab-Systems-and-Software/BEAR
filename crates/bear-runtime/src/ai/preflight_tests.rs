#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::ai::provider::{AIProvider, AITurnPreflight, MockAIProvider};
    use crate::ai::service::AIService;
    use crate::runtime::plan::{PermissionLevel, PlanCandidate, PlanStep};
    use crate::runtime::project_memory::{
        MemorySource, ProjectMemoryKind, ProjectMemoryMutation, ProjectMemoryProposal,
    };
    use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
    use crate::runtime::workspace_context::{WorkspaceField, WorkspaceSuggestion};

    fn candidate(goal: &str, steps: &[&str]) -> PlanCandidate {
        PlanCandidate::minimal(
            goal,
            steps
                .iter()
                .enumerate()
                .map(|(index, description)| {
                    PlanStep::new((index + 1) as u32, description, None, PermissionLevel::Safe)
                        .unwrap()
                })
                .collect(),
        )
        .unwrap()
    }

    fn remember(kind: ProjectMemoryKind, content: &str) -> ProjectMemoryProposal {
        ProjectMemoryProposal {
            mutation: ProjectMemoryMutation::Remember {
                kind,
                content: content.to_string(),
            },
            source: MemorySource::AiSuggestedAndApproved,
        }
    }

    fn supersede(memory_id: &str, kind: ProjectMemoryKind, content: &str) -> ProjectMemoryProposal {
        ProjectMemoryProposal {
            mutation: ProjectMemoryMutation::Supersede {
                memory_id: memory_id.to_string(),
                kind,
                content: content.to_string(),
            },
            source: MemorySource::AiSuggestedAndApproved,
        }
    }

    #[test]
    fn mock_preflight_can_return_query_and_workspace_suggestion() {
        let expected = AITurnPreflight {
            query: Some(ReadOnlyRuntimeQuery::SystemStatus),
            suggestion: Some(
                WorkspaceSuggestion::new(
                    WorkspaceField::Task,
                    "Implement Phase 4.4 runtime context",
                )
                .unwrap(),
            ),
            plan_candidate: None,
            memory_proposal: None,
        };
        let provider =
            MockAIProvider::scripted_preflight(expected.clone(), vec!["ready".to_string()]);

        let actual = provider.preflight("continue implementing context").unwrap();

        assert_eq!(actual, expected);
    }

    #[test]
    fn provider_default_preflight_preserves_query_only_compatibility() {
        let provider = MockAIProvider::scripted(
            Some(ReadOnlyRuntimeQuery::ResourceStatus),
            vec!["healthy".to_string()],
        );

        let actual = provider.preflight("check resources").unwrap();

        assert_eq!(
            actual,
            AITurnPreflight {
                query: Some(ReadOnlyRuntimeQuery::ResourceStatus),
                suggestion: None,
                plan_candidate: None,
                memory_proposal: None,
            }
        );
    }

    #[test]
    fn ai_service_drops_workspace_suggestion_not_grounded_in_user_text() {
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: Some(ReadOnlyRuntimeQuery::SystemStatus),
                suggestion: Some(
                    WorkspaceSuggestion::new(WorkspaceField::Project, "ProjectName").unwrap(),
                ),
                plan_candidate: None,
                memory_proposal: None,
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));

        let actual = service
            .preflight(
                "What system are you running inside, and what project and task are currently active?",
            )
            .unwrap();

        assert_eq!(actual.query, Some(ReadOnlyRuntimeQuery::SystemStatus));
        assert_eq!(actual.suggestion, None);
    }

    #[test]
    fn ai_service_keeps_workspace_suggestion_copied_from_user_text() {
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: Some(
                    WorkspaceSuggestion::new(
                        WorkspaceField::Task,
                        "Prepare and review the Phase 4.4 pull request",
                    )
                    .unwrap(),
                ),
                plan_candidate: None,
                memory_proposal: None,
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));

        let actual = service
            .preflight(
                "Suggest changing my current task to Prepare and review the Phase 4.4 pull request.",
            )
            .unwrap();

        assert_eq!(
            actual.suggestion,
            Some(
                WorkspaceSuggestion::new(
                    WorkspaceField::Task,
                    "Prepare and review the Phase 4.4 pull request",
                )
                .unwrap(),
            )
        );
    }

    #[test]
    fn ai_service_drops_plan_when_any_goal_or_step_is_not_grounded() {
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: Some(candidate(
                    "Prepare Phase 5",
                    &["Inspect the repository", "Delete every backup"],
                )),
                memory_proposal: None,
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));

        let actual = service
            .preflight("Prepare Phase 5 by inspecting the repository")
            .unwrap();

        assert_eq!(actual.plan_candidate, None);
    }

    #[test]
    fn ai_service_keeps_fully_grounded_plan_candidate() {
        let prompt = "Prepare Phase 5 by inspecting the repository and defining project memory";
        let expected = candidate(
            "Prepare Phase 5",
            &["Inspect the repository", "Define project memory"],
        );
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: Some(expected.clone()),
                memory_proposal: None,
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));

        assert_eq!(
            service.preflight(prompt).unwrap().plan_candidate,
            Some(expected)
        );
    }

    #[test]
    fn ai_service_keeps_memory_proposal_grounded_in_user_text() {
        let content = "Project memory uses central JSON storage keyed by repository root.";
        let expected = remember(ProjectMemoryKind::ArchitectureDecision, content);
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: None,
                memory_proposal: Some(expected.clone()),
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));

        let actual = service
            .preflight(&format!(
                "Please remember this architecture decision: {content}"
            ))
            .unwrap();

        assert_eq!(actual.memory_proposal, Some(expected));
    }

    #[test]
    fn ai_service_keeps_memory_proposal_grounded_in_approved_context() {
        let content = "Approval state is exclusive and session only.";
        let expected = remember(ProjectMemoryKind::ArchitectureDecision, content);
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: None,
                memory_proposal: Some(expected.clone()),
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));
        let context = format!("PROJECT MEMORY\n- [ARCHITECTURE] memory-000001: {content}\n");

        let actual = service
            .preflight_with_context("What should we remember next?", Some(&context))
            .unwrap();

        assert_eq!(actual.memory_proposal, Some(expected));
    }

    #[test]
    fn ai_service_rejects_invented_secret_oversized_and_duplicate_memory() {
        let invented = remember(
            ProjectMemoryKind::ArchitectureDecision,
            "Use an invented remote database service.",
        );
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: None,
                memory_proposal: Some(invented),
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));
        assert_eq!(
            service
                .preflight("Keep project memory local and deterministic.")
                .unwrap()
                .memory_proposal,
            None
        );

        let secret = "api_key=super-secret-token";
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: None,
                memory_proposal: Some(remember(ProjectMemoryKind::Blocker, secret)),
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));
        assert_eq!(service.preflight(secret).unwrap().memory_proposal, None);

        let oversized = "x".repeat(401);
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: None,
                memory_proposal: Some(remember(ProjectMemoryKind::NextTask, &oversized)),
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));
        assert_eq!(service.preflight(&oversized).unwrap().memory_proposal, None);

        let duplicate = "Keep project memory local";
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: None,
                memory_proposal: Some(remember(ProjectMemoryKind::ArchitectureDecision, duplicate)),
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));
        let context = format!("PROJECT MEMORY\n- [ARCHITECTURE] memory-000001: {duplicate}\n");
        assert_eq!(
            service
                .preflight_with_context(duplicate, Some(&context))
                .unwrap()
                .memory_proposal,
            None
        );
    }

    #[test]
    fn ai_service_requires_superseded_memory_id_in_approved_context() {
        let content = "Replace the central JSON decision with SQLite.";
        let proposal = supersede(
            "memory-000777",
            ProjectMemoryKind::ArchitectureDecision,
            content,
        );
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: None,
                memory_proposal: Some(proposal.clone()),
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));

        assert_eq!(
            service
                .preflight_with_context(content, Some("PROJECT MEMORY\n- none\n"))
                .unwrap()
                .memory_proposal,
            None
        );

        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: None,
                plan_candidate: None,
                memory_proposal: Some(proposal.clone()),
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));
        let context = "PROJECT MEMORY\n- [ARCHITECTURE] memory-000777: Use central JSON storage\n";
        assert_eq!(
            service
                .preflight_with_context(content, Some(context))
                .unwrap()
                .memory_proposal,
            Some(proposal)
        );
    }

    #[test]
    fn workspace_suggestion_wins_over_memory_while_plan_remains_independent() {
        let task = "Implement Task 6 grounded memory proposals";
        let content = "Project memory proposals must be grounded.";
        let plan = candidate("Implement Task 6", &["Ground memory proposals"]);
        let suggestion = WorkspaceSuggestion::new(WorkspaceField::Task, task).unwrap();
        let provider = MockAIProvider::scripted_preflight(
            AITurnPreflight {
                query: None,
                suggestion: Some(suggestion.clone()),
                plan_candidate: Some(plan.clone()),
                memory_proposal: Some(remember(ProjectMemoryKind::ArchitectureDecision, content)),
            },
            vec!["ready".to_string()],
        );
        let service = AIService::new(Arc::new(provider));
        let prompt = format!(
            "Change my task to {task}. Implement Task 6 by grounding memory proposals. {content}"
        );

        let actual = service.preflight(&prompt).unwrap();

        assert_eq!(actual.suggestion, Some(suggestion));
        assert_eq!(actual.memory_proposal, None);
        assert_eq!(actual.plan_candidate, Some(plan));
    }
}
