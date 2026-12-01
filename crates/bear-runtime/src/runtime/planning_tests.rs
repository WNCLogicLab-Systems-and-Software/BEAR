#[cfg(test)]
mod tests {
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::plan::{PermissionLevel, PlanCandidate, PlanStep};

    fn candidate(goal: &str) -> PlanCandidate {
        PlanCandidate::minimal(
            goal,
            vec![
                PlanStep::new(1, "Inspect the repository", None, PermissionLevel::Safe).unwrap(),
                PlanStep::new(
                    2,
                    "Review the proposed changes",
                    None,
                    PermissionLevel::Safe,
                )
                .unwrap(),
            ],
        )
        .unwrap()
    }

    #[test]
    fn runtime_assigns_ids_replaces_and_clears_one_active_plan() {
        let mut runtime = RuntimeManager::new();

        let first = runtime
            .propose_plan(candidate("First goal"))
            .unwrap()
            .clone();
        assert_eq!(first.id(), "plan-000001");
        assert_eq!(runtime.active_plan(), Some(&first));

        let second = runtime
            .propose_plan(candidate("Second goal"))
            .unwrap()
            .clone();
        assert_eq!(second.id(), "plan-000002");
        assert_eq!(runtime.active_plan(), Some(&second));

        assert_eq!(runtime.clear_active_plan(), Some(second));
        assert_eq!(runtime.active_plan(), None);
        assert_eq!(runtime.clear_active_plan(), None);
    }

    #[test]
    fn plan_lifecycle_emits_metadata_only_events() {
        let mut runtime = RuntimeManager::new();

        runtime.propose_plan(candidate("Prepare Phase 5")).unwrap();
        runtime.propose_plan(candidate("Review Phase 5")).unwrap();
        runtime.clear_active_plan();

        assert_eq!(
            runtime.event_bus().journal().summaries(8),
            vec![
                "Plan proposed: plan-000001 (2 steps)",
                "Plan replaced: plan-000001 -> plan-000002 (2 steps)",
                "Plan cleared: plan-000002",
            ]
        );
    }
}
