#[cfg(test)]
mod tests {
    use crate::runtime::permission::Permission;
    use crate::runtime::plan::{
        PermissionLevel, Plan, PlanCandidate, PlanPermission, PlanRisk, PlanStep,
    };

    fn safe_step(sequence: u32, description: &str) -> PlanStep {
        PlanStep::new(sequence, description, None, PermissionLevel::Safe).unwrap()
    }

    #[test]
    fn valid_candidate_becomes_a_deterministic_non_executable_plan() {
        let candidate = PlanCandidate::new(
            "Prepare WorkbenchOS for Phase 5",
            vec![
                safe_step(1, "Inspect the repository"),
                PlanStep::new(
                    2,
                    "Create the project-memory schema",
                    Some("ReadWorkspace"),
                    PermissionLevel::Sensitive,
                )
                .unwrap(),
            ],
            vec![
                PlanPermission::new(
                    PermissionLevel::Sensitive,
                    "Changing source files requires confirmation",
                    vec![Permission::Write],
                )
                .unwrap(),
            ],
            vec![PlanRisk::new("Schema churn", "Keep the initial record set minimal").unwrap()],
            vec!["A reviewed Phase 5 memory schema".to_string()],
            vec!["Discard the proposal; no system action has run".to_string()],
        )
        .unwrap();

        let plan = Plan::from_candidate("plan-000001", candidate).unwrap();

        assert_eq!(plan.id(), "plan-000001");
        assert_eq!(plan.goal(), "Prepare WorkbenchOS for Phase 5");
        assert!(!plan.is_executable());
        assert_eq!(
            plan.render(),
            "PLAN plan-000001\nGoal: Prepare WorkbenchOS for Phase 5\nStatus: PROPOSED / NON-EXECUTABLE\n\nSteps:\n1. [SAFE] Inspect the repository\n2. [SENSITIVE] Create the project-memory schema (capability: ReadWorkspace)\n\nPermissions:\n- [SENSITIVE] WRITE: Changing source files requires confirmation\n\nRisks:\n- Schema churn — Keep the initial record set minimal\n\nExpected results:\n- A reviewed Phase 5 memory schema\n\nRollback notes:\n- Discard the proposal; no system action has run"
        );
        assert_eq!(plan.render(), plan.render());
    }

    #[test]
    fn plan_text_rejects_blank_multiline_control_and_oversized_values() {
        assert!(PlanCandidate::minimal("", vec![safe_step(1, "Inspect")]).is_err());
        assert!(PlanStep::new(1, "line one\nline two", None, PermissionLevel::Safe,).is_err());
        assert!(PlanRisk::new("bad\u{0007}", "mitigation").is_err());
        assert!(PlanCandidate::minimal(&"x".repeat(241), vec![safe_step(1, "Inspect")],).is_err());
    }

    #[test]
    fn candidate_requires_one_to_sixteen_sequential_steps_starting_at_one() {
        assert!(PlanCandidate::minimal("Prepare Phase 5", vec![]).is_err());

        let unordered = PlanCandidate::minimal(
            "Prepare Phase 5",
            vec![safe_step(2, "Second"), safe_step(1, "First")],
        );
        assert!(unordered.is_err());

        let too_many = (1..=17)
            .map(|sequence| safe_step(sequence, "Inspect"))
            .collect();
        assert!(PlanCandidate::minimal("Prepare Phase 5", too_many).is_err());
    }

    #[test]
    fn list_items_and_capabilities_are_validated_without_silent_repair() {
        assert!(
            PlanStep::new(1, "Inspect", Some("Read\nWorkspace"), PermissionLevel::Safe,).is_err()
        );

        let invalid_result = PlanCandidate::new(
            "Prepare Phase 5",
            vec![safe_step(1, "Inspect")],
            vec![],
            vec![],
            vec!["result\ncontinued".to_string()],
            vec!["Discard the proposal".to_string()],
        );
        assert!(invalid_result.is_err());
    }
}
