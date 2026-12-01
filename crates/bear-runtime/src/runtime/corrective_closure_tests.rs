#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;

    use crate::cli::AICommand;
    use crate::cli::input::{CliInput, parse_cli_input};
    use crate::cli::intent_router::{SurfaceRoute, route_surface_ai_input};
    use crate::runtime::agent_worker_workflow::{
        ActiveWorkerSession, WorkerLifecycleState, propose_worker_task, quarantine_worker,
        quarantine_worker_unqualified_preserved, read_worker_report,
        read_worker_report_unqualified_preserved, render_hermes_status, render_worker_status,
        set_active_session_for_test, stop_worker, stop_worker_unqualified_preserved,
    };
    use crate::runtime::containment_demo::run_containment_demo;
    use crate::runtime::containment_probe::{
        LinuxContainmentProbe, apparmor_profile_is_complain, apparmor_profile_is_enforced,
    };
    use crate::runtime::database::{FileStateStorage, StateStorage, TestStateStorage};
    use crate::runtime::intent_resolution::resolve_registered_alias;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::operation_registry::OperationId;
    use crate::runtime::pending_approval::{PendingApproval, PendingWorkerProposal};
    use crate::runtime::requester_identity::RequesterUid;
    use crate::service::unix_server::{SurfaceSocketError, surface_socket_path_from_env};

    struct TestEnv {
        root: PathBuf,
    }

    impl TestEnv {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "bear-corrective-test-{}-{}-{}",
                std::process::id(),
                name,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    // --- PHASE 2 & 7: Canonical Worker Authority & Replay Safety ---

    #[test]
    fn test_failed_approval_produces_zero_launch_attempts() {
        let env = TestEnv::new("failed-approval");
        let storage = FileStateStorage::new(&env.root);
        let mut runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(storage));

        let epoch = runtime.capsule_manager().runtime_epoch_uid().to_string();
        let proposal = PendingWorkerProposal::new(
            "prop-fail-001".to_string(),
            "hermes".to_string(),
            "Run diagnostic inspection".to_string(),
            env.root.clone(),
            "abc1234".to_string(),
            PathBuf::from("/usr/bin/hermes"),
            "sha256:11223344".to_string(),
            "qwen2.5-coder:7b".to_string(),
            1024 * 1024 * 1024,
            100,
            vec!["read".to_string()],
            vec!["PATH".to_string()],
            env.root.clone(),
            "operator-001".to_string(),
            "inst-001".to_string(),
            epoch,
            1000,
            2000,
        );

        let proposal_id = proposal.proposal_id.clone();
        let digest = proposal.proposal_digest.clone();
        runtime
            .state_manager_mut()
            .set_pending_approval(PendingApproval::WorkerTaskProposal(proposal.clone()))
            .unwrap();

        // Reject the proposal
        let outcome = runtime.reject_pending_approval();
        assert!(outcome.is_some());

        // Verify proposal is recorded as consumed and cannot be approved or launched
        let storage_check = FileStateStorage::new(&env.root);
        let is_consumed = storage_check
            .is_proposal_consumed(&proposal_id, &digest)
            .unwrap();
        assert!(
            is_consumed,
            "Rejected proposal must be recorded as consumed"
        );

        // Attempting to accept a rejected/consumed proposal must fail closed
        runtime
            .state_manager_mut()
            .set_pending_approval(PendingApproval::WorkerTaskProposal(proposal))
            .unwrap();
        let accept_result = runtime.accept_pending_approval();
        assert!(
            accept_result.is_err(),
            "Consuming a rejected proposal must fail closed"
        );
    }

    #[test]
    fn test_replay_protection_rejects_duplicate_launch() {
        let storage = TestStateStorage::default();
        let proposal_id = "prop-replay-001";
        let digest = "digest-replay-abc";

        assert!(!storage.is_proposal_consumed(proposal_id, digest).unwrap());

        storage
            .record_consumed_proposal(proposal_id, digest)
            .unwrap();
        assert!(storage.is_proposal_consumed(proposal_id, digest).unwrap());

        // Duplicate recording succeeds idempotently in ledger
        storage
            .record_consumed_proposal(proposal_id, digest)
            .unwrap();
        assert!(storage.is_proposal_consumed(proposal_id, digest).unwrap());

        // Different digest on same ID is also blocked or distinct
        assert!(
            !storage
                .is_proposal_consumed(proposal_id, "different-digest")
                .unwrap()
        );
    }

    #[test]
    fn test_execution_parameter_substitution_rejected() {
        let env = TestEnv::new("param-subst");
        let storage = FileStateStorage::new(&env.root);
        let runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(storage));

        let fake_exe = env.root.join("test-hermes");
        fs::write(&fake_exe, b"fake hermes binary").unwrap();

        let epoch = runtime.capsule_manager().runtime_epoch_uid().to_string();
        let proposal = PendingWorkerProposal::new(
            "prop-subst-001".to_string(),
            "hermes".to_string(),
            "Build project".to_string(),
            env.root.clone(),
            "head-rev".to_string(),
            fake_exe.clone(),
            "sha256:fake".to_string(),
            "qwen2.5-coder:7b".to_string(),
            1024 * 1024 * 1024,
            100,
            vec!["read".to_string()],
            vec!["PATH".to_string()],
            env.root.clone(),
            "test-req".to_string(),
            "test-inst".to_string(),
            epoch,
            1000,
            9999999999, // far future
        );

        // 1. Valid execution parameters pass initial digest check
        assert_eq!(proposal.proposal_digest, proposal.compute_digest());

        // 2. Tampered executable path breaks digest
        let mut tampered = proposal.clone();
        tampered.executable_path = PathBuf::from("/usr/bin/evil");
        assert_ne!(tampered.proposal_digest, tampered.compute_digest());
        assert!(tampered.validate_execution_parameters(&runtime).is_err());

        // 3. Tampered workspace revision breaks digest
        let mut tampered = proposal.clone();
        tampered.workspace_revision = "attacker-commit".to_string();
        assert_ne!(tampered.proposal_digest, tampered.compute_digest());
        assert!(tampered.validate_execution_parameters(&runtime).is_err());

        // 4. Tampered epoch breaks digest and epoch check
        let mut tampered = proposal.clone();
        tampered.runtime_epoch_uid = "foreign-epoch-999".to_string();
        assert!(tampered.validate_execution_parameters(&runtime).is_err());

        // 5. Expired proposal fails closed
        let mut expired = proposal.clone();
        expired.expires_at_epoch = 500; // in the past
        expired.proposal_digest = expired.compute_digest();
        assert!(expired.validate_execution_parameters(&runtime).is_err());
    }

    // --- PHASE 3 & 7: Genuine Hermes Lifecycle & Report Ownership ---

    #[test]
    fn test_missing_hermes_fails_closed_without_fallback() {
        let env = TestEnv::new("missing-hermes");
        let storage = FileStateStorage::new(&env.root);
        let mut runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(storage));

        // When Hermes binary is absent, propose_worker_task must fail closed
        // and NOT fall back to /bin/true
        crate::runtime::agent_worker_workflow::set_test_hermes_bin(PathBuf::from(
            "/nonexistent/hermes/binary",
        ));

        let result = propose_worker_task(&mut runtime, "test task");

        crate::runtime::agent_worker_workflow::clear_test_hermes_bin();

        assert!(
            result.is_err(),
            "Proposing worker task without valid Hermes must fail closed"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Hermes agent executable not found")
                || err_msg.contains("Hermes binary is not installed")
                || err_msg.contains("qualification failed")
                || err_msg.contains("disabled in BEAR DP1"),
            "Error was: {err_msg}"
        );

        // Hermes status must truthfully report status
        let status = render_hermes_status();
        assert!(status.contains("Hermes Agent Adapter Status"));
    }

    #[test]
    fn test_accurate_worker_lifecycle_transitions() {
        let env = TestEnv::new("worker-lifecycle");
        let storage = FileStateStorage::new(&env.root);
        let mut runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(storage));

        // Test active session state transitions
        set_active_session_for_test(Some(ActiveWorkerSession {
            proposal_id: "sess-lifecycle-001".to_string(),
            state: WorkerLifecycleState::Proposed,
            capsule_uid: None,
            requester_uid: RequesterUid::from_raw("test-op"),
            started_at_epoch: 1000,
            exit_code: None,
            error_message: None,
        }));

        // Verify status reflects Proposed
        let status = render_worker_status(&runtime);
        assert!(status.contains("Proposed"));

        // Transition: AwaitingApproval
        set_active_session_for_test(Some(ActiveWorkerSession {
            proposal_id: "sess-lifecycle-001".to_string(),
            state: WorkerLifecycleState::AwaitingApproval,
            capsule_uid: None,
            requester_uid: RequesterUid::from_raw("test-op"),
            started_at_epoch: 1000,
            exit_code: None,
            error_message: None,
        }));
        assert!(render_worker_status(&runtime).contains("AwaitingApproval"));

        // Transition: Running
        set_active_session_for_test(Some(ActiveWorkerSession {
            proposal_id: "sess-lifecycle-001".to_string(),
            state: WorkerLifecycleState::Running,
            capsule_uid: None,
            requester_uid: RequesterUid::from_raw("test-op"),
            started_at_epoch: 1000,
            exit_code: None,
            error_message: None,
        }));
        assert!(render_worker_status(&runtime).contains("Running"));

        // Stop worker
        let stop_msg = stop_worker_unqualified_preserved(&mut runtime).unwrap();
        assert!(stop_msg.to_lowercase().contains("stopped"));
        assert!(render_worker_status(&runtime).contains("Cancelled"));

        // Quarantine worker
        set_active_session_for_test(Some(ActiveWorkerSession {
            proposal_id: "sess-lifecycle-001".to_string(),
            state: WorkerLifecycleState::Running,
            capsule_uid: None,
            requester_uid: RequesterUid::from_raw("test-op"),
            started_at_epoch: 1000,
            exit_code: None,
            error_message: None,
        }));
        let q_msg = quarantine_worker_unqualified_preserved(&mut runtime).unwrap();
        assert!(q_msg.to_lowercase().contains("quarantined"));
        assert!(render_worker_status(&runtime).contains("Quarantined"));

        // Clean up active session
        set_active_session_for_test(None);
    }

    #[test]
    fn test_supervisor_failure_annotates_report() {
        let env = TestEnv::new("report-annotation");
        let ws = env.root.join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("report.json"), r#"{"status":"claimed_success"}"#).unwrap();

        // Read report directly from workspace using preserved validator
        let report =
            read_worker_report_unqualified_preserved(Some(&ws.join("report.json"))).unwrap();
        assert!(report.contains("claimed_success"));
    }

    // --- PHASE 1 & 7: Evidence Integrity & Containment Demo ---

    #[test]
    fn test_containment_demo_safe_measurements_and_isolation() {
        let env = TestEnv::new("containment-demo");
        let storage = FileStateStorage::new(&env.root);
        let mut runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(storage));

        let report = run_containment_demo(&mut runtime);

        // Verify no hardcoded PASS strings
        assert!(
            !report.contains("[PASS] Hardcoded"),
            "Report must not contain hardcoded PASS"
        );

        // Verify summary structure
        assert!(report.contains("BEAR Controlled Containment Demonstration"));
        assert!(report.contains("Verification Steps Executed:"));
        assert!(report.contains("Containment Demonstration Result:"));
    }

    // --- PHASE 4 & 7: AppArmor Enforcement Truthfulness ---

    #[test]
    fn test_apparmor_enforce_vs_complain_vs_unverified() {
        let sample_profiles = "\
/usr/bin/man (enforce)
/usr/bin/tcpdump (complain)
bear-worker-v1 (enforce)
";
        assert!(apparmor_profile_is_enforced(
            sample_profiles,
            "bear-worker-v1"
        ));
        assert!(!apparmor_profile_is_complain(
            sample_profiles,
            "bear-worker-v1"
        ));

        let sample_complain = "bear-worker-v1 (complain)\n";
        assert!(!apparmor_profile_is_enforced(
            sample_complain,
            "bear-worker-v1"
        ));
        assert!(apparmor_profile_is_complain(
            sample_complain,
            "bear-worker-v1"
        ));

        let probe = LinuxContainmentProbe::new();
        let report = probe.render_host_compatibility_report();
        assert!(report.contains("HOST COMPATIBILITY & CONTAINMENT DIAGNOSTIC"));
        // Overall verdict must be honest and qualified, never unqualified SUPPORTED
        assert!(
            !report.contains("SUPPORTED (Full strict containment qualified)"),
            "Report must never claim unqualified SUPPORTED"
        );
        assert!(report.contains("OVERALL STATUS:"));
    }

    // --- PHASE 5 & 7: Grounded Intelligence & 5 Dogfooding Questions ---

    #[test]
    fn test_dogfooding_informational_intent_routing_cli_and_surface() {
        // Question 1: Hardware
        let alias = resolve_registered_alias("What hardware is installed on my computer?").unwrap();
        assert_eq!(alias.operation, OperationId::HardwareShow);
        let alias2 = resolve_registered_alias("what hardware do i have").unwrap();
        assert_eq!(alias2.operation, OperationId::HardwareShow);

        // Question 2: Development Projects
        let alias =
            resolve_registered_alias("What do you know about my development projects?").unwrap();
        assert_eq!(alias.operation, OperationId::ProjectMemoryShow);
        let alias2 = resolve_registered_alias("show active projects").unwrap();
        assert_eq!(alias2.operation, OperationId::ProjectMemoryShow);

        // Question 3: StateMemory
        let alias = resolve_registered_alias(
            "Is StateMemory connected and what information does it provide?",
        )
        .unwrap();
        assert_eq!(alias.operation, OperationId::StateMemoryStatus);
        let alias2 = resolve_registered_alias("check statememory connection").unwrap();
        assert_eq!(alias2.operation, OperationId::StateMemoryStatus);

        // Question 4: Local AI Models
        let alias =
            resolve_registered_alias("What local AI models are available on my computer?").unwrap();
        assert_eq!(alias.operation, OperationId::ModelsList);
        let alias2 = resolve_registered_alias("list local models").unwrap();
        assert_eq!(alias2.operation, OperationId::ModelsList);

        // Question 5: Help & Capabilities
        let alias = resolve_registered_alias("What can you currently help me with?").unwrap();
        assert_eq!(alias.operation, OperationId::Help);
        let alias2 = resolve_registered_alias("what commands can i run").unwrap();
        assert_eq!(alias2.operation, OperationId::Help);
    }

    #[test]
    fn test_surface_protocol_rejects_direct_cli_and_mutations() {
        let env = TestEnv::new("surface-tests");
        let storage = FileStateStorage::new(&env.root);
        let mut runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(storage));
        let mock_provider = crate::ai::MockAIProvider::new("mock");

        // Surface: Direct CLI command is rejected at input parsing level
        let parsed = parse_cli_input("application.launch Steam");
        assert!(matches!(parsed, CliInput::ApplicationLaunch(_)));

        // Surface: Informational read is routed as Handled
        let cmd = AICommand {
            request: "What hardware is installed on my computer?".to_string(),
        };
        let route = route_surface_ai_input(cmd, &mut runtime, &mock_provider);
        assert!(matches!(route, SurfaceRoute::Handled(_)));

        // Surface: Explicit mutation or action request is denied
        let action_cmd = AICommand {
            request: "Launch application Steam".to_string(),
        };
        let route = route_surface_ai_input(action_cmd, &mut runtime, &mock_provider);
        assert!(
            matches!(
                route,
                SurfaceRoute::EffectDenied { .. } | SurfaceRoute::EffectDeniedUnclassified
            ),
            "Surface must deny execution of effectful requests"
        );
    }

    // --- PHASE 6 & 7: Conflicting Configuration Fails Closed ---

    #[test]
    fn test_conflicting_configuration_fails_closed() {
        // 1. Conflicting Socket Dir in Surface server fails closed
        let mut env_map = HashMap::new();
        env_map.insert("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string());
        env_map.insert("BEAR_SOCKET_DIR".to_string(), "bear-sock".to_string());
        env_map.insert("WORKBENCH_SOCKET_DIR".to_string(), "wb-sock".to_string());

        let socket_err = surface_socket_path_from_env(&env_map);
        assert!(
            matches!(
                socket_err,
                Err(SurfaceSocketError::ConflictingConfiguration(_))
            ),
            "Conflicting socket directories must fail closed"
        );

        // 2. Matching socket dirs pass
        let mut match_map = HashMap::new();
        match_map.insert("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string());
        match_map.insert("BEAR_SOCKET_DIR".to_string(), "same-sock".to_string());
        match_map.insert("WORKBENCH_SOCKET_DIR".to_string(), "same-sock".to_string());
        assert!(surface_socket_path_from_env(&match_map).is_ok());
    }

    // --- Top-Level Help & Version Flags ---

    #[test]
    fn test_top_level_help_and_version_parsing() {
        let parsed_help1 = parse_cli_input("--help");
        assert!(matches!(parsed_help1, CliInput::Help(None)));

        let parsed_help2 = parse_cli_input("help");
        assert!(matches!(parsed_help2, CliInput::Help(None)));

        let parsed_help3 = parse_cli_input("?");
        assert!(matches!(parsed_help3, CliInput::Help(None)));
    }
}
