#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;

    use crate::ai::provider::MockAIProvider;
    use crate::runtime::agent_adapter::HermesAgentAdapter;
    use crate::runtime::agent_worker_workflow::{
        execute_approved_worker_task, execute_approved_worker_task_unqualified_preserved,
        propose_worker_task, quarantine_worker, read_worker_report, render_agent_list,
        render_hermes_status, render_worker_status, stop_worker,
    };
    use crate::runtime::capsule_manager::IsolatedTestCapsuleUnitBackend;
    use crate::runtime::containment_probe::LinuxContainmentProbe;
    use crate::runtime::database::FileStateStorage;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::operation_registry::OperationId;
    use crate::runtime::pending_approval::{
        ApprovalOutcome, PendingApproval, PendingWorkerProposal,
    };
    use crate::runtime::statememory_transport::StateMemoryPaths;
    use crate::service::protocol::{SurfaceChatRequest, SurfaceResponseStatus};
    use crate::service::request_handler::handle_surface_chat;
    use crate::service::runtime_host::{RuntimeHost, RuntimeHostConfig};

    struct TestEnv {
        root: PathBuf,
    }

    impl TestEnv {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "bear-worker-isolation-{}-{}-{}",
                std::process::id(),
                name,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&root).unwrap();
            let root = fs::canonicalize(&root).unwrap();

            // Set up a valid git repo so GitWorkspaceMaterializer can clone if needed
            let _ = std::process::Command::new("git")
                .arg("init")
                .arg(&root)
                .output();
            let _ = std::process::Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(["config", "user.name", "Test"])
                .output();
            let _ = std::process::Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(["config", "user.email", "test@example.com"])
                .output();
            let _ = std::process::Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(["commit", "--allow-empty", "-m", "init"])
                .output();

            // Create fake Hermes dirs in env
            let fake_py = root.join("fake_hermes_py");
            let fake_hermes = root.join("fake_hermes_home");
            let _ = fs::create_dir_all(&fake_py);
            let _ = fs::create_dir_all(&fake_hermes);

            Self { root }
        }

        fn init_fixture(&self) -> PathBuf {
            let fixture = self.root.join("bear-capsule-init");
            if !fixture.exists() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::write(&fixture, b"#!/bin/sh\nexit 0\n").unwrap();
                    let mut perms = fs::metadata(&fixture).unwrap().permissions();
                    perms.set_mode(0o755);
                    fs::set_permissions(&fixture, perms).unwrap();
                }
                #[cfg(not(unix))]
                {
                    fs::write(&fixture, b"").unwrap();
                }
            }
            fixture
        }

        fn head_revision(&self) -> String {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&self.root)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap();
            let rev = String::from_utf8(out.stdout).unwrap().trim().to_string();
            if rev.is_empty() {
                "0000000000000000000000000000000000000000".to_string()
            } else {
                rev
            }
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn sample_proposal(env: &TestEnv, runtime: &RuntimeManager) -> PendingWorkerProposal {
        use sha2::{Digest, Sha256};
        let epoch = runtime.capsule_manager().runtime_epoch_uid().to_string();
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let binary_bytes = fs::read("/bin/echo").unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(&binary_bytes);
        let exec_hash = format!("{:x}", hasher.finalize());
        let rev = env.head_revision();
        PendingWorkerProposal::new(
            "prop-iso-001".to_string(),
            "hermes".to_string(),
            "Format files and run verification".to_string(),
            env.root.clone(),
            rev,
            PathBuf::from("/bin/echo"),
            exec_hash,
            "qwen3.5:9b-q4_K_M".to_string(),
            512 * 1024 * 1024,
            80,
            vec!["read".to_string(), "write".to_string()],
            vec!["PATH".to_string(), "LANG".to_string()],
            PathBuf::from("/workspace"),
            "operator:terminal".to_string(),
            "inst-001".to_string(),
            epoch,
            now_s,
            now_s + 300,
        )
    }

    /// 1. A worker proposal cannot initiate an unqualified launch.
    /// Asserts that propose_worker_task fails closed with PermissionDenied,
    /// sets zero pending approvals in state, and produces zero launches on the instrumented boundary.
    #[test]
    fn test_worker_proposal_cannot_initiate_unqualified_launch() {
        let env = TestEnv::new("proposal-fails-closed");
        let storage = FileStateStorage::new(&env.root);
        let backend = Box::new(IsolatedTestCapsuleUnitBackend::default());
        let launched_units = backend.launched_units.clone();
        let mut runtime =
            RuntimeManager::with_storage_and_backend_isolated_for_test(Box::new(storage), backend);

        let result = propose_worker_task(&mut runtime, "build release binary");

        // Assert fail-closed PermissionDenied
        assert!(
            matches!(result, Err(RuntimeError::PermissionDenied(_))),
            "Expected PermissionDenied, got: {result:?}"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Worker task proposal is disabled in BEAR DP1 Developer Preview"),
            "Error diagnostic must explain DP1 disablement: {err_msg}"
        );

        // Assert zero pending approvals were created in state
        assert!(
            runtime.pending_approval().is_none(),
            "No pending approval must be created when proposal is disabled"
        );

        // Real instrumented launch boundary: assert zero launch attempts
        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Real launch boundary must record exactly 0 launch attempts"
        );
    }

    /// 2. Approval cannot bypass the disabled execution boundary.
    /// Asserts that even if a proposal exists in state, executing it via execute_approved_worker_task
    /// fails closed with PermissionDenied and produces zero launch attempts on the real launch boundary.
    #[test]
    fn test_approval_cannot_bypass_disabled_execution_boundary() {
        let env = TestEnv::new("approval-bypass-blocked");
        let storage = FileStateStorage::new(&env.root);
        let backend = Box::new(IsolatedTestCapsuleUnitBackend::default());
        let launched_units = backend.launched_units.clone();
        let mut runtime =
            RuntimeManager::with_storage_and_backend_isolated_for_test(Box::new(storage), backend);

        let proposal = sample_proposal(&env, &runtime);

        // Set pending proposal in state to simulate existing/replayed proposal
        runtime
            .state_manager_mut()
            .set_pending_approval(PendingApproval::WorkerTaskProposal(proposal.clone()))
            .unwrap();
        assert!(runtime.pending_approval().is_some());

        // Attempting to execute the approved worker task must fail closed
        let exec_result = execute_approved_worker_task(&mut runtime, &proposal);
        assert!(
            matches!(exec_result, Err(RuntimeError::PermissionDenied(_))),
            "Expected PermissionDenied on execution, got: {exec_result:?}"
        );
        let err_msg = exec_result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Worker execution is disabled in BEAR DP1 Developer Preview"),
            "Execution error must explain DP1 disablement: {err_msg}"
        );

        // Real instrumented launch boundary: assert zero launch attempts
        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Real launch boundary must record exactly 0 launch attempts"
        );
    }

    /// 3. Demonstrates the contrast between the previous candidate (which launched)
    /// and the corrected boundary (which fails closed with zero launch attempts).
    #[test]
    fn test_contrast_previous_candidate_behavior_vs_corrected_isolation() {
        let env = TestEnv::new("candidate-contrast");
        let storage = FileStateStorage::new(&env.root);
        let backend = Box::new(IsolatedTestCapsuleUnitBackend::default());
        let launched_units = backend.launched_units.clone();
        let mut runtime =
            RuntimeManager::with_storage_and_backend_isolated_for_test(Box::new(storage), backend);
        runtime
            .capsule_manager_mut()
            .reconcile_stale_units()
            .unwrap();

        // Configure deterministic isolated capsule supervisor fixture
        runtime
            .capsule_manager_mut()
            .set_capsule_init_source_for_test(env.init_fixture());

        let proposal = sample_proposal(&env, &runtime);

        // Under the corrected public entry point: execution is disabled and fails closed
        let corrected_result = execute_approved_worker_task(&mut runtime, &proposal);
        assert!(matches!(
            corrected_result,
            Err(RuntimeError::PermissionDenied(_))
        ));
        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Corrected entry point produces zero launch attempts"
        );

        // Under the preserved implementation (candidate 1f04ec3 behavior):
        // Configure fake Hermes paths safely without process-global environment mutations
        let fake_py = env.root.join("fake_hermes_py");
        let fake_hermes = env.root.join("fake_hermes_home");
        HermesAgentAdapter::set_test_hermes_runtime_paths(fake_py, fake_hermes, None);

        let preserved_result =
            execute_approved_worker_task_unqualified_preserved(&mut runtime, &proposal);

        HermesAgentAdapter::clear_test_hermes_runtime_paths();

        // Assert and report exact failure reason if the preserved execution path cannot reach backend
        if let Err(ref error) = preserved_result {
            panic!("Preserved execution path failed to reach backend: {error}");
        }

        assert!(
            preserved_result.is_ok(),
            "Preserved implementation must reach the launch boundary cleanly: {:?}",
            preserved_result.err()
        );

        // The preserved implementation reached the launch boundary and called backend.start(),
        // initiating exactly 1 launch attempt on the real unit backend!
        assert_eq!(
            launched_units.lock().unwrap().len(),
            1,
            "Preserved implementation verifies that candidate 1f04ec3 attempted 1 launch on backend"
        );
    }

    /// 4. An ordinary runtime configuration flag cannot bypass this restriction.
    /// Asserts that configuration and parameters cannot bypass the disabled boundary,
    /// with zero unsafe environment variable mutations.
    #[test]
    fn test_ordinary_runtime_configuration_cannot_bypass_boundary() {
        let env = TestEnv::new("config-bypass-blocked");
        let storage = FileStateStorage::new(&env.root);
        let backend = Box::new(IsolatedTestCapsuleUnitBackend::default());
        let launched_units = backend.launched_units.clone();
        let mut runtime =
            RuntimeManager::with_storage_and_backend_isolated_for_test(Box::new(storage), backend);

        let propose_res = propose_worker_task(&mut runtime, "unauthorized task");
        assert!(
            matches!(propose_res, Err(RuntimeError::PermissionDenied(_))),
            "Ordinary runtime configuration must not bypass proposal disablement"
        );

        let proposal = sample_proposal(&env, &runtime);
        let exec_res = execute_approved_worker_task(&mut runtime, &proposal);
        assert!(
            matches!(exec_res, Err(RuntimeError::PermissionDenied(_))),
            "Ordinary runtime configuration must not bypass execution disablement"
        );

        // Real launch boundary remains at exactly 0
        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Real launch boundary must record exactly 0 launch attempts despite configuration"
        );
    }

    /// 5. Natural-language and Surface requests cannot bypass the boundary.
    /// Asserts that Surface requests and natural-language intent commands cannot trigger worker launches,
    /// verifying zero launches on the instrumented backend.
    #[test]
    fn test_natural_language_and_surface_requests_cannot_bypass_boundary() {
        let env = TestEnv::new("surface-bypass-blocked");
        let state_root = env.root.join("state");
        let statememory_paths =
            StateMemoryPaths::from_roots(env.root.join("sm-state"), env.root.join("sm-runtime"));
        let backend = Box::new(IsolatedTestCapsuleUnitBackend::default());
        let launched_units = backend.launched_units.clone();
        let mut host = RuntimeHost::new_for_test_with_backend(
            RuntimeHostConfig {
                state_root,
                statememory_paths,
            },
            Arc::new(MockAIProvider::new("surface reply")),
            backend,
        )
        .expect("test host constructs");

        // Test direct CLI command over Surface: must be rejected
        let direct_req = SurfaceChatRequest {
            query: "worker.propose run cargo build".to_string(),
            request_id: "req-surface-direct-001".to_string(),
            scope: None,
        };
        let direct_resp = handle_surface_chat(&mut host, direct_req);
        assert_eq!(direct_resp.status, SurfaceResponseStatus::Rejected);
        assert_eq!(
            direct_resp.error.as_deref(),
            Some("surface_direct_cli_not_allowed")
        );
        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Direct CLI over Surface produced zero launch attempts"
        );

        // Test natural language request over Surface: must not execute worker
        let nl_req = SurfaceChatRequest {
            query: "Please run an AI worker to format my code and build".to_string(),
            request_id: "req-surface-nl-001".to_string(),
            scope: None,
        };
        let nl_resp = handle_surface_chat(&mut host, nl_req);
        assert_ne!(nl_resp.status, SurfaceResponseStatus::Error);
        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Natural language over Surface produced zero launch attempts"
        );
    }

    /// 6. Production approval dispatch path cannot bypass the disabled execution boundary.
    /// Demonstrates that if a pending approval exists and is approved through the production flow,
    /// dispatching through execute_approved_worker_task fails closed and produces 0 launches.
    #[test]
    fn test_production_approval_dispatch_path_cannot_bypass_boundary() {
        let env = TestEnv::new("approval-dispatch-blocked");
        let storage = FileStateStorage::new(&env.root);
        let backend = Box::new(IsolatedTestCapsuleUnitBackend::default());
        let launched_units = backend.launched_units.clone();
        let mut runtime =
            RuntimeManager::with_storage_and_backend_isolated_for_test(Box::new(storage), backend);

        let proposal = sample_proposal(&env, &runtime);

        // Seed proposal into runtime state
        runtime
            .state_manager_mut()
            .set_pending_approval(PendingApproval::WorkerTaskProposal(proposal.clone()))
            .unwrap();

        // Exercise the production approval acceptance flow from main.rs lines 223-236
        let outcome = runtime
            .accept_pending_approval()
            .expect("approval acceptance succeeds in ledger");
        match outcome {
            Some(ApprovalOutcome::WorkerTaskApproved(authorized)) => {
                let exec_res = execute_approved_worker_task(&mut runtime, &authorized);
                assert!(
                    matches!(exec_res, Err(RuntimeError::PermissionDenied(_))),
                    "Production approval dispatch must fail closed with PermissionDenied: {exec_res:?}"
                );
            }
            other => panic!("Expected WorkerTaskApproved, got: {other:?}"),
        }

        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Production approval dispatch path must produce zero launch attempts"
        );
    }

    /// 7. Gated worker operator commands fail closed and protect operator authority.
    /// Asserts that worker.report, worker.stop, and worker.quarantine return PermissionDenied,
    /// never terminate unrelated units, and never modify operator authority.
    #[test]
    fn test_gated_worker_operator_commands_fail_closed_and_protect_authority() {
        let env = TestEnv::new("gated-commands");
        let storage = FileStateStorage::new(&env.root);
        let backend = Box::new(IsolatedTestCapsuleUnitBackend::default());
        let launched_units = backend.launched_units.clone();
        let mut runtime =
            RuntimeManager::with_storage_and_backend_isolated_for_test(Box::new(storage), backend);

        // worker.report fails closed with PermissionDenied
        let report_res = read_worker_report(None);
        assert!(
            matches!(report_res, Err(RuntimeError::PermissionDenied(_))),
            "worker.report must fail closed with PermissionDenied: {report_res:?}"
        );

        // worker.stop fails closed with PermissionDenied
        let stop_res = stop_worker(&mut runtime);
        assert!(
            matches!(stop_res, Err(RuntimeError::PermissionDenied(_))),
            "worker.stop must fail closed with PermissionDenied: {stop_res:?}"
        );
        assert_eq!(runtime.capsule_manager().active_count(), 0);

        // worker.quarantine fails closed with PermissionDenied and DOES NOT quarantine operator
        let quarantine_res = quarantine_worker(&mut runtime);
        assert!(
            matches!(quarantine_res, Err(RuntimeError::PermissionDenied(_))),
            "worker.quarantine must fail closed with PermissionDenied: {quarantine_res:?}"
        );

        // Assert operator requester identity remains unquarantined and authority remains operational
        let operator_id = runtime
            .operator_requester_identity()
            .expect("operator identity available");
        assert!(
            !runtime
                .capability_manager()
                .is_requester_quarantined(&operator_id.requester_uid),
            "Operator requester identity must NEVER be quarantined by worker commands"
        );
        assert!(
            !runtime.capability_manager().is_lockdown(),
            "Runtime authority must not be placed in lockdown by gated worker commands"
        );

        assert_eq!(
            launched_units.lock().unwrap().len(),
            0,
            "Gated commands must produce zero launch attempts"
        );
    }

    /// 8. Help, agent status, and worker status reflect the disabled execution gate.
    #[test]
    fn test_help_and_agent_status_truthfully_report_disabled_gate() {
        let env = TestEnv::new("status-truthfulness");
        let storage = FileStateStorage::new(&env.root);
        let runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(storage));

        // Agent list must report Hermes as disabled in DP1
        let agent_list = render_agent_list();
        assert!(
            agent_list.contains("DISABLED IN DP1"),
            "agent.list must state that Hermes is DISABLED IN DP1: {agent_list}"
        );

        // Hermes status must report execution gate disabled
        let hermes_status = render_hermes_status();
        assert!(
            hermes_status.contains("Execution Gate: DISABLED IN DP1"),
            "agent.hermes.status must report Execution Gate: DISABLED IN DP1: {hermes_status}"
        );

        // Worker status must report execution gate disabled
        let worker_status = render_worker_status(&runtime);
        assert!(
            worker_status.contains("Execution Gate:     DISABLED IN DP1"),
            "worker.status must report Execution Gate: DISABLED IN DP1: {worker_status}"
        );

        // Help text must describe the disabled state
        let help = crate::cli::render_help(Some("worker"));
        assert!(
            help.contains("Execution disabled in BEAR DP1"),
            "help worker must explain that execution is disabled: {help}"
        );
    }

    /// 9. Existing containment and authority infrastructure remains operational.
    /// Demonstrates that CapsuleManager Landlock/cgroups/seccomp probing and capability management
    /// were NOT removed or weakened.
    #[test]
    fn test_existing_containment_and_authority_infrastructure_remains_operational() {
        let env = TestEnv::new("containment-operational");
        let storage = FileStateStorage::new(&env.root);
        let runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(storage));

        // Host containment probe remains operational
        let probe = LinuxContainmentProbe::new();
        let report = probe.render_host_compatibility_report();
        assert!(
            report.contains("B.E.A.R. HOST COMPATIBILITY & CONTAINMENT DIAGNOSTIC"),
            "Containment probe must render full diagnostic report"
        );
        assert!(
            report.contains("Landlock filesystem sandbox"),
            "Containment probe must include Landlock"
        );
        assert!(
            report.contains("cgroup v2 controllers"),
            "Containment probe must include cgroups v2"
        );

        // Capability authority ledger and lockdown remain operational
        let cap_manager = runtime.capability_manager();
        assert!(
            !cap_manager.is_lockdown(),
            "Capability manager lockdown state is operational"
        );
        assert!(
            runtime.capsule_manager().runtime_epoch_uid().len() >= 8,
            "Capsule manager runtime epoch is operational"
        );
    }

    /// 10. Standalone BEAR informational functions remain available.
    /// Verifies host.check, models.list, hardware.show, system.status, statememory.status, help, version.
    #[test]
    fn test_standalone_bear_informational_functions_remain_available() {
        let env = TestEnv::new("standalone-informational");
        let storage = FileStateStorage::new(&env.root);
        let mut runtime = RuntimeManager::with_storage_isolated_for_test(Box::new(storage));
        runtime.register(Box::new(
            crate::runtime::machine_profile_runtime::MachineProfileRuntimeService::new_default(),
        ));

        // 1. host.check
        let host_check = LinuxContainmentProbe::new().render_host_compatibility_report();
        assert!(!host_check.is_empty());

        // 2. models.list
        let models = crate::runtime::first_run::FirstRunAdvisor::probe_ollama();
        assert!(!models.is_empty());

        // 3. hardware.show
        let hw = crate::cli::execute_read(OperationId::HardwareShow, &mut runtime).unwrap();
        assert!(!hw.is_empty());

        // 4. system.status
        let sys = crate::cli::execute_read(OperationId::SystemStatus, &mut runtime).unwrap();
        assert!(!sys.is_empty());

        // 5. statememory.status
        let sm = crate::cli::execute_read(OperationId::StateMemoryStatus, &mut runtime).unwrap();
        assert!(!sm.is_empty());

        // 6. help
        let help = crate::cli::render_help(None);
        assert!(help.contains("Command Index"));

        // 7. version
        let ver = crate::service::build_identity::build_identity_text();
        assert!(ver.contains("bear") || ver.contains("WorkbenchOS") || ver.contains("BEAR"));
    }
}
