#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::RwLock;

    use crate::runtime::configuration::RuntimeConfiguration;
    use crate::runtime::database::{FileStateStorage, StateStorage};
    use crate::runtime::error::RuntimeError;
    use crate::runtime::health::HealthStatus;
    use crate::runtime::state::{RecoveryMode, RuntimeState, ServiceStateRecord};
    use crate::runtime::state_manager::StateManager;

    /// In-memory storage backend for testing (no filesystem dependency).
    struct MemoryStorage {
        state: RwLock<Option<RuntimeState>>,
        config: RwLock<Option<RuntimeConfiguration>>,
    }

    impl MemoryStorage {
        fn new() -> Self {
            Self {
                state: RwLock::new(None),
                config: RwLock::new(None),
            }
        }

        /// Pre-seed a state into the in-memory store (simulates a previous session).
        fn seed_state(&self, state: RuntimeState) {
            *self.state.write().unwrap() = Some(state);
        }
    }

    impl StateStorage for MemoryStorage {
        fn save_state(&self, state: &RuntimeState) -> Result<(), RuntimeError> {
            *self.state.write().unwrap() = Some(state.clone());
            Ok(())
        }

        fn load_state(&self) -> Result<Option<RuntimeState>, RuntimeError> {
            Ok(self.state.read().unwrap().clone())
        }

        fn save_configuration(&self, config: &RuntimeConfiguration) -> Result<(), RuntimeError> {
            *self.config.write().unwrap() = Some(config.clone());
            Ok(())
        }

        fn load_configuration(&self) -> Result<Option<RuntimeConfiguration>, RuntimeError> {
            Ok(self.config.read().unwrap().clone())
        }

        fn clear_state(&self) -> Result<(), RuntimeError> {
            *self.state.write().unwrap() = None;
            *self.config.write().unwrap() = None;
            Ok(())
        }
    }

    // ── Test 1: State Creation ───────────────────────────────────────

    #[test]
    fn state_creation_test() {
        let state = RuntimeState::default();

        assert_eq!(state.system_status, HealthStatus::Initializing);
        assert_eq!(state.last_boot_time, 0);
        assert_eq!(state.last_shutdown_time, 0);
        assert_eq!(state.uptime, 0);
        assert_eq!(state.shutdown_reason, "Initial Boot");
        assert_eq!(state.recovery_mode, RecoveryMode::Normal);
        assert!(state.clean_shutdown);
        assert_eq!(state.consecutive_crashes, 0);
        assert!(state.service_states.is_empty());
        assert!(state.resource_history.is_empty());
        assert_eq!(state.task_history.total_completed, 0);
        assert_eq!(state.task_history.total_failed, 0);
        assert!(state.task_history.last_failed_task.is_none());
        assert_eq!(state.capability_history.grants_issued, 0);
        assert_eq!(state.capability_history.denied_requests, 0);
        assert_eq!(state.capability_history.revoked_grants, 0);
    }

    // ── Test 2: State Save ───────────────────────────────────────────

    #[test]
    fn state_save_test() {
        let storage = MemoryStorage::new();
        let mut state = RuntimeState::default();
        state.system_status = HealthStatus::Healthy;
        state.last_boot_time = 1000;
        state.task_history.total_completed = 42;
        state.capability_history.grants_issued = 7;

        let result = storage.save_state(&state);
        assert!(result.is_ok());

        let loaded = storage.load_state().unwrap();
        assert!(loaded.is_some());

        let loaded = loaded.unwrap();
        assert_eq!(loaded.system_status, HealthStatus::Healthy);
        assert_eq!(loaded.last_boot_time, 1000);
        assert_eq!(loaded.task_history.total_completed, 42);
        assert_eq!(loaded.capability_history.grants_issued, 7);
    }

    // ── Test 3: State Load ───────────────────────────────────────────

    #[test]
    fn state_load_test() {
        let storage = MemoryStorage::new();

        // No state stored yet
        let empty = storage.load_state().unwrap();
        assert!(empty.is_none());

        // Seed state and reload
        let mut state = RuntimeState::default();
        state.system_status = HealthStatus::Degraded;
        state.task_history.total_failed = 3;
        state.task_history.last_failed_task = Some("gpu_inference".to_string());
        storage.seed_state(state);

        let loaded = storage.load_state().unwrap().unwrap();
        assert_eq!(loaded.system_status, HealthStatus::Degraded);
        assert_eq!(loaded.task_history.total_failed, 3);
        assert_eq!(
            loaded.task_history.last_failed_task,
            Some("gpu_inference".to_string())
        );
    }

    // ── Test 4: Configuration Defaults ───────────────────────────────

    #[test]
    fn configuration_default_test() {
        let config = RuntimeConfiguration::default();

        assert!(config.runtime.auto_restart);
        assert!(!config.runtime.safe_mode);
        assert_eq!(config.runtime.logging_level, "INFO");

        assert_eq!(config.resources.cpu_limit, 100);
        assert_eq!(config.resources.memory_limit, 100);
        assert_eq!(config.resources.gpu_limit, 90);

        assert_eq!(config.scheduler.max_parallel_tasks, 8);
        assert!(config.scheduler.allow_background_tasks);

        assert_eq!(config.security.capability_policy, "strict");
        assert!(!config.security.require_confirmation);
    }

    // ── Test 5: Configuration Save ───────────────────────────────────

    #[test]
    fn configuration_save_test() {
        let storage = MemoryStorage::new();
        let mut config = RuntimeConfiguration::default();
        config.resources.gpu_limit = 75;
        config.scheduler.max_parallel_tasks = 4;

        let result = storage.save_configuration(&config);
        assert!(result.is_ok());

        let loaded = storage.load_configuration().unwrap().unwrap();
        assert_eq!(loaded.resources.gpu_limit, 75);
        assert_eq!(loaded.scheduler.max_parallel_tasks, 4);
    }

    // ── Test 6: Shutdown Checkpoint ──────────────────────────────────

    #[test]
    fn shutdown_checkpoint_test() {
        let storage = MemoryStorage::new();
        let mut mgr = StateManager::new(Box::new(storage));

        // Initialize (first boot, no previous state)
        let mode = mgr.initialize().unwrap();
        assert_eq!(mode, RecoveryMode::Normal);

        // Record some activity
        mgr.record_task_completion();
        mgr.record_task_completion();
        mgr.record_capability_event(true, false);

        // Graceful shutdown
        let result = mgr.shutdown("Normal shutdown");
        assert!(result.is_ok());

        assert!(mgr.state().clean_shutdown);
        assert_eq!(mgr.state().shutdown_reason, "Normal shutdown");
        assert_eq!(mgr.state().task_history.total_completed, 2);
        assert_eq!(mgr.state().capability_history.grants_issued, 1);
    }

    // ── Test 7: Crash Detection ──────────────────────────────────────

    #[test]
    fn crash_detection_test() {
        let storage = MemoryStorage::new();

        // Simulate a previous session that crashed (clean_shutdown = false)
        let mut crashed_state = RuntimeState::default();
        crashed_state.clean_shutdown = false;
        crashed_state.system_status = HealthStatus::Healthy;
        crashed_state.task_history.total_completed = 100;
        storage.seed_state(crashed_state);

        let mut mgr = StateManager::new(Box::new(storage));
        let mode = mgr.initialize().unwrap();

        assert_eq!(mode, RecoveryMode::Recovering);
        assert_eq!(mgr.consecutive_crashes(), 1);
        // History should be carried forward
        assert_eq!(mgr.task_history().total_completed, 100);
    }

    // ── Test 8: Safe Mode ────────────────────────────────────────────

    struct TempStorage(PathBuf);

    impl TempStorage {
        fn new() -> Self {
            let mut nonce = [0_u8; 8];
            getrandom::fill(&mut nonce).unwrap();
            let path = std::env::temp_dir().join(format!(
                "bear-runtime-persistence-{}-{:016x}",
                std::process::id(),
                u64::from_le_bytes(nonce)
            ));
            std::fs::create_dir(&path).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
            }
            Self(path)
        }

        fn storage(&self) -> FileStateStorage {
            FileStateStorage::new(&self.0)
        }
    }

    impl Drop for TempStorage {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn safe_mode_test() {
        let temp = TempStorage::new();
        let mut first = StateManager::new(Box::new(temp.storage()));
        assert_eq!(first.initialize().unwrap(), RecoveryMode::Normal);
        drop(first); // Simulate an unclean exit without a shutdown checkpoint.

        for expected_count in 1..=2 {
            let mut mgr = StateManager::new(Box::new(temp.storage()));
            assert_eq!(mgr.initialize().unwrap(), RecoveryMode::Recovering);
            assert_eq!(mgr.consecutive_crashes(), expected_count);
            assert!(!mgr.configuration().runtime.safe_mode);
        }

        let mut mgr = StateManager::new(Box::new(temp.storage()));
        assert_eq!(mgr.initialize().unwrap(), RecoveryMode::SafeMode);
        assert_eq!(mgr.consecutive_crashes(), 3);
        assert_eq!(mgr.recovery_mode(), RecoveryMode::SafeMode);
        assert!(mgr.configuration().runtime.safe_mode);
        mgr.shutdown("Recovery completed").unwrap();
        drop(mgr);

        let mut next = StateManager::new(Box::new(temp.storage()));
        assert_eq!(next.initialize().unwrap(), RecoveryMode::Normal);
        assert_eq!(next.consecutive_crashes(), 0);
        assert!(!next.configuration().runtime.safe_mode);
    }

    #[test]
    fn explicitly_configured_safe_mode_enters_safe_mode_without_crashes() {
        let temp = TempStorage::new();
        let storage = temp.storage();

        // Save a configuration with safe_mode explicitly enabled
        let mut config = RuntimeConfiguration::default();
        config.runtime.safe_mode = true;
        storage.save_configuration(&config).unwrap();

        // Boot the manager; it must enter SafeMode immediately with 0 crashes
        let mut mgr = StateManager::new(Box::new(temp.storage()));
        assert_eq!(mgr.initialize().unwrap(), RecoveryMode::SafeMode);
        assert_eq!(mgr.consecutive_crashes(), 0);
        assert_eq!(mgr.recovery_mode(), RecoveryMode::SafeMode);
        assert!(mgr.configuration().runtime.safe_mode);
    }

    #[test]
    fn legacy_state_without_crash_count_remains_readable() {
        let temp = TempStorage::new();
        let storage = temp.storage();
        let mut state = RuntimeState::default();
        state.clean_shutdown = false;
        storage.save_state(&state).unwrap();
        let path = temp.0.join("runtime_state.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        json.as_object_mut().unwrap().remove("consecutive_crashes");
        std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();

        let mut mgr = StateManager::new(Box::new(temp.storage()));
        assert_eq!(mgr.initialize().unwrap(), RecoveryMode::Recovering);
        assert_eq!(mgr.consecutive_crashes(), 1);
    }

    #[test]
    fn state_round_trip_preserves_escaped_strings_and_persisted_metrics() {
        let temp = TempStorage::new();
        let storage = temp.storage();
        let mut state = RuntimeState::default();
        state.shutdown_reason = "quote: \"test\"\nnext line".to_string();
        state.system_status = HealthStatus::Degraded;
        state.recovery_mode = RecoveryMode::SafeMode;
        state.clean_shutdown = false;
        state.consecutive_crashes = 3;
        state.uptime = 42;
        state.task_history.total_failed = 7;
        state.capability_history.denied_requests = 8;
        storage.save_state(&state).unwrap();
        assert_eq!(storage.load_state().unwrap(), Some(state));
        assert_eq!(std::fs::read_dir(&temp.0).unwrap().count(), 1);
    }

    #[test]
    fn malformed_shutdown_and_crash_metadata_are_not_defaulted() {
        let temp = TempStorage::new();
        let storage = temp.storage();
        let path = temp.0.join("runtime_state.json");
        storage.save_state(&RuntimeState::default()).unwrap();
        let original: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for (key, value) in [
            ("clean_shutdown", serde_json::json!("true")),
            ("consecutive_crashes", serde_json::json!(-1)),
            ("consecutive_crashes", serde_json::json!(null)),
        ] {
            let mut json = original.clone();
            json[key] = value;
            std::fs::write(&path, serde_json::to_vec(&json).unwrap()).unwrap();
            assert!(storage.load_state().is_err(), "{key}");
        }
        let mut missing = original.clone();
        missing.as_object_mut().unwrap().remove("clean_shutdown");
        std::fs::write(&path, serde_json::to_vec(&missing).unwrap()).unwrap();
        assert!(storage.load_state().is_err());
        std::fs::write(&path, b"{").unwrap();
        assert!(storage.load_state().is_err());
    }

    #[test]
    fn crash_counter_saturates_instead_of_wrapping() {
        let temp = TempStorage::new();
        let mut state = RuntimeState::default();
        state.clean_shutdown = false;
        state.consecutive_crashes = u32::MAX;
        temp.storage().save_state(&state).unwrap();
        let mut mgr = StateManager::new(Box::new(temp.storage()));
        assert_eq!(mgr.initialize().unwrap(), RecoveryMode::SafeMode);
        assert_eq!(mgr.consecutive_crashes(), u32::MAX);
    }

    #[test]
    fn configuration_file_round_trip_and_compact_legacy_format() {
        let temp = TempStorage::new();
        let storage = temp.storage();
        let path = temp.0.join("configuration.json");
        std::fs::write(
            &path,
            br#"{"auto_restart":false,"safe_mode":true,"gpu_limit":75,"max_parallel_tasks":4}"#,
        )
        .unwrap();

        let config = storage.load_configuration().unwrap().unwrap();
        assert!(!config.runtime.auto_restart);
        assert!(config.runtime.safe_mode);
        assert_eq!(config.resources.gpu_limit, 75);
        assert_eq!(config.scheduler.max_parallel_tasks, 4);
        storage.save_configuration(&config).unwrap();
        assert_eq!(storage.load_configuration().unwrap(), Some(config));
        assert_eq!(std::fs::read_dir(&temp.0).unwrap().count(), 1);
    }

    #[test]
    fn invalid_configuration_is_not_silently_defaulted() {
        let temp = TempStorage::new();
        let storage = temp.storage();
        let path = temp.0.join("configuration.json");
        for invalid in [
            r#"{"auto_restart":true,"safe_mode":"false","gpu_limit":90,"max_parallel_tasks":8}"#,
            r#"{"auto_restart":true,"gpu_limit":90,"max_parallel_tasks":8}"#,
            r#"{"auto_restart":true,"safe_mode":false,"gpu_limit":-1,"max_parallel_tasks":8}"#,
            "{",
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(storage.load_configuration().is_err());
        }
    }

    #[test]
    fn oversized_boot_records_are_rejected_without_replacing_valid_state() {
        let temp = TempStorage::new();
        let storage = temp.storage();
        let state = RuntimeState::default();
        storage.save_state(&state).unwrap();
        let mut oversized = state.clone();
        oversized.shutdown_reason = "x".repeat(64 * 1024);
        assert!(storage.save_state(&oversized).is_err());
        assert_eq!(storage.load_state().unwrap(), Some(state));
        let bytes = vec![b' '; 64 * 1024 + 1];
        std::fs::write(temp.0.join("runtime_state.json"), &bytes).unwrap();
        std::fs::write(temp.0.join("configuration.json"), &bytes).unwrap();
        assert!(storage.load_state().is_err());
        assert!(storage.load_configuration().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn boot_record_read_rejects_links_and_directories() {
        let temp = TempStorage::new();
        let storage = temp.storage();
        let target = temp.0.join("target");
        std::fs::write(&target, b"{}").unwrap();
        std::os::unix::fs::symlink(&target, temp.0.join("runtime_state.json")).unwrap();
        std::fs::create_dir(temp.0.join("configuration.json")).unwrap();
        assert!(storage.load_state().is_err());
        assert!(storage.load_configuration().is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"{}");
    }

    #[test]
    fn recovery_status_is_read_only_and_does_not_clear_evidence() {
        use crate::runtime::state_manager::recovery_status;

        let temp = TempStorage::new();
        let storage = temp.storage();
        let missing = recovery_status(&storage).unwrap();
        assert!(missing.contains("state=absent"));
        assert_eq!(std::fs::read_dir(&temp.0).unwrap().count(), 0);

        let state = RuntimeState {
            clean_shutdown: false,
            consecutive_crashes: 3,
            recovery_mode: RecoveryMode::SafeMode,
            ..RuntimeState::default()
        };
        storage.save_state(&state).unwrap();
        let path = temp.0.join("runtime_state.json");
        let before = std::fs::read(&path).unwrap();
        let report = recovery_status(&storage).unwrap();
        assert!(report.contains("consecutive_crashes=3"));
        assert!(report.contains("recovery_mode=SAFE_MODE"));
        assert_eq!(std::fs::read(&path).unwrap(), before);

        std::fs::write(&path, b"{broken").unwrap();
        assert!(recovery_status(&storage).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"{broken");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn state_directory_ownership_excludes_other_instances_until_drop() {
        let temp = TempStorage::new();
        let mut owner = temp.storage();
        owner.acquire_runtime_ownership().unwrap();
        owner.acquire_runtime_ownership().unwrap();

        let mut competitor = temp.storage();
        assert!(competitor.acquire_runtime_ownership().is_err());
        assert_eq!(std::fs::read_dir(&temp.0).unwrap().count(), 0);

        drop(owner);
        competitor.acquire_runtime_ownership().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn state_directory_ownership_excludes_other_processes() {
        const CHILD_ROOT: &str = "BEAR_OWNERSHIP_TEST_CHILD_ROOT";
        const CHILD_EXPECT: &str = "BEAR_OWNERSHIP_TEST_CHILD_EXPECT";
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let mut storage = FileStateStorage::new(root);
            let acquired = storage.acquire_runtime_ownership().is_ok();
            assert_eq!(acquired, std::env::var(CHILD_EXPECT).unwrap() == "yes");
            return;
        }

        let temp = TempStorage::new();
        let mut owner = temp.storage();
        owner.acquire_runtime_ownership().unwrap();
        let child = |expected: &str| {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "runtime::persistence_tests::tests::state_directory_ownership_excludes_other_processes",
                ])
                .env(CHILD_ROOT, &temp.0)
                .env(CHILD_EXPECT, expected)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        };
        child("no");
        drop(owner);
        child("yes");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn state_directory_ownership_rejects_unsafe_roots() {
        use std::os::unix::fs::PermissionsExt;

        let temp = TempStorage::new();
        let writable = temp.0.join("writable");
        std::fs::create_dir(&writable).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            FileStateStorage::new(&writable)
                .acquire_runtime_ownership()
                .is_err()
        );

        let trusted = temp.0.join("trusted");
        std::fs::create_dir(&trusted).unwrap();
        std::fs::set_permissions(&trusted, std::fs::Permissions::from_mode(0o700)).unwrap();
        FileStateStorage::new(&trusted)
            .acquire_runtime_ownership()
            .unwrap();
        let link = temp.0.join("link");
        std::os::unix::fs::symlink(&trusted, &link).unwrap();
        assert!(
            FileStateStorage::new(&link)
                .acquire_runtime_ownership()
                .is_err()
        );
        assert!(
            FileStateStorage::new("relative")
                .acquire_runtime_ownership()
                .is_err()
        );
        assert!(
            FileStateStorage::new("/")
                .acquire_runtime_ownership()
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owned_storage_rejects_replaced_directory_without_touching_replacement() {
        let temp = TempStorage::new();
        let root = temp.0.join("state");
        let mut owner = FileStateStorage::new(&root);
        owner.acquire_runtime_ownership().unwrap();
        let original = RuntimeState::default();
        owner.save_state(&original).unwrap();

        let moved = temp.0.join("moved");
        std::fs::rename(&root, &moved).unwrap();
        std::fs::create_dir(&root).unwrap();
        let replacement = b"replacement evidence";
        std::fs::write(root.join("runtime_state.json"), replacement).unwrap();

        assert!(owner.load_state().is_err());
        assert!(owner.save_state(&original).is_err());
        assert!(owner.clear_state().is_err());
        assert_eq!(
            std::fs::read(root.join("runtime_state.json")).unwrap(),
            replacement
        );
        assert_eq!(
            FileStateStorage::new(&moved).load_state().unwrap(),
            Some(original)
        );
    }

    // ── Test 9: Runtime Restore ──────────────────────────────────────

    #[test]
    fn runtime_restore_test() {
        let storage = MemoryStorage::new();

        // Session 1: Boot, do work, clean shutdown
        let mut mgr1 = StateManager::new(Box::new(storage));
        let mode1 = mgr1.initialize().unwrap();
        assert_eq!(mode1, RecoveryMode::Normal);

        mgr1.record_task_completion();
        mgr1.record_task_completion();
        mgr1.record_task_completion();
        mgr1.record_capability_event(true, false);
        mgr1.record_capability_event(true, false);
        mgr1.record_failure("model_load_task");

        mgr1.update_service_state(ServiceStateRecord {
            service_name: "Logger".to_string(),
            health_status: HealthStatus::Healthy,
            last_start_time: 1000,
            failure_count: 0,
        });

        mgr1.shutdown("Normal shutdown").unwrap();

        // Verify final state
        assert!(mgr1.state().clean_shutdown);
        assert_eq!(mgr1.state().task_history.total_completed, 3);
        assert_eq!(mgr1.state().task_history.total_failed, 1);
        assert_eq!(
            mgr1.state().task_history.last_failed_task,
            Some("model_load_task".to_string())
        );
        assert_eq!(mgr1.state().capability_history.grants_issued, 2);
        assert_eq!(mgr1.state().service_states.len(), 1);
        assert!(mgr1.state().service_states.contains_key("Logger"));
    }
}
