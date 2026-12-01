#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use crate::runtime::error::RuntimeError;
    use crate::runtime::machine_profile::{
        CpuInfo, HardwareFingerprint, MachineProfile, ProfileSection,
    };
    use crate::runtime::machine_profile_service::{
        MachineProfileRefresh, MachineProfileService, MachineProfileStore, PROFILE_MAX_AGE_SECONDS,
        SystemProbe,
    };

    #[derive(Default)]
    struct ProbeState {
        fingerprints: VecDeque<Result<HardwareFingerprint, RuntimeError>>,
        profiles: VecDeque<Result<MachineProfile, RuntimeError>>,
        fingerprint_calls: usize,
        profile_calls: usize,
    }

    #[derive(Clone)]
    struct FakeProbe {
        state: Arc<Mutex<ProbeState>>,
    }

    impl SystemProbe for FakeProbe {
        fn fingerprint(&self) -> Result<HardwareFingerprint, RuntimeError> {
            let mut state = self.state.lock().expect("probe lock");
            state.fingerprint_calls += 1;
            state
                .fingerprints
                .pop_front()
                .unwrap_or_else(|| Err(RuntimeError::ResourceUnavailable("no fingerprint".into())))
        }

        fn probe(&self, captured_at_unix_seconds: u64) -> Result<MachineProfile, RuntimeError> {
            let mut state = self.state.lock().expect("probe lock");
            state.profile_calls += 1;
            let mut profile = state
                .profiles
                .pop_front()
                .unwrap_or_else(|| Err(RuntimeError::ResourceUnavailable("no profile".into())))?;
            profile.captured_at_unix_seconds = captured_at_unix_seconds;
            Ok(profile)
        }
    }

    #[derive(Default)]
    struct StoreState {
        profile: Option<MachineProfile>,
        save_count: usize,
        fail_save: bool,
    }

    #[derive(Clone)]
    struct FakeStore {
        state: Arc<Mutex<StoreState>>,
    }

    impl MachineProfileStore for FakeStore {
        fn load(&self) -> Result<Option<MachineProfile>, RuntimeError> {
            Ok(self.state.lock().expect("store lock").profile.clone())
        }

        fn save(&self, profile: &MachineProfile) -> Result<(), RuntimeError> {
            let mut state = self.state.lock().expect("store lock");
            if state.fail_save {
                return Err(RuntimeError::IOError("save failed".into()));
            }
            state.profile = Some(profile.clone());
            state.save_count += 1;
            Ok(())
        }
    }

    fn fingerprint(value: &str) -> HardwareFingerprint {
        HardwareFingerprint::from_identifiers([value])
    }

    fn profile(captured_at: u64, fingerprint_value: &str, cpu_model: &str) -> MachineProfile {
        let mut profile = MachineProfile::unprobed(captured_at, fingerprint(fingerprint_value));
        profile.cpu = ProfileSection::available(CpuInfo {
            model: cpu_model.to_string(),
            physical_packages: Some(1),
            physical_cores: Some(4),
            logical_processors: 8,
            max_mhz: Some(4_000),
        });
        profile
    }

    fn service(
        cached: Option<MachineProfile>,
        fingerprints: Vec<Result<HardwareFingerprint, RuntimeError>>,
        profiles: Vec<Result<MachineProfile, RuntimeError>>,
    ) -> (
        MachineProfileService,
        Arc<Mutex<ProbeState>>,
        Arc<Mutex<StoreState>>,
    ) {
        let probe_state = Arc::new(Mutex::new(ProbeState {
            fingerprints: fingerprints.into(),
            profiles: profiles.into(),
            ..ProbeState::default()
        }));
        let store_state = Arc::new(Mutex::new(StoreState {
            profile: cached,
            ..StoreState::default()
        }));
        let service = MachineProfileService::new(
            Box::new(FakeProbe {
                state: probe_state.clone(),
            }),
            Box::new(FakeStore {
                state: store_state.clone(),
            }),
        );
        (service, probe_state, store_state)
    }

    #[test]
    fn first_boot_probes_and_saves_the_initial_authoritative_profile() {
        let candidate = profile(0, "machine-a", "CPU A");
        let (mut service, probe, store) = service(None, vec![], vec![Ok(candidate)]);

        let refresh = service.initialize(1_000).expect("initializes");

        assert_eq!(refresh, MachineProfileRefresh::CreatedInitialProfile);
        assert_eq!(
            service.active_profile().unwrap().captured_at_unix_seconds,
            1_000
        );
        assert!(service.pending_update().is_none());
        assert_eq!(probe.lock().unwrap().profile_calls, 1);
        assert_eq!(store.lock().unwrap().save_count, 1);
    }

    #[test]
    fn fresh_matching_cache_is_reused_without_a_full_probe() {
        let cached = profile(1_000, "machine-a", "CPU A");
        let current = cached.fingerprint.clone();
        let (mut service, probe, store) = service(Some(cached), vec![Ok(current)], vec![]);

        let refresh = service
            .initialize(1_000 + PROFILE_MAX_AGE_SECONDS - 1)
            .unwrap();

        assert_eq!(refresh, MachineProfileRefresh::ReusedFreshCache);
        assert_eq!(probe.lock().unwrap().profile_calls, 0);
        assert_eq!(store.lock().unwrap().save_count, 0);
    }

    #[test]
    fn stale_matching_cache_refreshes_and_saves_automatically() {
        let cached = profile(1_000, "machine-a", "CPU A");
        let current = cached.fingerprint.clone();
        let refreshed = profile(0, "machine-a", "CPU A refreshed");
        let (mut service, probe, store) =
            service(Some(cached), vec![Ok(current)], vec![Ok(refreshed)]);

        let refresh = service.initialize(1_000 + PROFILE_MAX_AGE_SECONDS).unwrap();

        assert_eq!(refresh, MachineProfileRefresh::RefreshedStaleCache);
        assert_eq!(
            service.active_profile().unwrap().cpu.value().unwrap().model,
            "CPU A refreshed"
        );
        assert!(service.pending_update().is_none());
        assert_eq!(probe.lock().unwrap().profile_calls, 1);
        assert_eq!(store.lock().unwrap().save_count, 1);
    }

    #[test]
    fn stale_refresh_stages_changed_candidate_even_if_lightweight_check_failed() {
        let cached = profile(1_000, "machine-a", "CPU A");
        let candidate = profile(0, "machine-b", "CPU B");
        let (mut service, probe, store) = service(
            Some(cached),
            vec![Err(RuntimeError::ResourceUnavailable(
                "lightweight fingerprint unavailable".to_string(),
            ))],
            vec![Ok(candidate)],
        );

        let refresh = service.initialize(1_000 + PROFILE_MAX_AGE_SECONDS).unwrap();

        assert_eq!(refresh, MachineProfileRefresh::HardwareChangePending);
        assert_eq!(
            service.active_profile().unwrap().cpu.value().unwrap().model,
            "CPU A"
        );
        assert_eq!(
            service
                .pending_update()
                .unwrap()
                .candidate
                .cpu
                .value()
                .unwrap()
                .model,
            "CPU B"
        );
        assert_eq!(probe.lock().unwrap().profile_calls, 1);
        assert_eq!(store.lock().unwrap().save_count, 0);
    }

    #[test]
    fn changed_fingerprint_stages_candidate_without_replacing_authority() {
        let cached = profile(1_000, "machine-a", "CPU A");
        let candidate = profile(0, "machine-b", "CPU B");
        let (mut service, _, store) = service(
            Some(cached),
            vec![Ok(fingerprint("machine-b"))],
            vec![Ok(candidate)],
        );

        let refresh = service.initialize(2_000).unwrap();

        assert_eq!(refresh, MachineProfileRefresh::HardwareChangePending);
        assert_eq!(
            service.active_profile().unwrap().cpu.value().unwrap().model,
            "CPU A"
        );
        assert_eq!(
            service
                .pending_update()
                .unwrap()
                .candidate
                .cpu
                .value()
                .unwrap()
                .model,
            "CPU B"
        );
        assert_eq!(store.lock().unwrap().save_count, 0);
        assert!(
            service
                .render_pending_diff()
                .unwrap()
                .contains("CPU changed")
        );
    }

    #[test]
    fn approval_is_transactional_and_rejection_discards_the_candidate() {
        let cached = profile(1_000, "machine-a", "CPU A");
        let candidate = profile(0, "machine-b", "CPU B");
        let (mut service, _, store) = service(
            Some(cached),
            vec![Ok(fingerprint("machine-b"))],
            vec![Ok(candidate)],
        );
        service.initialize(2_000).unwrap();

        store.lock().unwrap().fail_save = true;
        assert!(service.approve_pending().is_err());
        assert_eq!(
            service.active_profile().unwrap().cpu.value().unwrap().model,
            "CPU A"
        );
        assert!(service.pending_update().is_some());

        store.lock().unwrap().fail_save = false;
        let approved = service.approve_pending().unwrap().unwrap();
        assert_eq!(approved.cpu.value().unwrap().model, "CPU B");
        assert_eq!(
            service.active_profile().unwrap().cpu.value().unwrap().model,
            "CPU B"
        );
        assert!(service.pending_update().is_none());

        let next = profile(0, "machine-c", "CPU C");
        service.replace_probe_for_test(Box::new(FakeProbe {
            state: Arc::new(Mutex::new(ProbeState {
                fingerprints: vec![Ok(fingerprint("machine-c"))].into(),
                profiles: vec![Ok(next)].into(),
                ..ProbeState::default()
            })),
        }));
        service.refresh(3_000).unwrap();
        assert!(service.reject_pending().is_some());
        assert_eq!(
            service.active_profile().unwrap().cpu.value().unwrap().model,
            "CPU B"
        );
    }
}
