#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use crate::runtime::error::RuntimeError;
    use crate::runtime::machine_profile::{HardwareFingerprint, MachineProfile};
    use crate::runtime::machine_profile_service::{
        MachineProfileRefresh, MachineProfileService, MachineProfileStore, PROFILE_MAX_AGE_SECONDS,
        SystemProbe,
    };

    struct FailingProbe {
        fingerprint: Result<HardwareFingerprint, String>,
        probe_error: String,
    }

    impl SystemProbe for FailingProbe {
        fn fingerprint(&self) -> Result<HardwareFingerprint, RuntimeError> {
            self.fingerprint
                .clone()
                .map_err(RuntimeError::ResourceUnavailable)
        }

        fn probe(&self, _captured_at_unix_seconds: u64) -> Result<MachineProfile, RuntimeError> {
            Err(RuntimeError::ResourceUnavailable(self.probe_error.clone()))
        }
    }

    #[derive(Clone)]
    struct MemoryStore {
        profile: Arc<Mutex<Option<MachineProfile>>>,
    }

    impl MachineProfileStore for MemoryStore {
        fn load(&self) -> Result<Option<MachineProfile>, RuntimeError> {
            Ok(self.profile.lock().unwrap().clone())
        }

        fn save(&self, profile: &MachineProfile) -> Result<(), RuntimeError> {
            *self.profile.lock().unwrap() = Some(profile.clone());
            Ok(())
        }
    }

    fn profile(captured_at: u64, identity: &str) -> MachineProfile {
        MachineProfile::unprobed(
            captured_at,
            HardwareFingerprint::from_identifiers([identity]),
        )
    }

    fn service(
        cached: Option<MachineProfile>,
        fingerprint: Result<HardwareFingerprint, String>,
        probe_error: &str,
    ) -> MachineProfileService {
        MachineProfileService::new(
            Box::new(FailingProbe {
                fingerprint,
                probe_error: probe_error.to_string(),
            }),
            Box::new(MemoryStore {
                profile: Arc::new(Mutex::new(cached)),
            }),
        )
    }

    #[test]
    fn stale_cache_remains_authoritative_when_startup_refresh_fails() {
        let cached = profile(1_000, "machine-a");
        let fingerprint = cached.fingerprint.clone();
        let mut service = service(Some(cached.clone()), Ok(fingerprint), "probe unavailable");

        let outcome = service.initialize(1_000 + PROFILE_MAX_AGE_SECONDS).unwrap();

        assert_eq!(
            outcome,
            MachineProfileRefresh::ReusedCacheAfterRefreshFailure
        );
        assert_eq!(service.active_profile(), Some(&cached));
        assert!(service.pending_update().is_none());
        let status = service.render_status(1_000 + PROFILE_MAX_AGE_SECONDS);
        assert!(status.contains("reused cache after refresh failure"));
        assert!(status.contains("probe unavailable"));
    }

    #[test]
    fn changed_lightweight_fingerprint_still_reuses_cache_if_full_probe_fails() {
        let cached = profile(1_000, "machine-a");
        let mut service = service(
            Some(cached.clone()),
            Ok(HardwareFingerprint::from_identifiers(["machine-b"])),
            "full profile failed",
        );

        let outcome = service.initialize(2_000).unwrap();

        assert_eq!(
            outcome,
            MachineProfileRefresh::ReusedCacheAfterRefreshFailure
        );
        assert_eq!(service.active_profile(), Some(&cached));
        assert!(service.render_status(2_000).contains("full profile failed"));
    }

    #[test]
    fn first_boot_without_a_cache_still_reports_probe_failure() {
        let mut service = service(
            None,
            Err("fingerprint unavailable".to_string()),
            "initial profile failed",
        );

        let error = service.initialize(1_000).unwrap_err();

        assert!(error.to_string().contains("initial profile failed"));
        assert!(service.active_profile().is_none());
    }
}
