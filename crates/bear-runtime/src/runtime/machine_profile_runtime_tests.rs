#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use crate::runtime::RuntimeManager;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::machine_profile::{
        CpuInfo, HardwareFingerprint, MachineProfile, ProfileSection,
    };
    use crate::runtime::machine_profile_runtime::{
        MachineProfileAccess, MachineProfileRuntimeService,
    };
    use crate::runtime::machine_profile_service::{
        MachineProfileService, MachineProfileStore, SystemProbe,
    };
    use crate::runtime::service::RuntimeService;

    struct StaticProbe {
        profile: MachineProfile,
    }

    impl SystemProbe for StaticProbe {
        fn fingerprint(&self) -> Result<HardwareFingerprint, RuntimeError> {
            Ok(self.profile.fingerprint.clone())
        }

        fn probe(&self, captured_at_unix_seconds: u64) -> Result<MachineProfile, RuntimeError> {
            let mut profile = self.profile.clone();
            profile.captured_at_unix_seconds = captured_at_unix_seconds;
            Ok(profile)
        }
    }

    #[derive(Clone, Default)]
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

    fn fixture_profile() -> MachineProfile {
        let mut profile = MachineProfile::unprobed(
            1,
            HardwareFingerprint::from_identifiers(["fixture-machine"]),
        );
        profile.cpu = ProfileSection::available(CpuInfo {
            model: "Fixture CPU".to_string(),
            physical_packages: Some(1),
            physical_cores: Some(4),
            logical_processors: 8,
            max_mhz: Some(4_000),
        });
        profile
    }

    #[test]
    fn runtime_access_rejects_missing_machine_profile_service() {
        let runtime = RuntimeManager::new();

        let error = runtime.machine_profile_status().unwrap_err();

        assert!(
            error
                .to_string()
                .contains("Machine profile service is not registered")
        );
    }

    #[test]
    fn registered_runtime_service_exposes_authoritative_profile_reads() {
        let profile = fixture_profile();
        let inner = MachineProfileService::new(
            Box::new(StaticProbe { profile }),
            Box::new(MemoryStore::default()),
        );
        let mut service = MachineProfileRuntimeService::with_service(inner);
        service.initialize().expect("service initializes");

        let mut runtime = RuntimeManager::new();
        runtime.register(Box::new(service));

        let status = runtime.machine_profile_status().unwrap();
        let details = runtime.machine_profile_show().unwrap();

        assert!(status.contains("MACHINE PROFILE STATUS"));
        assert!(details.contains("Fixture CPU"));
        assert!(runtime.machine_profile_active().unwrap().is_some());
    }
}
