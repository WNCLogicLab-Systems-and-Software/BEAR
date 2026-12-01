use std::sync::{Arc, Mutex};

use crate::runtime::capability_store::AutomationSettingsStore;
use crate::runtime::error::RuntimeError;
use crate::runtime::health::HealthStatus;
use crate::runtime::operating_profile::OperatingProfile;
use crate::runtime::profile_automation::{
    AutomationDecision, ProfileAutomationSettings, ProfileAutonomy,
};
use crate::runtime::profile_recommendation::ProfileRecommendation;
use crate::runtime::profile_runtime::ProfileRuntimeService;
use crate::runtime::service::RuntimeService;

#[derive(Clone, Default)]
struct MemorySettingsStore {
    value: Arc<Mutex<Option<ProfileAutomationSettings>>>,
    load_error: Arc<Mutex<Option<String>>>,
    fail_save: Arc<Mutex<bool>>,
}

impl AutomationSettingsStore for MemorySettingsStore {
    fn load(&self) -> Result<Option<ProfileAutomationSettings>, RuntimeError> {
        if let Some(error) = self.load_error.lock().unwrap().clone() {
            return Err(RuntimeError::IOError(error));
        }
        Ok(self.value.lock().unwrap().clone())
    }

    fn save(&self, value: &ProfileAutomationSettings) -> Result<(), RuntimeError> {
        if *self.fail_save.lock().unwrap() {
            return Err(RuntimeError::IOError("fixture save failure".to_string()));
        }
        *self.value.lock().unwrap() = Some(value.clone());
        Ok(())
    }
}

fn recommendation(profile: OperatingProfile) -> ProfileRecommendation {
    ProfileRecommendation {
        profile,
        priority: 60,
        urgent: false,
        reason_codes: vec!["fixture".to_string()],
        explanation: "fixture".to_string(),
    }
}

#[test]
fn missing_settings_start_in_manual_mode() {
    let mut service = ProfileRuntimeService::new(Box::new(MemorySettingsStore::default()), None);

    service.initialize().unwrap();

    assert_eq!(service.health(), HealthStatus::Healthy);
    assert_eq!(
        service.settings().unwrap().autonomy,
        ProfileAutonomy::Manual
    );
}

#[test]
fn corrupt_settings_fall_back_to_manual_and_degraded_health() {
    let store = MemorySettingsStore::default();
    *store.load_error.lock().unwrap() = Some("corrupt fixture".to_string());
    let mut service = ProfileRuntimeService::new(Box::new(store), None);

    service.initialize().unwrap();

    assert_eq!(service.health(), HealthStatus::Degraded);
    assert_eq!(
        service.settings().unwrap().autonomy,
        ProfileAutonomy::Manual
    );
    assert!(
        service
            .load_warning()
            .unwrap()
            .unwrap()
            .contains("rejected")
    );
}

#[test]
fn autonomy_change_is_persisted_before_becoming_visible() {
    let store = MemorySettingsStore::default();
    let inspect = store.clone();
    let service = ProfileRuntimeService::new(Box::new(store), None);

    service.set_autonomy(ProfileAutonomy::Automatic).unwrap();

    assert_eq!(
        service.settings().unwrap().autonomy,
        ProfileAutonomy::Automatic
    );
    assert_eq!(
        inspect.load().unwrap().unwrap().autonomy,
        ProfileAutonomy::Automatic
    );
}

#[test]
fn failed_save_rolls_back_autonomy_change() {
    let store = MemorySettingsStore::default();
    *store.fail_save.lock().unwrap() = true;
    let service = ProfileRuntimeService::new(Box::new(store), None);

    assert!(service.set_autonomy(ProfileAutonomy::Automatic).is_err());
    assert_eq!(
        service.settings().unwrap().autonomy,
        ProfileAutonomy::Manual
    );
}

#[test]
fn manual_activation_persists_profile_and_pause() {
    let store = MemorySettingsStore::default();
    let inspect = store.clone();
    let service = ProfileRuntimeService::new(Box::new(store), None);

    service
        .record_manual_activation(OperatingProfile::Gaming, 100)
        .unwrap();

    let settings = service.settings().unwrap();
    assert_eq!(settings.active_profile, OperatingProfile::Gaming);
    assert_eq!(settings.manual_pause_until_unix_seconds, Some(1_900));
    assert_eq!(inspect.load().unwrap(), Some(settings));
}

#[test]
fn recommend_mode_records_last_recommendation_without_activation() {
    let service = ProfileRuntimeService::new(Box::new(MemorySettingsStore::default()), None);
    service.set_autonomy(ProfileAutonomy::Recommend).unwrap();
    let expected = recommendation(OperatingProfile::Research);

    assert_eq!(
        service.evaluate(Some(expected.clone()), 100).unwrap(),
        AutomationDecision::Recommend(expected.clone())
    );
    assert_eq!(service.last_recommendation().unwrap(), Some(expected));
    assert_eq!(
        service.settings().unwrap().active_profile,
        OperatingProfile::Development
    );
}

#[test]
fn lock_and_unlock_are_persisted() {
    let store = MemorySettingsStore::default();
    let inspect = store.clone();
    let service = ProfileRuntimeService::new(Box::new(store), None);

    service
        .lock_profile(OperatingProfile::Development, 30, 100)
        .unwrap();
    assert!(service.settings().unwrap().profile_lock.is_some());
    assert!(inspect.load().unwrap().unwrap().profile_lock.is_some());

    assert!(service.unlock_profile().unwrap());
    assert!(service.settings().unwrap().profile_lock.is_none());
    assert!(inspect.load().unwrap().unwrap().profile_lock.is_none());
}
