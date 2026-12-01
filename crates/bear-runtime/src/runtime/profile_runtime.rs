use std::any::Any;
use std::sync::{Arc, RwLock};

use crate::runtime::capability_store::{AutomationSettingsStore, FileAutomationSettingsStore};
use crate::runtime::error::RuntimeError;
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::RuntimeEvent;
use crate::runtime::health::HealthStatus;
use crate::runtime::operating_profile::OperatingProfile;
use crate::runtime::profile_automation::{
    AutomationDecision, ProfileAutomationEngine, ProfileAutomationSettings, ProfileAutonomy,
};
use crate::runtime::profile_recommendation::ProfileRecommendation;
use crate::runtime::service::RuntimeService;
use crate::runtime::storage_root::default_state_storage_root;

pub const PROFILE_RUNTIME_SERVICE_NAME: &str = "profile-automation";

struct ProfileRuntimeState {
    engine: ProfileAutomationEngine,
    last_recommendation: Option<ProfileRecommendation>,
    load_warning: Option<String>,
}

pub struct ProfileRuntimeService {
    state: RwLock<ProfileRuntimeState>,
    health: RwLock<HealthStatus>,
    store: Box<dyn AutomationSettingsStore>,
    event_bus: Option<Arc<EventBus>>,
}

impl ProfileRuntimeService {
    pub fn new(store: Box<dyn AutomationSettingsStore>, event_bus: Option<Arc<EventBus>>) -> Self {
        Self {
            state: RwLock::new(ProfileRuntimeState {
                engine: ProfileAutomationEngine::new(ProfileAutomationSettings::default())
                    .expect("default automation settings are valid"),
                last_recommendation: None,
                load_warning: None,
            }),
            health: RwLock::new(HealthStatus::Initializing),
            store,
            event_bus,
        }
    }

    pub fn new_default(event_bus: Option<Arc<EventBus>>) -> Self {
        Self::new(
            Box::new(FileAutomationSettingsStore::from_state_directory(
                default_state_storage_root(),
            )),
            event_bus,
        )
    }

    pub fn reload(&self) -> Result<(), RuntimeError> {
        let (settings, warning) = match self.store.load() {
            Ok(Some(settings)) => (settings, None),
            Ok(None) => (ProfileAutomationSettings::default(), None),
            Err(error) => (
                ProfileAutomationSettings::default(),
                Some(format!(
                    "automation settings were rejected; Manual mode restored: {error}"
                )),
            ),
        };
        let engine = ProfileAutomationEngine::new(settings)?;
        let mut state = self.write_state()?;
        state.engine = engine;
        state.last_recommendation = None;
        state.load_warning = warning;
        Ok(())
    }

    pub fn settings(&self) -> Result<ProfileAutomationSettings, RuntimeError> {
        Ok(self.read_state()?.engine.settings().clone())
    }

    pub fn load_warning(&self) -> Result<Option<String>, RuntimeError> {
        Ok(self.read_state()?.load_warning.clone())
    }

    pub fn last_recommendation(&self) -> Result<Option<ProfileRecommendation>, RuntimeError> {
        Ok(self.read_state()?.last_recommendation.clone())
    }

    pub fn evaluate(
        &self,
        recommendation: Option<ProfileRecommendation>,
        now: u64,
    ) -> Result<AutomationDecision, RuntimeError> {
        let mut state = self.write_state()?;
        let decision = state.engine.evaluate(recommendation, now);
        state.last_recommendation = match &decision {
            AutomationDecision::Recommend(value) | AutomationDecision::Activate(value) => {
                Some(value.clone())
            }
            AutomationDecision::None => None,
        };
        let event =
            state
                .last_recommendation
                .as_ref()
                .map(|value| RuntimeEvent::ProfileRecommended {
                    profile: value.profile.label().to_string(),
                    reason_codes: value.reason_codes.clone(),
                });
        drop(state);
        if let Some(event) = event {
            self.publish(event);
        }
        Ok(decision)
    }

    pub fn set_autonomy(&self, autonomy: ProfileAutonomy) -> Result<(), RuntimeError> {
        self.transactional_settings_update(
            |engine| engine.set_autonomy(autonomy),
            RuntimeEvent::ProfileAutonomyChanged {
                mode: autonomy_label(autonomy).to_string(),
            },
        )
    }

    pub fn record_manual_activation(
        &self,
        profile: OperatingProfile,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let previous = self.settings()?.active_profile;
        self.transactional_settings_update(
            |engine| engine.record_manual_activation(profile, now),
            RuntimeEvent::ProfileActivatedManually {
                previous_profile: previous.label().to_string(),
                profile: profile.label().to_string(),
            },
        )
    }

    pub fn record_successful_automatic_activation(
        &self,
        recommendation: &ProfileRecommendation,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let previous = self.settings()?.active_profile;
        let event = RuntimeEvent::ProfileActivatedAutomatically {
            previous_profile: previous.label().to_string(),
            profile: recommendation.profile.label().to_string(),
            reason_codes: recommendation.reason_codes.clone(),
        };
        self.transactional_settings_update(
            |engine| engine.record_successful_automatic_activation(recommendation, now),
            event,
        )
    }

    pub fn record_failed_activation(
        &self,
        profile: OperatingProfile,
        reason_code: &str,
    ) -> Result<(), RuntimeError> {
        self.write_state()?.engine.record_failed_activation();
        self.publish(RuntimeEvent::ProfileActivationFailed {
            profile: profile.label().to_string(),
            reason_code: bounded_reason(reason_code),
        });
        Ok(())
    }

    pub fn lock_profile(
        &self,
        profile: OperatingProfile,
        minutes: u64,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let expires = now
            .checked_add(minutes.checked_mul(60).ok_or_else(|| {
                RuntimeError::InvalidConfiguration("profile lock duration overflowed".to_string())
            })?)
            .ok_or_else(|| {
                RuntimeError::InvalidConfiguration("profile lock expiry overflowed".to_string())
            })?;
        self.transactional_settings_update(
            |engine| engine.lock_profile(profile, minutes, now).map(|_| ()),
            RuntimeEvent::ProfileLockSet {
                profile: profile.label().to_string(),
                expires_at_unix_seconds: expires,
            },
        )
    }

    pub fn unlock_profile(&self) -> Result<bool, RuntimeError> {
        let previous = self.settings()?;
        if previous.profile_lock.is_none() {
            return Ok(false);
        }
        self.transactional_settings_update(
            |engine| {
                engine.unlock_profile();
            },
            RuntimeEvent::ProfileLockCleared,
        )?;
        Ok(true)
    }

    fn transactional_settings_update<F, R>(
        &self,
        update: F,
        event: RuntimeEvent,
    ) -> Result<(), RuntimeError>
    where
        F: FnOnce(&mut ProfileAutomationEngine) -> R,
        R: IntoUpdateResult,
    {
        let mut state = self.write_state()?;
        let previous = state.engine.settings().clone();
        update(&mut state.engine).into_result()?;
        let updated = state.engine.settings().clone();
        if let Err(error) = self.store.save(&updated) {
            state.engine = ProfileAutomationEngine::new(previous)
                .expect("previous persisted automation settings remain valid");
            return Err(error);
        }
        drop(state);
        self.publish(event);
        Ok(())
    }

    fn read_state(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, ProfileRuntimeState>, RuntimeError> {
        self.state.read().map_err(|_| {
            RuntimeError::InitializationFailed("profile runtime state lock is poisoned".to_string())
        })
    }

    fn write_state(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, ProfileRuntimeState>, RuntimeError> {
        self.state.write().map_err(|_| {
            RuntimeError::InitializationFailed("profile runtime state lock is poisoned".to_string())
        })
    }

    fn publish(&self, event: RuntimeEvent) {
        if let Some(event_bus) = &self.event_bus {
            event_bus.publish(&event);
        }
    }
}

trait IntoUpdateResult {
    fn into_result(self) -> Result<(), RuntimeError>;
}

impl IntoUpdateResult for () {
    fn into_result(self) -> Result<(), RuntimeError> {
        Ok(())
    }
}

impl IntoUpdateResult for Result<(), RuntimeError> {
    fn into_result(self) -> Result<(), RuntimeError> {
        self
    }
}

impl RuntimeService for ProfileRuntimeService {
    fn as_any(&self) -> &(dyn Any + 'static) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + 'static) {
        self
    }

    fn initialize(&mut self) -> Result<(), RuntimeError> {
        self.reload()?;
        let degraded = self.load_warning()?.is_some();
        *self.health.write().map_err(|_| {
            RuntimeError::InitializationFailed("profile health lock is poisoned".to_string())
        })? = if degraded {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        };
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), RuntimeError> {
        *self.health.write().map_err(|_| {
            RuntimeError::InitializationFailed("profile health lock is poisoned".to_string())
        })? = HealthStatus::ShuttingDown;
        Ok(())
    }

    fn health(&self) -> HealthStatus {
        self.health
            .read()
            .map(|value| *value)
            .unwrap_or(HealthStatus::Failed)
    }

    fn name(&self) -> &'static str {
        PROFILE_RUNTIME_SERVICE_NAME
    }
}

fn autonomy_label(value: ProfileAutonomy) -> &'static str {
    match value {
        ProfileAutonomy::Manual => "manual",
        ProfileAutonomy::Recommend => "recommend",
        ProfileAutonomy::Automatic => "automatic",
    }
}

fn bounded_reason(value: &str) -> String {
    value.chars().take(96).collect()
}
