use serde::{Deserialize, Serialize};

use crate::runtime::error::RuntimeError;
use crate::runtime::operating_profile::OperatingProfile;
use crate::runtime::profile_recommendation::ProfileRecommendation;

pub const PROFILE_AUTOMATION_SCHEMA_VERSION: u32 = 1;
pub const PROFILE_AUTOMATION_RULESET_VERSION: u32 = 1;
pub const AUTOMATIC_SWITCH_COOLDOWN_SECONDS: u64 = 5 * 60;
pub const MANUAL_OVERRIDE_PAUSE_SECONDS: u64 = 30 * 60;
pub const SUSTAINED_EVIDENCE_SECONDS: u64 = 30;
pub const REQUIRED_CONSECUTIVE_WINS: u8 = 3;
pub const MIN_LOCK_MINUTES: u64 = 5;
pub const MAX_LOCK_MINUTES: u64 = 24 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileAutonomy {
    Manual,
    Recommend,
    Automatic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileLock {
    pub profile: OperatingProfile,
    pub expires_at_unix_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileAutomationSettings {
    pub schema_version: u32,
    pub ruleset_version: u32,
    pub autonomy: ProfileAutonomy,
    pub active_profile: OperatingProfile,
    pub profile_lock: Option<ProfileLock>,
    pub manual_pause_until_unix_seconds: Option<u64>,
    pub cooldown_until_unix_seconds: Option<u64>,
}

impl Default for ProfileAutomationSettings {
    fn default() -> Self {
        Self {
            schema_version: PROFILE_AUTOMATION_SCHEMA_VERSION,
            ruleset_version: PROFILE_AUTOMATION_RULESET_VERSION,
            autonomy: ProfileAutonomy::Manual,
            active_profile: OperatingProfile::Development,
            profile_lock: None,
            manual_pause_until_unix_seconds: None,
            cooldown_until_unix_seconds: None,
        }
    }
}

impl ProfileAutomationSettings {
    pub fn validate(&self) -> Result<(), RuntimeError> {
        if self.schema_version != PROFILE_AUTOMATION_SCHEMA_VERSION {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "unsupported profile automation schema {}",
                self.schema_version
            )));
        }
        if self.ruleset_version != PROFILE_AUTOMATION_RULESET_VERSION {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "unsupported profile automation ruleset {}",
                self.ruleset_version
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutomationDecision {
    None,
    Recommend(ProfileRecommendation),
    Activate(ProfileRecommendation),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CandidateEvidence {
    profile: OperatingProfile,
    first_seen_unix_seconds: u64,
    consecutive_wins: u8,
    priority: u8,
}

pub struct ProfileAutomationEngine {
    settings: ProfileAutomationSettings,
    candidate: Option<CandidateEvidence>,
}

impl ProfileAutomationEngine {
    pub fn new(settings: ProfileAutomationSettings) -> Result<Self, RuntimeError> {
        settings.validate()?;
        Ok(Self {
            settings,
            candidate: None,
        })
    }

    pub fn settings(&self) -> &ProfileAutomationSettings {
        &self.settings
    }

    pub fn into_settings(self) -> ProfileAutomationSettings {
        self.settings
    }

    pub fn evaluate(
        &mut self,
        recommendation: Option<ProfileRecommendation>,
        now: u64,
    ) -> AutomationDecision {
        self.expire_time_bound_state(now);

        let Some(recommendation) = recommendation else {
            self.candidate = None;
            return AutomationDecision::None;
        };

        if recommendation.profile == self.settings.active_profile {
            self.candidate = None;
            return AutomationDecision::None;
        }

        if self.lock_blocks(&recommendation, now) {
            self.candidate = None;
            return AutomationDecision::None;
        }

        match self.settings.autonomy {
            ProfileAutonomy::Manual => {
                self.candidate = None;
                AutomationDecision::None
            }
            ProfileAutonomy::Recommend => {
                self.candidate = None;
                AutomationDecision::Recommend(recommendation)
            }
            ProfileAutonomy::Automatic => self.evaluate_automatic(recommendation, now),
        }
    }

    pub fn set_autonomy(&mut self, autonomy: ProfileAutonomy) {
        self.settings.autonomy = autonomy;
        self.candidate = None;
    }

    pub fn record_manual_activation(&mut self, profile: OperatingProfile, now: u64) {
        self.settings.active_profile = profile;
        self.settings.manual_pause_until_unix_seconds =
            now.checked_add(MANUAL_OVERRIDE_PAUSE_SECONDS);
        self.settings.cooldown_until_unix_seconds = None;
        self.candidate = None;
    }

    pub fn record_successful_automatic_activation(
        &mut self,
        recommendation: &ProfileRecommendation,
        now: u64,
    ) {
        self.settings.active_profile = recommendation.profile;
        self.settings.cooldown_until_unix_seconds =
            now.checked_add(AUTOMATIC_SWITCH_COOLDOWN_SECONDS);
        self.candidate = None;
    }

    pub fn record_failed_activation(&mut self) {
        self.candidate = None;
    }

    pub fn lock_profile(
        &mut self,
        profile: OperatingProfile,
        minutes: u64,
        now: u64,
    ) -> Result<(), RuntimeError> {
        if !(MIN_LOCK_MINUTES..=MAX_LOCK_MINUTES).contains(&minutes) {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "profile lock must be between {MIN_LOCK_MINUTES} and {MAX_LOCK_MINUTES} minutes"
            )));
        }
        let seconds = minutes.checked_mul(60).ok_or_else(|| {
            RuntimeError::InvalidConfiguration("profile lock duration overflowed".to_string())
        })?;
        let expires_at_unix_seconds = now.checked_add(seconds).ok_or_else(|| {
            RuntimeError::InvalidConfiguration("profile lock expiry overflowed".to_string())
        })?;
        self.settings.active_profile = profile;
        self.settings.profile_lock = Some(ProfileLock {
            profile,
            expires_at_unix_seconds,
        });
        self.candidate = None;
        Ok(())
    }

    pub fn unlock_profile(&mut self) -> bool {
        self.candidate = None;
        self.settings.profile_lock.take().is_some()
    }

    fn evaluate_automatic(
        &mut self,
        recommendation: ProfileRecommendation,
        now: u64,
    ) -> AutomationDecision {
        if self
            .settings
            .manual_pause_until_unix_seconds
            .is_some_and(|until| now < until)
        {
            self.candidate = None;
            return AutomationDecision::None;
        }

        if !recommendation.urgent
            && self
                .settings
                .cooldown_until_unix_seconds
                .is_some_and(|until| now < until)
        {
            self.candidate = None;
            return AutomationDecision::None;
        }

        match &mut self.candidate {
            Some(candidate)
                if candidate.profile == recommendation.profile
                    && candidate.priority == recommendation.priority =>
            {
                candidate.consecutive_wins = candidate.consecutive_wins.saturating_add(1);
            }
            Some(candidate) if candidate.priority > recommendation.priority => {
                return AutomationDecision::None;
            }
            _ => {
                self.candidate = Some(CandidateEvidence {
                    profile: recommendation.profile,
                    first_seen_unix_seconds: now,
                    consecutive_wins: 1,
                    priority: recommendation.priority,
                });
            }
        }

        let ready = self.candidate.as_ref().is_some_and(|candidate| {
            candidate.consecutive_wins >= REQUIRED_CONSECUTIVE_WINS
                && now.saturating_sub(candidate.first_seen_unix_seconds)
                    >= SUSTAINED_EVIDENCE_SECONDS
        });

        if ready {
            AutomationDecision::Activate(recommendation)
        } else {
            AutomationDecision::None
        }
    }

    fn lock_blocks(&self, recommendation: &ProfileRecommendation, now: u64) -> bool {
        self.settings.profile_lock.as_ref().is_some_and(|lock| {
            now < lock.expires_at_unix_seconds && recommendation.profile != lock.profile
        })
    }

    fn expire_time_bound_state(&mut self, now: u64) {
        if self
            .settings
            .profile_lock
            .as_ref()
            .is_some_and(|lock| now >= lock.expires_at_unix_seconds)
        {
            self.settings.profile_lock = None;
        }
        if self
            .settings
            .manual_pause_until_unix_seconds
            .is_some_and(|until| now >= until)
        {
            self.settings.manual_pause_until_unix_seconds = None;
        }
        if self
            .settings
            .cooldown_until_unix_seconds
            .is_some_and(|until| now >= until)
        {
            self.settings.cooldown_until_unix_seconds = None;
        }
    }
}
