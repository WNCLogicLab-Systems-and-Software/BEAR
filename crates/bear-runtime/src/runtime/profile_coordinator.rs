use crate::runtime::error::RuntimeError;
use crate::runtime::hardware_capability_runtime::{
    HARDWARE_CAPABILITY_SERVICE_NAME, HardwareCapabilityAccess, HardwareCapabilityRuntimeService,
};
use crate::runtime::machine_profile_runtime::MachineProfileAccess;
use crate::runtime::manager::RuntimeManager;
use crate::runtime::operating_profile::{
    OperatingProfile, activate_profile, allocation_for, live_allowance,
};
use crate::runtime::profile_automation::AutomationDecision;
use crate::runtime::profile_recommendation::{
    ProfileRecommendation, RecommendationSignals, recommend_profile,
};
use crate::runtime::profile_runtime::{PROFILE_RUNTIME_SERVICE_NAME, ProfileRuntimeService};
use crate::runtime::resource_budget::physical_capacities;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileSignalOutcome {
    NoChange,
    Recommended(ProfileRecommendation),
    Activated(ProfileRecommendation),
}

pub trait ProfileSignalCoordinator {
    fn process_profile_signals(
        &mut self,
        signals: RecommendationSignals,
        now: u64,
    ) -> Result<ProfileSignalOutcome, RuntimeError>;

    fn activate_profile_manually_transactional(
        &mut self,
        profile: OperatingProfile,
        now: u64,
    ) -> Result<(), RuntimeError>;
}

impl ProfileSignalCoordinator for RuntimeManager {
    fn process_profile_signals(
        &mut self,
        signals: RecommendationSignals,
        now: u64,
    ) -> Result<ProfileSignalOutcome, RuntimeError> {
        let current = profile_service(self)?.settings()?.active_profile;
        let recommendation = recommend_profile(&signals, current);
        let decision = profile_service(self)?.evaluate(recommendation, now)?;

        match decision {
            AutomationDecision::None => Ok(ProfileSignalOutcome::NoChange),
            AutomationDecision::Recommend(recommendation) => {
                Ok(ProfileSignalOutcome::Recommended(recommendation))
            }
            AutomationDecision::Activate(recommendation) => {
                let approved = approved_budget(self, "automatic profile activation")?;
                let physical = current_physical_capacities(self, "automatic profile activation")?;
                let allocation = allocation_for(recommendation.profile, &approved);
                let allowance = live_allowance(&allocation, &signals.pressure, &physical);
                let previous_capacities = self.resource_manager().capacity_snapshot()?;

                if let Err(error) = activate_profile(self.resource_manager_mut(), &allowance) {
                    profile_service(self)?.record_failed_activation(
                        recommendation.profile,
                        "resource_capacity_update_failed",
                    )?;
                    return Err(error);
                }

                if let Err(error) = profile_service(self)?
                    .record_successful_automatic_activation(&recommendation, now)
                {
                    let rollback = self
                        .resource_manager_mut()
                        .replace_capacities_atomically(&previous_capacities);
                    profile_service(self)?.record_failed_activation(
                        recommendation.profile,
                        "automation_state_persistence_failed",
                    )?;
                    return rollback_error("automatic profile state", error, rollback.map(|_| ()));
                }

                Ok(ProfileSignalOutcome::Activated(recommendation))
            }
        }
    }

    fn activate_profile_manually_transactional(
        &mut self,
        profile: OperatingProfile,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let approved = approved_budget(self, "manual profile activation")?;
        let physical = current_physical_capacities(self, "manual profile activation")?;
        let allocation = allocation_for(profile, &approved);
        let allowance = live_allowance(
            &allocation,
            &crate::runtime::profile_recommendation::PressureSnapshot::default(),
            &physical,
        );
        let previous_capacities = self.resource_manager().capacity_snapshot()?;

        activate_profile(self.resource_manager_mut(), &allowance)?;
        if let Err(error) = profile_service(self)?.record_manual_activation(profile, now) {
            let rollback = self
                .resource_manager_mut()
                .replace_capacities_atomically(&previous_capacities);
            profile_service(self)?
                .record_failed_activation(profile, "manual_state_persistence_failed")?;
            return rollback_error("manual profile state", error, rollback.map(|_| ()));
        }
        Ok(())
    }
}

fn approved_budget(
    runtime: &RuntimeManager,
    operation: &str,
) -> Result<crate::runtime::resource_budget::ApprovedResourceBudget, RuntimeError> {
    capability_service(runtime)?
        .approved_budget()?
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(format!(
                "{operation} requires an approved resource budget"
            ))
        })
}

fn current_physical_capacities(
    runtime: &RuntimeManager,
    operation: &str,
) -> Result<crate::runtime::resource_budget::ResourceCapacities, RuntimeError> {
    let machine = runtime.machine_profile_active()?.cloned().ok_or_else(|| {
        RuntimeError::ResourceUnavailable(format!(
            "{operation} requires an approved machine profile"
        ))
    })?;
    Ok(physical_capacities(&machine))
}

fn rollback_error<T>(
    subject: &str,
    primary: RuntimeError,
    rollback: Result<(), RuntimeError>,
) -> Result<T, RuntimeError> {
    match rollback {
        Ok(()) => Err(primary),
        Err(rollback_error) => Err(RuntimeError::IOError(format!(
            "{subject} failed to persist ({primary}); capacity rollback also failed ({rollback_error})"
        ))),
    }
}

fn capability_service(
    runtime: &RuntimeManager,
) -> Result<&HardwareCapabilityRuntimeService, RuntimeError> {
    runtime
        .registry()
        .get(HARDWARE_CAPABILITY_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "hardware capability service is not registered".to_string(),
            )
        })?
        .service
        .as_any()
        .downcast_ref::<HardwareCapabilityRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "registered hardware capability service has an unexpected type".to_string(),
            )
        })
}

fn profile_service(runtime: &RuntimeManager) -> Result<&ProfileRuntimeService, RuntimeError> {
    runtime
        .registry()
        .get(PROFILE_RUNTIME_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "profile automation service is not registered".to_string(),
            )
        })?
        .service
        .as_any()
        .downcast_ref::<ProfileRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "registered profile automation service has an unexpected type".to_string(),
            )
        })
}
