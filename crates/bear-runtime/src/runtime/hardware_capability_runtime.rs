use std::any::Any;
use std::sync::{Arc, RwLock};

use crate::runtime::capability_store::{ApprovedBudgetStore, CapabilityProfileStore};
use crate::runtime::error::RuntimeError;
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::RuntimeEvent;
use crate::runtime::hardware_capability::{
    CapabilityTier, HardwareCapabilityProfile, derive_hardware_capability,
};
use crate::runtime::health::HealthStatus;
use crate::runtime::machine_profile::MachineProfile;
use crate::runtime::resource_budget::{
    ApprovedResourceBudget, BudgetResource, ResourceBudgetProposal, propose_resource_budget,
};
use crate::runtime::service::RuntimeService;
use crate::runtime::workload_readiness::{WorkloadAssessments, assess_workloads};

pub const HARDWARE_CAPABILITY_SERVICE_NAME: &str = "hardware-capability";
const MAX_REASON_CODE_BYTES: usize = 96;
const MAX_LOAD_WARNING_BYTES: usize = 512;

pub trait HardwareCapabilityAccess: Send + Sync {
    fn capability_profile(&self) -> Result<HardwareCapabilityProfile, RuntimeError>;
    fn workload_assessments(&self) -> Result<WorkloadAssessments, RuntimeError>;
    fn proposal(&self) -> Result<Option<ResourceBudgetProposal>, RuntimeError>;
    fn approved_budget(&self) -> Result<Option<ApprovedResourceBudget>, RuntimeError>;
}

#[derive(Default)]
struct CapabilityRuntimeState {
    capability: Option<HardwareCapabilityProfile>,
    workloads: Option<WorkloadAssessments>,
    proposal: Option<ResourceBudgetProposal>,
    approved: Option<ApprovedResourceBudget>,
    load_warning: Option<String>,
}

pub struct HardwareCapabilityRuntimeService {
    state: RwLock<CapabilityRuntimeState>,
    health: RwLock<HealthStatus>,
    capability_store: Box<dyn CapabilityProfileStore>,
    approved_store: Box<dyn ApprovedBudgetStore>,
    event_bus: Option<Arc<EventBus>>,
}

impl HardwareCapabilityRuntimeService {
    pub fn new(
        capability_store: Box<dyn CapabilityProfileStore>,
        approved_store: Box<dyn ApprovedBudgetStore>,
        event_bus: Option<Arc<EventBus>>,
    ) -> Self {
        Self {
            state: RwLock::new(CapabilityRuntimeState::default()),
            health: RwLock::new(HealthStatus::Initializing),
            capability_store,
            approved_store,
            event_bus,
        }
    }

    pub fn derive_from_machine(
        &self,
        machine: &MachineProfile,
        now: u64,
    ) -> Result<(), RuntimeError> {
        let capability = derive_hardware_capability(machine);
        let workloads = assess_workloads(&capability, machine);
        let proposed = propose_resource_budget(machine, now);

        self.capability_store.save(&capability)?;

        let mut state = self.write_state()?;
        let hardware_changed = state
            .approved
            .as_ref()
            .is_some_and(|approved| approved.source_fingerprint != capability.source_fingerprint);
        let proposal = match &state.approved {
            Some(approved) if approved.source_fingerprint == capability.source_fingerprint => None,
            _ => Some(proposed),
        };

        state.capability = Some(capability.clone());
        state.workloads = Some(workloads);
        state.proposal = proposal.clone();
        drop(state);

        self.publish(RuntimeEvent::HardwareCapabilityDerived {
            available_resources: available_resource_count(&capability),
        });
        if proposal.is_some() {
            self.publish(RuntimeEvent::ResourceBudgetProposalCreated { hardware_changed });
        }
        Ok(())
    }

    pub fn set_override(&self, resource: BudgetResource, value: u64) -> Result<(), RuntimeError> {
        let mut state = self.write_state()?;
        let mut proposal = state.proposal.clone().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "no pending resource budget proposal is available".to_string(),
            )
        })?;
        proposal.set_override(resource, value)?;
        state.proposal = Some(proposal);
        drop(state);

        self.publish(RuntimeEvent::ResourceOverrideSet {
            resource: resource.label().to_string(),
            value,
        });
        Ok(())
    }

    pub fn clear_override(&self, resource: BudgetResource) -> Result<bool, RuntimeError> {
        let mut state = self.write_state()?;
        let mut proposal = state.proposal.clone().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "no pending resource budget proposal is available".to_string(),
            )
        })?;
        let changed = proposal.clear_override(resource);
        if changed {
            state.proposal = Some(proposal);
        }
        drop(state);

        if changed {
            self.publish(RuntimeEvent::ResourceOverrideCleared {
                resource: resource.label().to_string(),
            });
        }
        Ok(changed)
    }

    pub fn approve_proposal(
        &self,
        now: u64,
        evidence: &str,
    ) -> Result<ApprovedResourceBudget, RuntimeError> {
        let proposal = self.read_state()?.proposal.clone().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "no pending resource budget proposal is available".to_string(),
            )
        })?;
        let approved = proposal.approve(now, evidence)?;

        self.approved_store.save(&approved)?;
        let mut state = self.write_state()?;
        state.approved = Some(approved.clone());
        state.proposal = None;
        drop(state);

        self.publish(RuntimeEvent::ResourceBudgetApproved {
            overridden_resources: approved.overridden.len(),
        });
        Ok(approved)
    }

    pub fn reject_proposal(&self, reason_code: &str) -> Result<bool, RuntimeError> {
        let mut state = self.write_state()?;
        let rejected = state.proposal.take().is_some();
        drop(state);

        if rejected {
            self.publish(RuntimeEvent::ResourceBudgetRejected {
                reason_code: truncate_utf8(reason_code, MAX_REASON_CODE_BYTES),
            });
        }
        Ok(rejected)
    }

    pub fn load_warning(&self) -> Result<Option<String>, RuntimeError> {
        Ok(self.read_state()?.load_warning.clone())
    }

    pub fn reload(&self) -> Result<(), RuntimeError> {
        let mut warnings = Vec::new();
        let capability = match self.capability_store.load() {
            Ok(value) => value,
            Err(error) => {
                warnings.push(format!(
                    "capability cache was rejected and will be regenerated: {error}"
                ));
                None
            }
        };
        let approved = match self.approved_store.load() {
            Ok(value) => value,
            Err(error) => {
                warnings.push(format!(
                    "approved resource budget was rejected; executable authority is zero: {error}"
                ));
                None
            }
        };

        let warning = (!warnings.is_empty())
            .then(|| truncate_utf8(&warnings.join("; "), MAX_LOAD_WARNING_BYTES));
        let mut state = self.write_state()?;
        state.capability = capability;
        state.workloads = None;
        state.proposal = None;
        state.approved = approved.clone();
        state.load_warning = warning;
        drop(state);

        if let Some(approved) = approved {
            self.publish(RuntimeEvent::ApprovedResourceBudgetLoaded {
                overridden_resources: approved.overridden.len(),
            });
        }
        Ok(())
    }

    fn read_state(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, CapabilityRuntimeState>, RuntimeError> {
        self.state.read().map_err(|_| {
            RuntimeError::InitializationFailed(
                "hardware capability state lock is poisoned".to_string(),
            )
        })
    }

    fn write_state(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, CapabilityRuntimeState>, RuntimeError> {
        self.state.write().map_err(|_| {
            RuntimeError::InitializationFailed(
                "hardware capability state lock is poisoned".to_string(),
            )
        })
    }

    fn publish(&self, event: RuntimeEvent) {
        if let Some(event_bus) = &self.event_bus {
            event_bus.publish(&event);
        }
    }
}

impl HardwareCapabilityAccess for HardwareCapabilityRuntimeService {
    fn capability_profile(&self) -> Result<HardwareCapabilityProfile, RuntimeError> {
        self.read_state()?.capability.clone().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "hardware capability profile is not available".to_string(),
            )
        })
    }

    fn workload_assessments(&self) -> Result<WorkloadAssessments, RuntimeError> {
        self.read_state()?.workloads.clone().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "workload assessments are not available until machine derivation completes"
                    .to_string(),
            )
        })
    }

    fn proposal(&self) -> Result<Option<ResourceBudgetProposal>, RuntimeError> {
        Ok(self.read_state()?.proposal.clone())
    }

    fn approved_budget(&self) -> Result<Option<ApprovedResourceBudget>, RuntimeError> {
        Ok(self.read_state()?.approved.clone())
    }
}

impl RuntimeService for HardwareCapabilityRuntimeService {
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
            RuntimeError::InitializationFailed(
                "hardware capability health lock is poisoned".to_string(),
            )
        })? = if degraded {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        };
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), RuntimeError> {
        *self.health.write().map_err(|_| {
            RuntimeError::InitializationFailed(
                "hardware capability health lock is poisoned".to_string(),
            )
        })? = HealthStatus::ShuttingDown;
        Ok(())
    }

    fn health(&self) -> HealthStatus {
        self.health
            .read()
            .map(|health| *health)
            .unwrap_or(HealthStatus::Failed)
    }

    fn name(&self) -> &'static str {
        HARDWARE_CAPABILITY_SERVICE_NAME
    }
}

fn available_resource_count(profile: &HardwareCapabilityProfile) -> usize {
    [
        profile.cpu.tier,
        profile.memory.tier,
        profile.gpu.tier,
        profile.storage.tier,
        profile.network.tier,
    ]
    .into_iter()
    .filter(|tier| *tier != CapabilityTier::Unavailable)
    .count()
}

fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}
