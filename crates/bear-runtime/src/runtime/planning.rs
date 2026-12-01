use crate::runtime::error::RuntimeError;
use crate::runtime::events::RuntimeEvent;
use crate::runtime::manager::RuntimeManager;
use crate::runtime::plan::{Plan, PlanCandidate};

impl RuntimeManager {
    /// Record a validated non-executable plan proposal as the runtime's active plan.
    pub fn propose_plan(&mut self, candidate: PlanCandidate) -> Result<&Plan, RuntimeError> {
        let plan_id = format!("plan-{:06}", self.next_plan_id);
        let plan = Plan::from_candidate(&plan_id, candidate)?;
        let step_count = plan.steps().len();
        let previous = self.active_plan.replace(plan);
        self.next_plan_id += 1;

        match previous {
            Some(previous) => self.event_bus().publish(&RuntimeEvent::PlanReplaced {
                previous_plan_id: previous.id().to_string(),
                plan_id,
                step_count,
            }),
            None => self.event_bus().publish(&RuntimeEvent::PlanProposed {
                plan_id,
                step_count,
            }),
        }

        Ok(self
            .active_plan
            .as_ref()
            .expect("active plan exists immediately after replacement"))
    }

    /// Return the currently active proposed plan, if one exists.
    pub fn active_plan(&self) -> Option<&Plan> {
        self.active_plan.as_ref()
    }

    /// Remove and return the active proposed plan without executing it.
    pub fn clear_active_plan(&mut self) -> Option<Plan> {
        let plan = self.active_plan.take()?;
        self.event_bus().publish(&RuntimeEvent::PlanCleared {
            plan_id: plan.id().to_string(),
        });
        Some(plan)
    }
}
