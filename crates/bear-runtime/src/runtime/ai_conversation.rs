use crate::ai::provider::AITurnPreflight;
use crate::ai::request::AIRequest;
use crate::ai::response::AIResponse;
use crate::ai::service::{AIService, ConversationStatus};
use crate::ai::session::AISession;
use crate::runtime::context_builder::{
    MachineContextSnapshot, RuntimeContextBuilder, RuntimeContextSnapshot, SoftwareContextSnapshot,
};
use crate::runtime::error::RuntimeError;
use crate::runtime::events::RuntimeEvent;
use crate::runtime::machine_profile_runtime::MachineProfileAccess;
use crate::runtime::manager::RuntimeManager;
use crate::runtime::pending_approval::{ApprovalOutcome, PendingApproval};
use crate::runtime::project_identity::detect_current_project_root;
use crate::runtime::project_memory::{
    ProjectMemory, ProjectMemoryChange, ProjectMemoryKind, ProjectMemoryMutation,
    ProjectMemoryProposal,
};
use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
use crate::runtime::software_inventory_runtime::SoftwareInventoryAccess;
use crate::runtime::statememory_service::StateMemoryAccess;
use crate::runtime::workspace_context::{WorkspaceContextState, WorkspaceSuggestion};

impl RuntimeManager {
    pub fn execute_read_only_query(&self, query: ReadOnlyRuntimeQuery) -> String {
        query.render(self)
    }

    pub fn classify_ai_runtime_query(
        &self,
        prompt: &str,
    ) -> Result<Option<ReadOnlyRuntimeQuery>, RuntimeError> {
        self.ai_service()?.classify_runtime_query(prompt)
    }

    pub fn preflight_ai_turn(&self, prompt: &str) -> Result<AITurnPreflight, RuntimeError> {
        self.ai_service()?.preflight(prompt)
    }

    pub fn preflight_ai_turn_with_context(
        &self,
        prompt: &str,
        approved_runtime_context: &str,
    ) -> Result<AITurnPreflight, RuntimeError> {
        self.ai_service()?
            .preflight_with_context(prompt, Some(approved_runtime_context))
    }

    pub fn stream_ai_conversation(
        &mut self,
        request: AIRequest,
        observation: Option<String>,
        on_chunk: &mut dyn FnMut(&str),
    ) -> Result<AIResponse, RuntimeError> {
        self.ai_service_mut()?
            .stream_conversation_turn(request, observation, on_chunk)
    }

    pub fn stream_ai_conversation_with_context(
        &mut self,
        request: AIRequest,
        runtime_context: String,
        observation: Option<String>,
        on_chunk: &mut dyn FnMut(&str),
    ) -> Result<AIResponse, RuntimeError> {
        self.ai_service_mut()?
            .stream_conversation_turn_with_context(
                request,
                Some(runtime_context),
                observation,
                on_chunk,
            )
    }

    pub fn new_ai_conversation(&mut self) -> Result<ConversationStatus, RuntimeError> {
        Ok(self.ai_service_mut()?.new_conversation())
    }

    pub fn ai_conversation_status(&self) -> Result<ConversationStatus, RuntimeError> {
        Ok(self.ai_service()?.conversation_status())
    }

    pub fn ai_conversation_checkpoint(&self) -> Result<AISession, RuntimeError> {
        Ok(self.ai_service()?.conversation_checkpoint())
    }

    pub fn restore_ai_conversation(&mut self, checkpoint: AISession) -> Result<(), RuntimeError> {
        self.ai_service_mut()?.restore_conversation(checkpoint);
        Ok(())
    }

    pub fn ai_model_name(&self) -> Result<&str, RuntimeError> {
        Ok(self.ai_service()?.model_name())
    }

    pub fn workspace_context(&self) -> &WorkspaceContextState {
        self.state_manager().workspace_context()
    }

    pub fn set_active_project(&mut self, value: &str) -> Result<(), RuntimeError> {
        self.state_manager_mut().set_active_project(value)
    }

    pub fn clear_active_project(&mut self) -> Result<(), RuntimeError> {
        self.state_manager_mut().clear_active_project()
    }

    pub fn set_current_task(&mut self, value: &str) -> Result<(), RuntimeError> {
        self.state_manager_mut().set_current_task(value)
    }

    pub fn clear_current_task(&mut self) -> Result<(), RuntimeError> {
        self.state_manager_mut().clear_current_task()
    }

    pub fn pending_approval(&self) -> Option<&PendingApproval> {
        self.state_manager().pending_approval()
    }

    pub fn accept_pending_approval(&mut self) -> Result<Option<ApprovalOutcome>, RuntimeError> {
        let outcome = self.state_manager_mut().accept_pending_approval()?;

        match outcome.as_ref() {
            Some(ApprovalOutcome::ProjectIdentityApproved(identity)) => {
                self.event_bus()
                    .publish(&RuntimeEvent::ProjectIdentityApproved {
                        project_id: identity.id.clone(),
                    });
                if let Some((project_id, kind)) = self.pending_memory_metadata() {
                    self.event_bus()
                        .publish(&RuntimeEvent::ProjectMemorySuggested { project_id, kind });
                }
            }
            Some(ApprovalOutcome::ProjectMemoryChanged(change)) => {
                let project_id = self
                    .project_memory()
                    .map(|memory| memory.project.id.clone())
                    .unwrap_or_default();
                match change {
                    ProjectMemoryChange::Remembered { memory_id, kind } => {
                        self.event_bus()
                            .publish(&RuntimeEvent::ProjectMemoryApproved {
                                project_id,
                                memory_id: memory_id.clone(),
                                kind: *kind,
                            });
                    }
                    ProjectMemoryChange::Superseded {
                        previous_memory_id,
                        memory_id,
                        ..
                    } => {
                        self.event_bus()
                            .publish(&RuntimeEvent::ProjectMemorySuperseded {
                                project_id,
                                previous_memory_id: previous_memory_id.clone(),
                                memory_id: memory_id.clone(),
                            });
                    }
                    ProjectMemoryChange::Forgotten { memory_id, .. } => {
                        self.event_bus()
                            .publish(&RuntimeEvent::ProjectMemoryForgotten {
                                project_id,
                                memory_id: memory_id.clone(),
                            });
                    }
                }
            }
            _ => {}
        }

        Ok(outcome)
    }

    pub fn reject_pending_approval(&mut self) -> Option<PendingApproval> {
        let rejected = self.state_manager_mut().reject_pending_approval();
        if let Some(PendingApproval::ProjectMemory(candidate)) = rejected.as_ref() {
            self.event_bus()
                .publish(&RuntimeEvent::ProjectMemoryRejected {
                    project_id: candidate.project_id.clone(),
                    kind: memory_mutation_kind(&candidate.mutation),
                });
        }
        rejected
    }

    pub fn propose_project_memory(
        &mut self,
        proposal: ProjectMemoryProposal,
    ) -> Result<(), RuntimeError> {
        let pending = self
            .state_manager_mut()
            .prepare_project_memory_proposal(proposal)?;
        if let PendingApproval::ProjectMemory(candidate) = pending {
            self.event_bus()
                .publish(&RuntimeEvent::ProjectMemorySuggested {
                    project_id: candidate.project_id,
                    kind: memory_mutation_kind(&candidate.mutation),
                });
        }
        Ok(())
    }

    pub fn project_memory(&self) -> Option<&ProjectMemory> {
        self.state_manager().project_memory()
    }

    pub fn project_memory_status(&self) -> Result<String, RuntimeError> {
        let pending = if self.pending_approval().is_some() {
            "yes"
        } else {
            "no"
        };
        match self.project_memory() {
            Some(memory) => Ok(format!(
                "Project memory: approved\nProject: {}\nProject ID: {}\nActive memories: {}\nArchived memories: {}\nApproval pending: {}",
                memory.project.name,
                memory.project.id,
                memory.active.len(),
                memory.archived.len(),
                pending
            )),
            None => Ok(format!(
                "Project memory: not approved\nApproval pending: {pending}"
            )),
        }
    }

    pub fn project_memory_root_status(&self) -> Result<String, RuntimeError> {
        let root = detect_current_project_root()?;
        let approved = self
            .project_memory()
            .is_some_and(|memory| memory.project.root_path == root.root_path);
        Ok(format!(
            "Project root\nName: {}\nPath: {}\nGit repository: {}\nApproved: {}",
            root.name,
            root.root_path,
            if root.is_git_repository { "yes" } else { "no" },
            if approved { "yes" } else { "no" }
        ))
    }

    pub fn project_memory_active_view(&self) -> Result<String, RuntimeError> {
        Ok(self
            .project_memory()
            .map(ProjectMemory::render_active)
            .unwrap_or_else(|| "No approved project memory for the current project.".to_string()))
    }

    pub fn project_memory_archive_view(&self) -> Result<String, RuntimeError> {
        Ok(self
            .project_memory()
            .map(ProjectMemory::render_archive)
            .unwrap_or_else(|| {
                "No approved project memory archive for the current project.".to_string()
            }))
    }

    pub fn pending_workspace_suggestion(&self) -> Option<&WorkspaceSuggestion> {
        self.state_manager().pending_workspace_suggestion()
    }

    pub fn set_pending_workspace_suggestion(&mut self, suggestion: WorkspaceSuggestion) {
        self.state_manager_mut()
            .set_pending_workspace_suggestion(suggestion);
    }

    pub fn accept_workspace_suggestion(
        &mut self,
    ) -> Result<Option<WorkspaceSuggestion>, RuntimeError> {
        self.state_manager_mut().accept_workspace_suggestion()
    }

    pub fn reject_workspace_suggestion(&mut self) -> Option<WorkspaceSuggestion> {
        self.state_manager_mut().reject_workspace_suggestion()
    }

    pub fn recent_runtime_events(&self, limit: usize) -> Vec<String> {
        self.event_bus().recent_summaries(limit)
    }

    pub fn resource_pressure_warnings(&self) -> Vec<String> {
        let mut warnings = self
            .resource_manager()
            .resources()
            .values()
            .filter_map(|state| {
                let utilization = state.utilization_percentage();
                (utilization >= 90.0).then(|| {
                    format!(
                        "{} allocation is at {:.1}% ({} of {} units allocated)",
                        state.resource_type(),
                        utilization,
                        state.allocated_amount(),
                        state.total_capacity()
                    )
                })
            })
            .collect::<Vec<_>>();
        warnings.sort();
        warnings
    }

    pub fn build_ai_runtime_context(&self) -> Result<String, RuntimeError> {
        let conversation = self.ai_conversation_status()?;
        let now = current_epoch();
        let hardware_change_pending = self.machine_profile_pending().ok().flatten().is_some();
        let machine = self.machine_profile_active().ok().flatten().map(|profile| {
            MachineContextSnapshot::from_profile(profile, now, hardware_change_pending)
        });
        let software_warning = self.software_inventory_warning().unwrap_or(false);
        let software = self.software_inventory_active().ok().map(|inventory| {
            SoftwareContextSnapshot::from_inventory(inventory, now, software_warning)
        });
        let project_memory_context = self.project_memory().map(ProjectMemory::context_view);
        let statememory = self
            .statememory_ai_context(project_memory_context.as_ref(), self.workspace_context())
            .ok();

        let snapshot = RuntimeContextSnapshot {
            model: conversation.model.clone(),
            workspace: self.workspace_context().clone(),
            project_memory: project_memory_context,
            machine,
            software,
            statememory,
            system_health: self.system_status(),
            recovery_mode: self.state_manager().recovery_mode(),
            active_tasks: self.scheduler().active_count(),
            queued_tasks: self.scheduler().queued_count(),
            resource_warnings: self.resource_pressure_warnings(),
            recent_events: self.recent_runtime_events(6),
            conversation,
            approval_pending: self.pending_approval().is_some(),
        };
        Ok(RuntimeContextBuilder::build(&snapshot))
    }

    fn pending_memory_metadata(&self) -> Option<(String, ProjectMemoryKind)> {
        match self.pending_approval() {
            Some(PendingApproval::ProjectMemory(candidate)) => Some((
                candidate.project_id.clone(),
                memory_mutation_kind(&candidate.mutation),
            )),
            _ => None,
        }
    }

    fn ai_service(&self) -> Result<&AIService, RuntimeError> {
        let entry = self.registry().get("AISystemService").ok_or_else(|| {
            RuntimeError::ResourceUnavailable("AI service is not registered".to_string())
        })?;
        entry
            .service
            .as_any()
            .downcast_ref::<AIService>()
            .ok_or_else(|| {
                RuntimeError::InvalidConfiguration(
                    "Registered AI service has an unexpected type".to_string(),
                )
            })
    }

    fn ai_service_mut(&mut self) -> Result<&mut AIService, RuntimeError> {
        let entry = self
            .registry_mut()
            .get_mut("AISystemService")
            .ok_or_else(|| {
                RuntimeError::ResourceUnavailable("AI service is not registered".to_string())
            })?;
        entry
            .service
            .as_any_mut()
            .downcast_mut::<AIService>()
            .ok_or_else(|| {
                RuntimeError::InvalidConfiguration(
                    "Registered AI service has an unexpected type".to_string(),
                )
            })
    }
}

fn memory_mutation_kind(mutation: &ProjectMemoryMutation) -> ProjectMemoryKind {
    match mutation {
        ProjectMemoryMutation::Remember { kind, .. }
        | ProjectMemoryMutation::Supersede { kind, .. } => *kind,
        ProjectMemoryMutation::Forget { .. } => ProjectMemoryKind::CompletedMilestone,
    }
}

fn current_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
