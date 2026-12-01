use std::collections::BTreeMap;
use std::path::Path;

use super::project_memory::ProjectMemoryContext;
use super::statememory_protocol::{EvidenceRecord, ProjectEvidence, StateMemorySnapshot};
use super::statememory_service::{
    EvidenceFreshness, StateMemoryConnectionStatus, StateMemoryRuntimeService,
};
use super::workspace_context::WorkspaceContextState;

pub const MAX_STATEMEMORY_CONTEXT_BYTES: usize = 800;

const MAX_CONTEXT_RUNTIMES: usize = 3;
const MAX_CONTEXT_ENVIRONMENTS: usize = 2;
const MAX_CONTEXT_EVENTS: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMemoryProjectContext {
    pub name: String,
    pub approved_root: Option<String>,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub dirty: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMemoryRuntimeContext {
    pub name: String,
    pub version: Option<String>,
    pub manager: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMemoryEnvironmentContext {
    pub descriptor: String,
    pub size: u64,
    pub requirement_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMemoryEventContext {
    pub event_type: String,
    pub subject: String,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMemoryContextSnapshot {
    pub connection: StateMemoryConnectionStatus,
    pub revision: u64,
    pub conflicts: usize,
    pub freshness: BTreeMap<String, EvidenceFreshness>,
    pub project: Option<StateMemoryProjectContext>,
    pub runtimes: Vec<StateMemoryRuntimeContext>,
    pub environments: Vec<StateMemoryEnvironmentContext>,
    pub recent_events: Vec<StateMemoryEventContext>,
}

impl StateMemoryContextSnapshot {
    pub fn from_service(
        service: &StateMemoryRuntimeService,
        approved_project: Option<&ProjectMemoryContext>,
        workspace: &WorkspaceContextState,
    ) -> Self {
        let connection = service.connection_status();

        let mut context = Self {
            connection,
            revision: service.current_revision(),
            conflicts: service.conflicts().len(),
            freshness: service.freshness(),
            project: None,
            runtimes: Vec::new(),
            environments: Vec::new(),
            recent_events: Vec::new(),
        };

        if connection == StateMemoryConnectionStatus::Incompatible {
            return context;
        }

        let Some(snapshot) = service.current_snapshot() else {
            return context;
        };

        let Some((project_record, approved_root)) =
            matched_project(&snapshot, approved_project, workspace)
        else {
            return context;
        };

        let subject = project_record.subject.clone();
        let project_name = project_record.state.name.clone();
        let git = snapshot
            .states
            .git
            .iter()
            .find(|record| record.subject == subject);

        context.project = Some(StateMemoryProjectContext {
            name: project_name.clone(),
            approved_root,
            branch: git.and_then(|record| record.state.branch.clone()),
            head: git.and_then(|record| record.state.head.clone()),
            dirty: git.map(|record| record.state.dirty),
        });

        context.runtimes = snapshot
            .states
            .runtimes
            .iter()
            .filter(|record| record.state.project.as_deref() == Some(project_name.as_str()))
            .map(|record| StateMemoryRuntimeContext {
                name: record.state.name.clone(),
                version: record.state.version.clone(),
                manager: record.state.manager.clone(),
            })
            .collect();

        context.runtimes.sort_by(|left, right| {
            (&left.name, &left.version, &left.manager).cmp(&(
                &right.name,
                &right.version,
                &right.manager,
            ))
        });
        context.runtimes.truncate(MAX_CONTEXT_RUNTIMES);

        context.environments = snapshot
            .states
            .environments
            .iter()
            .filter(|record| record.state.project == project_name)
            .filter_map(|record| {
                let descriptor = Path::new(&record.state.descriptor_path)
                    .file_name()?
                    .to_str()?
                    .to_string();

                Some(StateMemoryEnvironmentContext {
                    descriptor,
                    size: record.state.size,
                    requirement_count: record.state.requirements.len(),
                })
            })
            .collect();

        context
            .environments
            .sort_by(|left, right| left.descriptor.cmp(&right.descriptor));
        context.environments.truncate(MAX_CONTEXT_ENVIRONMENTS);

        context.recent_events = service
            .recent_events()
            .iter()
            .rev()
            .filter(|event| event.subject == subject)
            .take(MAX_CONTEXT_EVENTS)
            .map(|event| StateMemoryEventContext {
                event_type: event.event_type.clone(),
                subject: event.subject.clone(),
                revision: event.revision,
            })
            .collect();

        context
    }
}

fn matched_project<'a>(
    snapshot: &'a StateMemorySnapshot,
    approved_project: Option<&ProjectMemoryContext>,
    workspace: &WorkspaceContextState,
) -> Option<(&'a EvidenceRecord<ProjectEvidence>, Option<String>)> {
    if let Some(approved) = approved_project {
        return unique_project(snapshot.states.projects.iter().filter(|record| {
            record.state.path == approved.root_path
                && (record.subject == approved.project_name
                    || record.state.name == approved.project_name)
        }))
        .map(|record| (record, Some(approved.root_path.clone())));
    }

    let name = workspace.active_project.as_deref()?;

    unique_project(
        snapshot
            .states
            .projects
            .iter()
            .filter(|record| record.subject == name || record.state.name == name),
    )
    .map(|record| (record, None))
}

fn unique_project<'a>(
    mut records: impl Iterator<Item = &'a EvidenceRecord<ProjectEvidence>>,
) -> Option<&'a EvidenceRecord<ProjectEvidence>> {
    let first = records.next()?;
    records.next().is_none().then_some(first)
}
