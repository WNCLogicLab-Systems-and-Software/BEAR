use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::error::RuntimeError;
use super::event_bus::EventBus;
use super::events::RuntimeEvent;
use super::health::HealthStatus;
use super::manager::RuntimeManager;
use super::project_memory::ProjectMemoryContext;
use super::service::RuntimeService;
use super::software_inventory::SoftwareInventory;
use super::statememory_ai_context::StateMemoryContextSnapshot;
use super::statememory_conflict::{StateMemoryConflict, detect_software_conflicts};
use super::statememory_protocol::{
    CollectorCoverage, CoverageStatus, DeliveryMode, EvidenceRecord, LiveEvidenceChange,
    StateMemoryLiveEvent, StateMemorySnapshot,
};
use super::statememory_provenance_listener::StateMemoryProvenanceListener;
use super::statememory_provenance_sender::PROVENANCE_ACK_TIMEOUT;
use super::statememory_transport::{
    StateMemoryPaths, StateMemoryTransport, StateMemoryTransportEvent,
};
use super::workspace_context::WorkspaceContextState;

pub const STATEMEMORY_SERVICE_NAME: &str = "StateMemoryRuntimeService";
pub const PERIODIC_CURRENT_WINDOW_SECONDS: u64 = 20 * 60;
const RECENT_EVENT_LIMIT: usize = 128;
const WORKER_EVENT_POLL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateMemoryConnectionStatus {
    NeverConnected,
    Connected,
    Disconnected,
    Incompatible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailedConnectionState {
    NotConfigured,
    ConnectedNoEvidence,
    ConnectedAndCurrent,
    ConnectedButStale,
    MixedCollectorFreshness,
    MalformedOrIncompatible,
    DisconnectedWithCachedEvidence,
    Unavailable,
}

impl DetailedConnectionState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NotConfigured => "Not configured",
            Self::ConnectedNoEvidence => "Connected with no evidence",
            Self::ConnectedAndCurrent => "Connected and current",
            Self::ConnectedButStale => "Connected but stale",
            Self::MixedCollectorFreshness => "Mixed collector freshness",
            Self::MalformedOrIncompatible => "Malformed or incompatible",
            Self::DisconnectedWithCachedEvidence => "Disconnected with validated cached evidence",
            Self::Unavailable => "Unavailable",
        }
    }
}

impl std::fmt::Display for DetailedConnectionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl PartialEq<&str> for DetailedConnectionState {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<DetailedConnectionState> for &str {
    fn eq(&self, other: &DetailedConnectionState) -> bool {
        *self == other.as_str()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceFreshness {
    Current,
    Stale,
    Disconnected,
    Unavailable,
    Incompatible,
    Unknown,
    Invalid,
}

#[derive(Debug, Clone)]
pub struct StateMemorySnapshotEvidence {
    pub connection_status: StateMemoryConnectionStatus,
    pub detailed_state: DetailedConnectionState,
    pub current_revision: u64,
    pub snapshot: Option<StateMemorySnapshot>,
    pub freshness: BTreeMap<String, EvidenceFreshness>,
    pub conflicts: Vec<StateMemoryConflict>,
}

struct StateMemoryEvidenceState {
    snapshot: Option<StateMemorySnapshot>,
    recent_events: VecDeque<StateMemoryLiveEvent>,
    connection_status: StateMemoryConnectionStatus,
    freshness: BTreeMap<String, EvidenceFreshness>,
    conflicts: Vec<StateMemoryConflict>,
    current_revision: u64,
    source_unavailable: bool,
}

impl StateMemoryEvidenceState {
    fn new() -> Self {
        Self {
            snapshot: None,
            recent_events: VecDeque::new(),
            connection_status: StateMemoryConnectionStatus::NeverConnected,
            freshness: BTreeMap::new(),
            conflicts: Vec::new(),
            current_revision: 0,
            source_unavailable: false,
        }
    }
}

pub struct StateMemoryRuntimeService {
    state: Arc<Mutex<StateMemoryEvidenceState>>,
    event_bus: Option<Arc<EventBus>>,
    provenance_listener: Arc<StateMemoryProvenanceListener>,
    transport_paths: Option<StateMemoryPaths>,
    transport_stop: Option<Arc<AtomicBool>>,
    transport_worker: Option<JoinHandle<()>>,
}

impl Default for StateMemoryRuntimeService {
    fn default() -> Self {
        Self::new()
    }
}

impl StateMemoryRuntimeService {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(StateMemoryEvidenceState::new())),
            event_bus: None,
            provenance_listener: Arc::new(StateMemoryProvenanceListener::new(
                std::process::id(),
                current_unix_seconds(),
            )),
            transport_paths: None,
            transport_stop: None,
            transport_worker: None,
        }
    }

    pub(crate) fn configure_transport_paths(&mut self, paths: StateMemoryPaths) {
        self.transport_paths = Some(paths);
    }

    pub fn set_event_bus(&mut self, event_bus: Arc<EventBus>) {
        if self.event_bus.is_none() {
            event_bus.subscribe(self.provenance_listener.clone());
        }
        self.event_bus = Some(event_bus);
    }

    pub fn handle_transport_event(
        &mut self,
        event: StateMemoryTransportEvent,
        now_unix_seconds: u64,
    ) {
        handle_transport_event_shared(
            &self.state,
            self.event_bus.as_ref(),
            event,
            now_unix_seconds,
        );
    }

    pub fn accept_live_event(
        &mut self,
        event: StateMemoryLiveEvent,
        now_unix_seconds: u64,
    ) -> RuntimeEvent {
        let observation = observation_for(&event);
        self.apply_live_event(event, now_unix_seconds);
        observation
    }

    pub fn transport_worker_running(&self) -> bool {
        self.transport_worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
    }

    pub fn provenance_worker_running(&self) -> bool {
        self.provenance_listener.delivery_worker_running()
    }

    pub fn provenance_pending_len(&self) -> usize {
        self.provenance_listener.pending_len()
    }

    pub fn current_snapshot(&self) -> Option<StateMemorySnapshot> {
        lock_state(&self.state).snapshot.clone()
    }

    pub fn recent_events(&self) -> VecDeque<StateMemoryLiveEvent> {
        lock_state(&self.state).recent_events.clone()
    }

    pub fn freshness(&self) -> BTreeMap<String, EvidenceFreshness> {
        lock_state(&self.state).freshness.clone()
    }

    pub fn freshness_for(&self, collector_id: &str) -> EvidenceFreshness {
        let state = lock_state(&self.state);
        if state.connection_status == StateMemoryConnectionStatus::Incompatible {
            return EvidenceFreshness::Incompatible;
        }
        state
            .freshness
            .get(collector_id)
            .copied()
            .unwrap_or_else(|| {
                if state.source_unavailable {
                    EvidenceFreshness::Unavailable
                } else {
                    EvidenceFreshness::Unknown
                }
            })
    }

    pub fn connection_status(&self) -> StateMemoryConnectionStatus {
        lock_state(&self.state).connection_status
    }

    pub fn detailed_connection_state(&self) -> &'static str {
        self.detailed_connection_state_typed().as_str()
    }

    pub fn detailed_connection_state_typed(&self) -> DetailedConnectionState {
        let state = lock_state(&self.state);
        derive_detailed_state(&state, self.transport_paths.is_some())
    }

    pub fn detailed_connection_state_at(&self, now_unix_seconds: u64) -> &'static str {
        self.detailed_connection_state_typed_at(now_unix_seconds)
            .as_str()
    }

    pub fn detailed_connection_state_typed_at(
        &self,
        now_unix_seconds: u64,
    ) -> DetailedConnectionState {
        let mut state = lock_state(&self.state);
        recompute_freshness_state(&mut state, now_unix_seconds);
        derive_detailed_state(&state, self.transport_paths.is_some())
    }

    pub fn snapshot_evidence(&self) -> StateMemorySnapshotEvidence {
        let state = lock_state(&self.state);
        let detailed_state = derive_detailed_state(&state, self.transport_paths.is_some());
        StateMemorySnapshotEvidence {
            connection_status: state.connection_status,
            detailed_state,
            current_revision: state.current_revision,
            snapshot: state.snapshot.clone(),
            freshness: state.freshness.clone(),
            conflicts: state.conflicts.clone(),
        }
    }

    pub fn snapshot_evidence_at(&self, now_unix_seconds: u64) -> StateMemorySnapshotEvidence {
        let mut state = lock_state(&self.state);
        recompute_freshness_state(&mut state, now_unix_seconds);
        let detailed_state = derive_detailed_state(&state, self.transport_paths.is_some());
        StateMemorySnapshotEvidence {
            connection_status: state.connection_status,
            detailed_state,
            current_revision: state.current_revision,
            snapshot: state.snapshot.clone(),
            freshness: state.freshness.clone(),
            conflicts: state.conflicts.clone(),
        }
    }

    pub fn conflicts(&self) -> Vec<StateMemoryConflict> {
        lock_state(&self.state).conflicts.clone()
    }

    pub fn current_revision(&self) -> u64 {
        lock_state(&self.state).current_revision
    }

    pub fn reconcile_snapshot(&mut self, snapshot: StateMemorySnapshot, now_unix_seconds: u64) {
        let mut state = lock_state(&self.state);
        reconcile_snapshot_state(&mut state, snapshot, now_unix_seconds);
    }

    pub fn apply_live_event(&mut self, event: StateMemoryLiveEvent, now_unix_seconds: u64) {
        let mut state = lock_state(&self.state);
        apply_live_event_state(&mut state, event, now_unix_seconds);
    }

    pub fn mark_disconnected(&mut self, now_unix_seconds: u64) {
        let mut state = lock_state(&self.state);
        mark_disconnected_state(&mut state, now_unix_seconds);
    }

    pub fn mark_unavailable(&mut self) {
        let mut state = lock_state(&self.state);
        mark_unavailable_state(&mut state);
    }

    pub fn mark_incompatible(&mut self) {
        let mut state = lock_state(&self.state);
        mark_incompatible_state(&mut state);
    }

    pub fn refresh_conflicts(&mut self, native_inventory: &SoftwareInventory) {
        let mut state = lock_state(&self.state);
        state.conflicts = state
            .snapshot
            .as_ref()
            .map(|snapshot| detect_software_conflicts(native_inventory, snapshot))
            .unwrap_or_default();
    }

    fn start_transport_worker(&mut self) {
        if self.transport_worker_running() {
            return;
        }
        if let Some(finished) = self.transport_worker.take() {
            let _ = finished.join();
        }

        let Some(paths) = self.transport_paths.clone() else {
            return;
        };

        let state = self.state.clone();
        let event_bus = self.event_bus.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let coordinator_stop = stop.clone();

        let worker = thread::Builder::new()
            .name("statememory-runtime-worker".to_string())
            .spawn(move || {
                let (event_tx, event_rx) = mpsc::channel();
                let transport_stop = coordinator_stop.clone();
                let transport_worker = thread::Builder::new()
                    .name("statememory-live-transport".to_string())
                    .spawn(move || {
                        let transport = StateMemoryTransport::new(paths);
                        let _ = transport.run(transport_stop, event_tx);
                    });

                let Ok(transport_worker) = transport_worker else {
                    handle_transport_event_shared(
                        &state,
                        event_bus.as_ref(),
                        StateMemoryTransportEvent::Unavailable,
                        current_unix_seconds(),
                    );
                    return;
                };

                while !coordinator_stop.load(Ordering::Acquire) {
                    match event_rx.recv_timeout(WORKER_EVENT_POLL) {
                        Ok(event) => handle_transport_event_shared(
                            &state,
                            event_bus.as_ref(),
                            event,
                            current_unix_seconds(),
                        ),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }

                coordinator_stop.store(true, Ordering::Release);
                let _ = transport_worker.join();
            });

        match worker {
            Ok(worker) => {
                self.transport_stop = Some(stop);
                self.transport_worker = Some(worker);
            }
            Err(_) => {
                self.transport_stop = None;
                self.transport_worker = None;
                self.mark_unavailable();
            }
        }
    }

    fn stop_transport_worker(&mut self) -> Result<(), RuntimeError> {
        if let Some(stop) = self.transport_stop.take() {
            stop.store(true, Ordering::Release);
        }
        if let Some(worker) = self.transport_worker.take() {
            worker.join().map_err(|_| {
                RuntimeError::IOError("StateMemory transport worker panicked".to_string())
            })?;
        }
        Ok(())
    }
}

impl RuntimeService for StateMemoryRuntimeService {
    fn as_any(&self) -> &(dyn Any + 'static) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn Any + 'static) {
        self
    }

    fn initialize(&mut self) -> Result<(), RuntimeError> {
        self.start_transport_worker();
        if let Some(paths) = self.transport_paths.as_ref() {
            self.provenance_listener
                .start_delivery_worker_with_timeout(
                    paths.provenance_socket.clone(),
                    PROVENANCE_ACK_TIMEOUT,
                )?;
        }
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), RuntimeError> {
        self.stop_transport_worker()?;
        self.provenance_listener.shutdown_delivery_worker()?;
        self.mark_disconnected(current_unix_seconds());
        Ok(())
    }

    fn health(&self) -> HealthStatus {
        match self.connection_status() {
            StateMemoryConnectionStatus::Connected => HealthStatus::Healthy,
            StateMemoryConnectionStatus::NeverConnected
            | StateMemoryConnectionStatus::Disconnected
            | StateMemoryConnectionStatus::Incompatible => HealthStatus::Degraded,
        }
    }

    fn name(&self) -> &'static str {
        STATEMEMORY_SERVICE_NAME
    }
}

pub trait StateMemoryAccess {
    fn statememory_status(&self) -> Result<String, RuntimeError>;
    fn statememory_show(&self) -> Result<String, RuntimeError>;
    fn statememory_conflicts(&self) -> Result<String, RuntimeError>;
    fn statememory_ai_context(
        &self,
        approved_project: Option<&ProjectMemoryContext>,
        workspace: &WorkspaceContextState,
    ) -> Result<StateMemoryContextSnapshot, RuntimeError>;
}

impl StateMemoryAccess for RuntimeManager {
    fn statememory_status(&self) -> Result<String, RuntimeError> {
        Ok(render_status(runtime_service(self)?))
    }

    fn statememory_show(&self) -> Result<String, RuntimeError> {
        Ok(render_evidence(runtime_service(self)?))
    }

    fn statememory_conflicts(&self) -> Result<String, RuntimeError> {
        Ok(render_conflicts(runtime_service(self)?))
    }

    fn statememory_ai_context(
        &self,
        approved_project: Option<&ProjectMemoryContext>,
        workspace: &WorkspaceContextState,
    ) -> Result<StateMemoryContextSnapshot, RuntimeError> {
        Ok(StateMemoryContextSnapshot::from_service(
            runtime_service(self)?,
            approved_project,
            workspace,
        ))
    }
}

fn runtime_service(runtime: &RuntimeManager) -> Result<&StateMemoryRuntimeService, RuntimeError> {
    let entry = runtime
        .registry()
        .get(STATEMEMORY_SERVICE_NAME)
        .ok_or_else(|| {
            RuntimeError::ResourceUnavailable("StateMemory service is not registered".to_string())
        })?;

    entry
        .service
        .as_any()
        .downcast_ref::<StateMemoryRuntimeService>()
        .ok_or_else(|| {
            RuntimeError::InvalidConfiguration(
                "Registered StateMemory service has an unexpected type".to_string(),
            )
        })
}

fn render_status(service: &StateMemoryRuntimeService) -> String {
    let mut output =
        String::from("STATEMEMORY STATUS\n=========================================\n");
    let evidence = service.snapshot_evidence();
    let now = current_unix_seconds();

    output.push_str(&format!(
        "Connection: {} ({})\n",
        connection_status_label(evidence.connection_status),
        evidence.detailed_state.as_str()
    ));
    output.push_str(&format!(
        "State Classification: {}\n",
        evidence.detailed_state.as_str()
    ));
    output.push_str(&format!("Revision: {}\n", evidence.current_revision));

    if let Some(snapshot) = &evidence.snapshot {
        output.push_str(&format!("Snapshot Generated: {}\n", snapshot.generated_at));
        if let Some(unix_ts) = rfc3339_to_unix_seconds(&snapshot.generated_at) {
            if unix_ts > now + 300 {
                output.push_str("Snapshot Age: invalid (future timestamp)\n");
            } else {
                let age_secs = now.saturating_sub(unix_ts);
                output.push_str(&format!("Snapshot Age: {}s\n", age_secs));
            }
        } else {
            output.push_str("Snapshot Age: invalid (unparseable timestamp)\n");
        }
    }

    if evidence.freshness.is_empty() {
        output.push_str("Freshness: no collector evidence\n");
    } else {
        output.push_str("Freshness:\n");
        for (collector, freshness) in &evidence.freshness {
            output.push_str(&format!("  {collector}: {}\n", freshness_label(*freshness)));
        }
    }

    output.push_str(&format!("Conflicts: {}\n", evidence.conflicts.len()));

    output.push_str(
        "\nINFORMATION PROVIDED BY STATEMEMORY:\n-----------------------------------------\n",
    );
    output.push_str("  - Observed development projects & directory paths\n");
    output.push_str("  - Observed Git working tree state (branch, head, dirty status)\n");
    output.push_str("  - Observed programming runtimes and language SDK versions\n");
    output.push_str("  - Observed development environments and tooling\n\n");

    output.push_str(
        "PROVENANCE & BOUNDARY LIMITATIONS:\n-----------------------------------------\n",
    );
    output.push_str(
        "  - Observational coprocessor evidence is non-authoritative for security policy.\n",
    );
    output.push_str("  - Socket file existence does not imply an active connection.\n");
    output.push_str(
        "  - Incompatible or malformed snapshots do not compromise local BEAR integrity.\n",
    );
    output
}

fn render_evidence(service: &StateMemoryRuntimeService) -> String {
    let mut output =
        String::from("STATEMEMORY EVIDENCE\n=========================================\n");

    let connection = service.connection_status();
    output.push_str(&format!(
        "Connection: {}\n",
        connection_status_label(connection)
    ));

    match connection {
        StateMemoryConnectionStatus::Incompatible => {
            output.push_str("Evidence mode: unavailable\n");
            output
                .push_str("Incompatible StateMemory evidence is not exposed as usable evidence.\n");
            return output;
        }
        StateMemoryConnectionStatus::Disconnected => {
            output.push_str("Evidence mode: cached/historical\n");
        }
        StateMemoryConnectionStatus::Connected => {
            output.push_str("Evidence mode: observational\n");
        }
        StateMemoryConnectionStatus::NeverConnected => {
            output.push_str("Evidence mode: unavailable\n");
        }
    }

    let Some(snapshot) = service.current_snapshot() else {
        output.push_str("No StateMemory evidence is currently available.\n");
        return output;
    };

    output.push_str(&format!("Revision: {}\n", snapshot.revision));
    output.push_str(&format!("Generated: {}\n", snapshot.generated_at));

    output.push_str("\nProjects:\n");
    if snapshot.states.projects.is_empty() {
        output.push_str("  none\n");
    } else {
        for record in &snapshot.states.projects {
            output.push_str(&format!(
                "  {} | path={} | types={} | observed={}\n",
                record.subject,
                record.state.path,
                record.state.types.join(","),
                record.observed_at
            ));
        }
    }

    output.push_str("\nGit:\n");
    if snapshot.states.git.is_empty() {
        output.push_str("  none\n");
    } else {
        for record in &snapshot.states.git {
            output.push_str(&format!(
                "  {} | branch={} | head={} | dirty={} | observed={}\n",
                record.subject,
                record.state.branch.as_deref().unwrap_or("unknown"),
                record.state.head.as_deref().unwrap_or("unknown"),
                record.state.dirty,
                record.observed_at
            ));
        }
    }

    output.push_str("\nRuntimes:\n");
    if snapshot.states.runtimes.is_empty() {
        output.push_str("  none\n");
    } else {
        for record in &snapshot.states.runtimes {
            output.push_str(&format!(
                "  {} | name={} | version={} | manager={} | active_on_path={} | observed={}\n",
                record.subject,
                record.state.name,
                record.state.version.as_deref().unwrap_or("unknown"),
                record.state.manager.as_deref().unwrap_or("unknown"),
                record.state.active_on_path,
                record.observed_at
            ));
        }
    }

    output.push_str("\nEnvironments:\n");
    if snapshot.states.environments.is_empty() {
        output.push_str("  none\n");
    } else {
        for record in &snapshot.states.environments {
            output.push_str(&format!(
                "  {} | project={} | descriptor={} | size={} | observed={}\n",
                record.subject,
                record.state.project,
                record.state.descriptor_path,
                record.state.size,
                record.observed_at
            ));
        }
    }

    output
}

fn render_conflicts(service: &StateMemoryRuntimeService) -> String {
    let mut output =
        String::from("STATEMEMORY CONFLICTS\n=========================================\n");
    let conflicts = service.conflicts();
    if conflicts.is_empty() {
        output.push_str("No conflicts detected. BEAR remains authoritative.\n");
        return output;
    }

    for conflict in conflicts {
        output.push_str(&format!(
            "Subject: {}\nField: {}\nBEAR: {}\nStateMemory: {}\nStateMemory observed: {}\nAuthority: BEAR remains authoritative.\n\n",
            conflict.subject,
            conflict.field,
            conflict.bear_value,
            conflict.statememory_value,
            conflict.statememory_observed_at
        ));
    }
    output
}

fn handle_transport_event_shared(
    state: &Arc<Mutex<StateMemoryEvidenceState>>,
    event_bus: Option<&Arc<EventBus>>,
    event: StateMemoryTransportEvent,
    now_unix_seconds: u64,
) {
    match event {
        StateMemoryTransportEvent::Snapshot(snapshot) => {
            let mut state = lock_state(state);
            reconcile_snapshot_state(&mut state, snapshot, now_unix_seconds);
        }
        StateMemoryTransportEvent::Live(event) => {
            let observation = observation_for(&event);
            {
                let mut state = lock_state(state);
                apply_live_event_state(&mut state, event, now_unix_seconds);
            }
            if let Some(event_bus) = event_bus {
                event_bus.publish(&observation);
            }
        }
        StateMemoryTransportEvent::Connected => {
            let mut state = lock_state(state);
            state.source_unavailable = false;
            state.connection_status = StateMemoryConnectionStatus::Connected;
            recompute_freshness_state(&mut state, now_unix_seconds);
        }
        StateMemoryTransportEvent::Disconnected => {
            let mut state = lock_state(state);
            mark_disconnected_state(&mut state, now_unix_seconds);
        }
        StateMemoryTransportEvent::Unavailable => {
            let mut state = lock_state(state);
            mark_unavailable_state(&mut state);
        }
        StateMemoryTransportEvent::Incompatible => {
            let mut state = lock_state(state);
            mark_incompatible_state(&mut state);
        }
    }
}

fn observation_for(event: &StateMemoryLiveEvent) -> RuntimeEvent {
    RuntimeEvent::StateMemoryObserved {
        event_id: event.event_id.clone(),
        revision: event.revision,
        category: event.category.clone(),
        event_type: event.event_type.clone(),
        subject: event.subject.clone(),
    }
}

fn reconcile_snapshot_state(
    state: &mut StateMemoryEvidenceState,
    snapshot: StateMemorySnapshot,
    now_unix_seconds: u64,
) {
    state.source_unavailable = false;
    state.connection_status = StateMemoryConnectionStatus::Connected;

    if state.snapshot.is_none() || snapshot.revision >= state.current_revision {
        state.current_revision = snapshot.revision;
        state.snapshot = Some(snapshot);
    }
    recompute_freshness_state(state, now_unix_seconds);
}

fn apply_live_event_state(
    state: &mut StateMemoryEvidenceState,
    event: StateMemoryLiveEvent,
    now_unix_seconds: u64,
) {
    let event_revision = event.revision;
    push_recent_event_state(state, event.clone());

    if state.connection_status != StateMemoryConnectionStatus::Connected
        || event_revision <= state.current_revision
    {
        recompute_freshness_state(state, now_unix_seconds);
        return;
    }

    if let Some(snapshot) = &mut state.snapshot {
        apply_event_to_snapshot(snapshot, &event);
        snapshot.revision = event_revision;
        state.current_revision = event_revision;
    }
    recompute_freshness_state(state, now_unix_seconds);
}

fn mark_disconnected_state(state: &mut StateMemoryEvidenceState, now_unix_seconds: u64) {
    if state.connection_status != StateMemoryConnectionStatus::NeverConnected {
        state.connection_status = StateMemoryConnectionStatus::Disconnected;
    }
    recompute_freshness_state(state, now_unix_seconds);
}

fn mark_unavailable_state(state: &mut StateMemoryEvidenceState) {
    state.source_unavailable = true;
    if state.snapshot.is_none() {
        state.connection_status = StateMemoryConnectionStatus::NeverConnected;
        state.freshness.clear();
    }
}

fn mark_incompatible_state(state: &mut StateMemoryEvidenceState) {
    state.connection_status = StateMemoryConnectionStatus::Incompatible;
    for value in state.freshness.values_mut() {
        *value = EvidenceFreshness::Incompatible;
    }
}

fn push_recent_event_state(state: &mut StateMemoryEvidenceState, event: StateMemoryLiveEvent) {
    if state.recent_events.len() == RECENT_EVENT_LIMIT {
        state.recent_events.pop_front();
    }
    state.recent_events.push_back(event);
}

fn recompute_freshness_state(state: &mut StateMemoryEvidenceState, now_unix_seconds: u64) {
    state.freshness.clear();
    let Some(snapshot) = &state.snapshot else {
        return;
    };
    for (collector_id, coverage) in &snapshot.coverage {
        state.freshness.insert(
            collector_id.clone(),
            freshness_for_coverage(coverage, state.connection_status, now_unix_seconds),
        );
    }
}

fn lock_state(
    state: &Arc<Mutex<StateMemoryEvidenceState>>,
) -> std::sync::MutexGuard<'_, StateMemoryEvidenceState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

const fn connection_status_label(status: StateMemoryConnectionStatus) -> &'static str {
    match status {
        StateMemoryConnectionStatus::NeverConnected => "never_connected",
        StateMemoryConnectionStatus::Connected => "connected",
        StateMemoryConnectionStatus::Disconnected => "disconnected",
        StateMemoryConnectionStatus::Incompatible => "incompatible",
    }
}

const fn freshness_label(freshness: EvidenceFreshness) -> &'static str {
    match freshness {
        EvidenceFreshness::Current => "current",
        EvidenceFreshness::Stale => "stale",
        EvidenceFreshness::Disconnected => "disconnected",
        EvidenceFreshness::Unavailable => "unavailable",
        EvidenceFreshness::Incompatible => "incompatible",
        EvidenceFreshness::Unknown => "unknown",
        EvidenceFreshness::Invalid => "invalid",
    }
}

fn derive_detailed_state(
    state: &StateMemoryEvidenceState,
    has_transport_paths: bool,
) -> DetailedConnectionState {
    if !has_transport_paths {
        return DetailedConnectionState::NotConfigured;
    }
    match state.connection_status {
        StateMemoryConnectionStatus::Connected => {
            if state.freshness.is_empty() {
                DetailedConnectionState::ConnectedNoEvidence
            } else {
                let mut has_current = false;
                let mut has_degraded = false;
                for f in state.freshness.values() {
                    match f {
                        EvidenceFreshness::Current => has_current = true,
                        EvidenceFreshness::Stale
                        | EvidenceFreshness::Disconnected
                        | EvidenceFreshness::Unavailable
                        | EvidenceFreshness::Incompatible
                        | EvidenceFreshness::Unknown
                        | EvidenceFreshness::Invalid => has_degraded = true,
                    }
                }
                if has_current && !has_degraded {
                    DetailedConnectionState::ConnectedAndCurrent
                } else if has_degraded && !has_current {
                    DetailedConnectionState::ConnectedButStale
                } else if has_current && has_degraded {
                    DetailedConnectionState::MixedCollectorFreshness
                } else {
                    DetailedConnectionState::ConnectedNoEvidence
                }
            }
        }
        StateMemoryConnectionStatus::Incompatible => {
            DetailedConnectionState::MalformedOrIncompatible
        }
        StateMemoryConnectionStatus::Disconnected | StateMemoryConnectionStatus::NeverConnected => {
            if state.snapshot.is_some() {
                DetailedConnectionState::DisconnectedWithCachedEvidence
            } else {
                DetailedConnectionState::Unavailable
            }
        }
    }
}

fn freshness_for_coverage(
    coverage: &CollectorCoverage,
    connection_status: StateMemoryConnectionStatus,
    now_unix_seconds: u64,
) -> EvidenceFreshness {
    if connection_status == StateMemoryConnectionStatus::Incompatible {
        return EvidenceFreshness::Incompatible;
    }
    match coverage.coverage_status {
        CoverageStatus::Unavailable => return EvidenceFreshness::Unavailable,
        CoverageStatus::Degraded => return EvidenceFreshness::Stale,
        CoverageStatus::Healthy => {}
    }

    match coverage.delivery_mode {
        DeliveryMode::LiveWatched => match connection_status {
            StateMemoryConnectionStatus::Connected => EvidenceFreshness::Current,
            StateMemoryConnectionStatus::Disconnected => EvidenceFreshness::Disconnected,
            StateMemoryConnectionStatus::NeverConnected => EvidenceFreshness::Unavailable,
            StateMemoryConnectionStatus::Incompatible => EvidenceFreshness::Incompatible,
        },
        DeliveryMode::Periodic => {
            let Some(last_success_at) = coverage.last_success_at.as_deref() else {
                return EvidenceFreshness::Unknown;
            };
            let Some(last_success_unix) = rfc3339_to_unix_seconds(last_success_at) else {
                return EvidenceFreshness::Invalid;
            };
            if last_success_unix > now_unix_seconds + 300 {
                return EvidenceFreshness::Invalid;
            }
            let age = now_unix_seconds.saturating_sub(last_success_unix);
            if age <= PERIODIC_CURRENT_WINDOW_SECONDS {
                EvidenceFreshness::Current
            } else {
                EvidenceFreshness::Stale
            }
        }
    }
}

fn apply_event_to_snapshot(snapshot: &mut StateMemorySnapshot, event: &StateMemoryLiveEvent) {
    match &event.change {
        LiveEvidenceChange::Git { after, .. } => {
            update_evidence(&mut snapshot.states.git, event, after.clone())
        }
        LiveEvidenceChange::Project { after, .. } => {
            update_evidence(&mut snapshot.states.projects, event, after.clone())
        }
        LiveEvidenceChange::Runtime { after, .. } => {
            update_evidence(&mut snapshot.states.runtimes, event, after.clone())
        }
        LiveEvidenceChange::Environment { after, .. } => {
            update_evidence(&mut snapshot.states.environments, event, after.clone())
        }
    }
}

fn update_evidence<T: Clone>(
    records: &mut Vec<EvidenceRecord<T>>,
    event: &StateMemoryLiveEvent,
    after: Option<T>,
) {
    let position = records
        .iter()
        .position(|record| record.subject == event.subject);
    match (position, after) {
        (Some(index), Some(state)) => {
            records[index] = event_record(event, state);
        }
        (None, Some(state)) => records.push(event_record(event, state)),
        (Some(index), None) => {
            records.remove(index);
        }
        (None, None) => {}
    }
}

fn event_record<T>(event: &StateMemoryLiveEvent, state: T) -> EvidenceRecord<T> {
    EvidenceRecord {
        subject: event.subject.clone(),
        observed_at: event.observed_at.clone(),
        source: "statememory".to_string(),
        confidence: event.confidence.clone(),
        delivery_mode: DeliveryMode::LiveWatched,
        state,
    }
}

fn rfc3339_to_unix_seconds(value: &str) -> Option<u64> {
    let (date, rest) = value.split_once('T')?;
    let mut date_parts = date.split('-');
    let year = date_parts.next()?.parse::<i32>().ok()?;
    let month = date_parts.next()?.parse::<u32>().ok()?;
    let day = date_parts.next()?.parse::<u32>().ok()?;
    if date_parts.next().is_some() {
        return None;
    }

    let (clock_with_fraction, offset_seconds) = if let Some(clock) = rest.strip_suffix('Z') {
        (clock, 0_i64)
    } else if rest.len() >= 6 {
        let split = rest.len() - 6;
        let suffix = &rest[split..];
        let sign = match suffix.as_bytes().first().copied()? {
            b'+' => 1_i64,
            b'-' => -1_i64,
            _ => return None,
        };
        if suffix.as_bytes().get(3).copied()? != b':' {
            return None;
        }
        let hours = suffix[1..3].parse::<i64>().ok()?;
        let minutes = suffix[4..6].parse::<i64>().ok()?;
        (rest.get(..split)?, sign * (hours * 3600 + minutes * 60))
    } else {
        return None;
    };

    let clock = clock_with_fraction.split('.').next()?;
    let mut clock_parts = clock.split(':');
    let hour = clock_parts.next()?.parse::<i64>().ok()?;
    let minute = clock_parts.next()?.parse::<i64>().ok()?;
    let second = clock_parts.next()?.parse::<i64>().ok()?;
    if clock_parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    let local_seconds = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    let utc_seconds = local_seconds.checked_sub(offset_seconds)?;
    u64::try_from(utc_seconds).ok()
}

fn days_from_civil(year: i32, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let adjusted_year = year - i32::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = i32::try_from(month).ok()? + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + i32::try_from(day).ok()? - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Some(i64::from(era) * 146_097 + i64::from(day_of_era) - 719_468)
}
