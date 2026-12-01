use super::RuntimeError;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::BTreeMap;

pub const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_LIVE_EVENT_BYTES: usize = 64 * 1024;
pub const MAX_BEAR_PROVENANCE_BYTES: usize = 64 * 1024;
pub const MAX_ACK_BYTES: usize = 4 * 1024;
pub const MAX_SUBJECT_BYTES: usize = 512;
pub const MAX_TEXT_BYTES: usize = 512;
pub const MAX_PATH_BYTES: usize = 4096;
pub const MAX_REASON_CODE_BYTES: usize = 128;
pub const MAX_STATE_RECORDS_PER_CATEGORY: usize = 25_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    LiveWatched,
    Periodic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageStatus {
    Healthy,
    Degraded,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorCoverage {
    pub delivery_mode: DeliveryMode,
    pub coverage_status: CoverageStatus,
    pub last_success_at: Option<String>,
    pub reason_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRecord<T> {
    pub subject: String,
    pub observed_at: String,
    pub source: String,
    pub confidence: String,
    pub delivery_mode: DeliveryMode,
    pub state: T,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectEvidence {
    pub name: String,
    pub path: String,
    pub types: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitEvidence {
    pub is_repo: bool,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub last_commit_at: Option<String>,
    pub remote: Option<String>,
    pub dirty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeEvidence {
    pub name: String,
    pub version: Option<String>,
    pub executable_path: Option<String>,
    pub real_path: Option<String>,
    pub manager: Option<String>,
    pub source: Option<String>,
    pub scope: Option<String>,
    pub project: Option<String>,
    pub active_on_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentEvidence {
    pub project: String,
    pub project_path: String,
    pub descriptor_path: String,
    pub size: u64,
    pub sha256: String,
    pub requirements: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateMemoryStates {
    pub system: Vec<()>,
    pub software: Vec<()>,
    pub runtimes: Vec<EvidenceRecord<RuntimeEvidence>>,
    pub projects: Vec<EvidenceRecord<ProjectEvidence>>,
    pub git: Vec<EvidenceRecord<GitEvidence>>,
    pub environments: Vec<EvidenceRecord<EnvironmentEvidence>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMemorySnapshot {
    pub protocol: String,
    pub schema_version: u32,
    pub snapshot_id: String,
    pub revision: u64,
    pub generated_at: String,
    pub coverage: BTreeMap<String, CollectorCoverage>,
    pub states: StateMemoryStates,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveEvidenceChange {
    Git {
        before: Option<GitEvidence>,
        after: Option<GitEvidence>,
    },
    Project {
        before: Option<ProjectEvidence>,
        after: Option<ProjectEvidence>,
    },
    Runtime {
        before: Option<RuntimeEvidence>,
        after: Option<RuntimeEvidence>,
    },
    Environment {
        before: Option<EnvironmentEvidence>,
        after: Option<EnvironmentEvidence>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLiveEvent {
    pub protocol: String,
    pub schema_version: u32,
    pub event_id: String,
    pub revision: u64,
    pub origin: String,
    pub occurred_at: String,
    pub observed_at: String,
    pub category: String,
    pub event_type: String,
    pub subject: String,
    pub confidence: String,
    pub change: LiveEvidenceChange,
}

pub type StateMemoryLiveEvent = ValidatedLiveEvent;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearProvenanceEvent {
    pub protocol: String,
    pub schema_version: u32,
    pub event_id: String,
    pub origin: String,
    pub occurred_at: String,
    pub category: String,
    pub event_type: String,
    pub subject: String,
    pub details: BearProvenanceDetails,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BearProvenanceDetails {
    UserActionRejected {
        action: String,
        outcome: String,
        reason_code: String,
    },
    ServiceHealthChanged {
        service: String,
        previous_status: String,
        status: String,
    },
    ProfileActivated {
        previous_profile: String,
        profile: String,
        activation: String,
        reason_codes: Vec<String>,
    },
    ProfileAutonomyChanged {
        mode: String,
    },
    ProfileLockChanged {
        locked: bool,
        profile: Option<String>,
        expires_at_unix_seconds: Option<u64>,
    },
    ResourceBudgetProposed {
        hardware_changed: bool,
    },
    ResourceBudgetApproved {
        overridden_resources: usize,
    },
    ResourceBudgetRejected {
        reason_code: String,
    },
    ResourceAuthorityChanged {
        resource: String,
        change: String,
        value: Option<u64>,
    },
    CapabilityAvailable {
        capability_id: String,
        name: String,
        owner: String,
    },
    CapabilityApproved {
        requester: String,
        capability_id: String,
        grant_id: String,
    },
    CapabilityRevoked {
        requester: String,
        capability_id: String,
        grant_id: String,
    },
    ProjectIdentityApproved {
        project_id: String,
    },
    ProjectMemoryApproved {
        project_id: String,
        memory_id: String,
        kind: String,
    },
    ProjectMemoryRejected {
        project_id: String,
        kind: String,
    },
    ProjectMemorySuperseded {
        project_id: String,
        previous_memory_id: String,
        memory_id: String,
    },
    ProjectMemoryForgotten {
        project_id: String,
        memory_id: String,
    },
    ApplicationLaunched {
        application: String,
        outcome: String,
        authority: String,
    },
    WindowFocused {
        application: String,
        window_id: String,
        outcome: String,
        authority: String,
    },
    GameLaunched {
        game: String,
        source: String,
        app_id: u32,
        outcome: String,
        authority: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BearAckStatus {
    Persisted,
    Duplicate,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearProvenanceAck {
    pub protocol: String,
    pub schema_version: u32,
    pub event_id: String,
    pub status: BearAckStatus,
    pub reason_code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawCollectorCoverage {
    delivery_mode: String,
    coverage_status: String,
    last_success_at: Option<String>,
    reason_code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawEvidenceRecord {
    subject: String,
    observed_at: String,
    source: String,
    confidence: String,
    delivery_mode: String,
    state: Value,
}

#[derive(Debug, Deserialize)]
struct RawStates {
    system: Vec<Value>,
    software: Vec<Value>,
    runtimes: Vec<RawEvidenceRecord>,
    projects: Vec<RawEvidenceRecord>,
    git: Vec<RawEvidenceRecord>,
    environments: Vec<RawEvidenceRecord>,
}

#[derive(Debug, Deserialize)]
struct RawSnapshot {
    protocol: String,
    schema_version: u32,
    snapshot_id: String,
    revision: u64,
    generated_at: String,
    coverage: BTreeMap<String, RawCollectorCoverage>,
    states: RawStates,
}

#[derive(Debug, Deserialize)]
struct RawLiveEvent {
    protocol: String,
    schema_version: u32,
    event_id: String,
    revision: u64,
    origin: String,
    occurred_at: String,
    observed_at: String,
    category: String,
    event_type: String,
    subject: String,
    confidence: String,
    before: Value,
    after: Value,
}

#[derive(Debug, Deserialize)]
struct RawBearEvent {
    protocol: String,
    schema_version: u32,
    event_id: String,
    origin: String,
    occurred_at: String,
    category: String,
    event_type: String,
    subject: String,
    details: Value,
}

#[derive(Debug, Deserialize)]
struct RawAck {
    protocol: String,
    schema_version: u32,
    event_id: String,
    status: String,
    reason_code: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileActivatedDetails {
    previous_profile: String,
    profile: String,
    activation: String,
    #[serde(default)]
    reason_codes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserActionRejectedDetails {
    action: String,
    outcome: String,
    reason_code: String,
}

pub fn parse_snapshot(bytes: &[u8]) -> Result<StateMemorySnapshot, RuntimeError> {
    if bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(invalid("snapshot_too_large"));
    }
    let raw: RawSnapshot =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid_snapshot_json"))?;
    require_protocol(&raw.protocol, "logiclab-statememory")?;
    require_schema1(raw.schema_version)?;
    bounded(&raw.snapshot_id, MAX_TEXT_BYTES, "snapshot_id_too_long")?;
    rfc3339(&raw.generated_at, "invalid_generated_at")?;

    let mut coverage = BTreeMap::new();
    for (collector_id, raw_coverage) in raw.coverage {
        bounded(&collector_id, MAX_TEXT_BYTES, "collector_id_too_long")?;
        let delivery_mode = delivery_mode(&raw_coverage.delivery_mode)?;
        let coverage_status = coverage_status(&raw_coverage.coverage_status)?;
        if let Some(value) = &raw_coverage.last_success_at {
            rfc3339(value, "invalid_last_success_at")?;
        }
        if let Some(value) = &raw_coverage.reason_code {
            bounded(value, MAX_REASON_CODE_BYTES, "reason_code_too_long")?;
        }
        coverage.insert(
            collector_id,
            CollectorCoverage {
                delivery_mode,
                coverage_status,
                last_success_at: raw_coverage.last_success_at,
                reason_code: raw_coverage.reason_code,
            },
        );
    }

    if !raw.states.system.is_empty() || !raw.states.software.is_empty() {
        return Err(invalid("unsupported_state_category"));
    }
    for length in [
        raw.states.runtimes.len(),
        raw.states.projects.len(),
        raw.states.git.len(),
        raw.states.environments.len(),
    ] {
        if length > MAX_STATE_RECORDS_PER_CATEGORY {
            return Err(invalid("too_many_state_records"));
        }
    }

    let runtimes = raw
        .states
        .runtimes
        .into_iter()
        .map(|record| {
            let state = runtime_state(&record.state)?;
            evidence_record(record, state)
        })
        .collect::<Result<Vec<_>, RuntimeError>>()?;
    let projects = raw
        .states
        .projects
        .into_iter()
        .map(|record| {
            let state = project_state(&record.state)?;
            evidence_record(record, state)
        })
        .collect::<Result<Vec<_>, RuntimeError>>()?;
    let git = raw
        .states
        .git
        .into_iter()
        .map(|record| {
            let state = git_state(&record.state)?;
            evidence_record(record, state)
        })
        .collect::<Result<Vec<_>, RuntimeError>>()?;
    let environments = raw
        .states
        .environments
        .into_iter()
        .map(|record| {
            let state = environment_state(&record.state)?;
            evidence_record(record, state)
        })
        .collect::<Result<Vec<_>, RuntimeError>>()?;

    Ok(StateMemorySnapshot {
        protocol: raw.protocol,
        schema_version: raw.schema_version,
        snapshot_id: raw.snapshot_id,
        revision: raw.revision,
        generated_at: raw.generated_at,
        coverage,
        states: StateMemoryStates {
            system: Vec::new(),
            software: Vec::new(),
            runtimes,
            projects,
            git,
            environments,
        },
    })
}

pub fn parse_live_event(line: &[u8]) -> Result<ValidatedLiveEvent, RuntimeError> {
    let payload = ndjson(line, MAX_LIVE_EVENT_BYTES, "live_event_too_large")?;
    let raw: RawLiveEvent =
        serde_json::from_slice(payload).map_err(|_| invalid("invalid_live_event_json"))?;
    require_protocol(&raw.protocol, "logiclab-statememory-event")?;
    require_schema1(raw.schema_version)?;
    if raw.origin != "statememory" {
        return Err(invalid("invalid_origin"));
    }
    bounded(&raw.event_id, MAX_TEXT_BYTES, "event_id_too_long")?;
    bounded(&raw.event_type, MAX_TEXT_BYTES, "event_type_too_long")?;
    bounded(&raw.subject, MAX_SUBJECT_BYTES, "subject_too_long")?;
    bounded(&raw.confidence, MAX_TEXT_BYTES, "confidence_too_long")?;
    rfc3339(&raw.occurred_at, "invalid_occurred_at")?;
    rfc3339(&raw.observed_at, "invalid_observed_at")?;

    let change = match raw.category.as_str() {
        "git" => LiveEvidenceChange::Git {
            before: optional_state(&raw.before, git_state)?,
            after: optional_state(&raw.after, git_state)?,
        },
        "project" => LiveEvidenceChange::Project {
            before: optional_state(&raw.before, project_state)?,
            after: optional_state(&raw.after, project_state)?,
        },
        "runtime" => LiveEvidenceChange::Runtime {
            before: optional_state(&raw.before, runtime_state)?,
            after: optional_state(&raw.after, runtime_state)?,
        },
        "environment" => LiveEvidenceChange::Environment {
            before: optional_state(&raw.before, environment_state)?,
            after: optional_state(&raw.after, environment_state)?,
        },
        _ => return Err(invalid("invalid_event_category")),
    };

    Ok(ValidatedLiveEvent {
        protocol: raw.protocol,
        schema_version: raw.schema_version,
        event_id: raw.event_id,
        revision: raw.revision,
        origin: raw.origin,
        occurred_at: raw.occurred_at,
        observed_at: raw.observed_at,
        category: raw.category,
        event_type: raw.event_type,
        subject: raw.subject,
        confidence: raw.confidence,
        change,
    })
}

pub fn parse_bear_provenance(line: &[u8]) -> Result<BearProvenanceEvent, RuntimeError> {
    let payload = ndjson(line, MAX_BEAR_PROVENANCE_BYTES, "bear_provenance_too_large")?;
    let raw: RawBearEvent =
        serde_json::from_slice(payload).map_err(|_| invalid("invalid_bear_provenance_json"))?;
    require_protocol(&raw.protocol, "bear-provenance")?;
    require_schema1(raw.schema_version)?;
    if raw.origin != "bear" {
        return Err(invalid("invalid_origin"));
    }
    bounded(&raw.event_id, MAX_TEXT_BYTES, "event_id_too_long")?;
    bounded(&raw.subject, MAX_SUBJECT_BYTES, "subject_too_long")?;
    rfc3339(&raw.occurred_at, "invalid_occurred_at")?;
    reject_forbidden_detail_keys(&raw.details)?;

    let details = match raw.event_type.as_str() {
        "user_action.rejected" => {
            if raw.category != "user-action" {
                return Err(invalid("invalid_bear_category"));
            }
            let details: UserActionRejectedDetails = decode(&raw.details, "unknown_detail_field")?;
            if crate::runtime::events::canonical_user_action(&details.action) != details.action
                || crate::runtime::events::user_action_rejection_reason(&details.reason_code)
                    .is_none()
                || details.outcome != "rejected"
                || raw.subject != details.action
            {
                return Err(invalid("invalid_detail_value"));
            }
            BearProvenanceDetails::UserActionRejected {
                action: details.action,
                outcome: details.outcome,
                reason_code: details.reason_code,
            }
        }
        "profile.activated" => {
            if raw.category != "operating-profile" {
                return Err(invalid("invalid_bear_category"));
            }
            let details: ProfileActivatedDetails = decode(&raw.details, "unknown_detail_field")?;
            bounded(
                &details.previous_profile,
                MAX_TEXT_BYTES,
                "detail_text_too_long",
            )?;
            bounded(&details.profile, MAX_TEXT_BYTES, "detail_text_too_long")?;
            bounded(&details.activation, MAX_TEXT_BYTES, "detail_text_too_long")?;
            if details.reason_codes.len() > 16 {
                return Err(invalid("invalid_detail_value"));
            }
            for reason in &details.reason_codes {
                bounded(reason, MAX_REASON_CODE_BYTES, "detail_reason_too_long")?;
            }
            BearProvenanceDetails::ProfileActivated {
                previous_profile: details.previous_profile,
                profile: details.profile,
                activation: details.activation,
                reason_codes: details.reason_codes,
            }
        }
        _ => return Err(invalid("unsupported_bear_event_type")),
    };

    Ok(BearProvenanceEvent {
        protocol: raw.protocol,
        schema_version: raw.schema_version,
        event_id: raw.event_id,
        origin: raw.origin,
        occurred_at: raw.occurred_at,
        category: raw.category,
        event_type: raw.event_type,
        subject: raw.subject,
        details,
    })
}

pub fn parse_bear_ack(line: &[u8]) -> Result<BearProvenanceAck, RuntimeError> {
    let payload = ndjson(line, MAX_ACK_BYTES, "ack_too_large")?;
    let raw: RawAck = serde_json::from_slice(payload).map_err(|_| invalid("invalid_ack_json"))?;
    require_protocol(&raw.protocol, "bear-provenance-ack")?;
    require_schema1(raw.schema_version)?;
    bounded(&raw.event_id, MAX_TEXT_BYTES, "event_id_too_long")?;
    let status = match raw.status.as_str() {
        "persisted" => BearAckStatus::Persisted,
        "duplicate" => BearAckStatus::Duplicate,
        "rejected" => BearAckStatus::Rejected,
        _ => return Err(invalid("invalid_ack_status")),
    };
    if let Some(reason_code) = &raw.reason_code {
        bounded(reason_code, MAX_REASON_CODE_BYTES, "reason_code_too_long")?;
        if status != BearAckStatus::Rejected {
            return Err(invalid("unexpected_ack_reason_code"));
        }
    }
    Ok(BearProvenanceAck {
        protocol: raw.protocol,
        schema_version: raw.schema_version,
        event_id: raw.event_id,
        status,
        reason_code: raw.reason_code,
    })
}

fn evidence_record<T>(raw: RawEvidenceRecord, state: T) -> Result<EvidenceRecord<T>, RuntimeError> {
    bounded(&raw.subject, MAX_SUBJECT_BYTES, "subject_too_long")?;
    bounded(&raw.source, MAX_TEXT_BYTES, "source_too_long")?;
    bounded(&raw.confidence, MAX_TEXT_BYTES, "confidence_too_long")?;
    rfc3339(&raw.observed_at, "invalid_observed_at")?;
    if raw.source != "statememory" {
        return Err(invalid("invalid_evidence_source"));
    }
    Ok(EvidenceRecord {
        subject: raw.subject,
        observed_at: raw.observed_at,
        source: raw.source,
        confidence: raw.confidence,
        delivery_mode: delivery_mode(&raw.delivery_mode)?,
        state,
    })
}

fn project_state(value: &Value) -> Result<ProjectEvidence, RuntimeError> {
    allowed_fields(value, &["name", "path", "types"], "unknown_project_field")?;
    let state: ProjectEvidence = decode(value, "invalid_project_state")?;
    bounded(&state.name, MAX_SUBJECT_BYTES, "project_name_too_long")?;
    bounded(&state.path, MAX_PATH_BYTES, "project_path_too_long")?;
    if state.types.len() > 32 {
        return Err(invalid("too_many_project_types"));
    }
    for project_type in &state.types {
        bounded(project_type, MAX_TEXT_BYTES, "project_type_too_long")?;
    }
    Ok(state)
}

fn git_state(value: &Value) -> Result<GitEvidence, RuntimeError> {
    allowed_fields(
        value,
        &[
            "is_repo",
            "branch",
            "head",
            "last_commit_at",
            "remote",
            "dirty",
        ],
        "unknown_git_field",
    )?;
    let state: GitEvidence = decode(value, "invalid_git_state")?;
    if let Some(branch) = &state.branch {
        bounded(branch, MAX_PATH_BYTES, "git_branch_too_long")?;
    }
    if let Some(head) = &state.head {
        if head.len() != 40 || !head.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid("invalid_git_head"));
        }
    }
    if let Some(timestamp) = &state.last_commit_at {
        rfc3339(timestamp, "invalid_git_last_commit_at")?;
    }
    if let Some(remote) = &state.remote {
        bounded(remote, MAX_PATH_BYTES, "git_remote_too_long")?;
    }
    Ok(state)
}

fn runtime_state(value: &Value) -> Result<RuntimeEvidence, RuntimeError> {
    allowed_fields(
        value,
        &[
            "name",
            "version",
            "executable_path",
            "real_path",
            "manager",
            "source",
            "scope",
            "project",
            "active_on_path",
        ],
        "unknown_runtime_field",
    )?;
    let state: RuntimeEvidence = decode(value, "invalid_runtime_state")?;
    bounded(&state.name, MAX_TEXT_BYTES, "runtime_name_too_long")?;
    for text in [
        state.version.as_ref(),
        state.manager.as_ref(),
        state.source.as_ref(),
        state.scope.as_ref(),
        state.project.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        bounded(text, MAX_TEXT_BYTES, "runtime_text_too_long")?;
    }
    for path in [state.executable_path.as_ref(), state.real_path.as_ref()]
        .into_iter()
        .flatten()
    {
        bounded(path, MAX_PATH_BYTES, "runtime_path_too_long")?;
    }
    Ok(state)
}

fn environment_state(value: &Value) -> Result<EnvironmentEvidence, RuntimeError> {
    allowed_fields(
        value,
        &[
            "project",
            "project_path",
            "descriptor_path",
            "size",
            "sha256",
            "requirements",
        ],
        "unknown_environment_field",
    )?;
    let state: EnvironmentEvidence = decode(value, "invalid_environment_state")?;
    bounded(
        &state.project,
        MAX_SUBJECT_BYTES,
        "environment_project_too_long",
    )?;
    bounded(
        &state.project_path,
        MAX_PATH_BYTES,
        "environment_project_path_too_long",
    )?;
    bounded(
        &state.descriptor_path,
        MAX_PATH_BYTES,
        "environment_descriptor_path_too_long",
    )?;
    if state.sha256.len() != 64 || !state.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("invalid_environment_sha256"));
    }
    for (key, value) in &state.requirements {
        if !matches!(key.as_str(), "node" | "python" | "rust" | "godot") {
            return Err(invalid("invalid_environment_requirement"));
        }
        bounded(value, MAX_TEXT_BYTES, "environment_requirement_too_long")?;
    }
    Ok(state)
}

fn optional_state<T>(
    value: &Value,
    parser: fn(&Value) -> Result<T, RuntimeError>,
) -> Result<Option<T>, RuntimeError> {
    if value.is_null() {
        Ok(None)
    } else {
        parser(value).map(Some)
    }
}

fn decode<T: DeserializeOwned>(value: &Value, code: &str) -> Result<T, RuntimeError> {
    serde_json::from_value(value.clone()).map_err(|_| invalid(code))
}

fn allowed_fields(value: &Value, allowed: &[&str], code: &str) -> Result<(), RuntimeError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid("invalid_state_type"))?;
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid(code));
    }
    Ok(())
}

fn reject_forbidden_detail_keys(value: &Value) -> Result<(), RuntimeError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid("invalid_detail_value"))?;
    const FORBIDDEN: &[&str] = &[
        "password",
        "token",
        "api_key",
        "authorization",
        "cookie",
        "private_key",
        "prompt",
        "response",
        "stdout",
        "stderr",
        "transcript",
        "clipboard",
        "environment",
        "env",
        "secret",
    ];
    for key in object.keys() {
        let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
        if FORBIDDEN.contains(&normalized.as_str()) {
            return Err(invalid("forbidden_field"));
        }
    }
    Ok(())
}

fn delivery_mode(value: &str) -> Result<DeliveryMode, RuntimeError> {
    match value {
        "live_watched" => Ok(DeliveryMode::LiveWatched),
        "periodic" => Ok(DeliveryMode::Periodic),
        _ => Err(invalid("invalid_delivery_mode")),
    }
}

fn coverage_status(value: &str) -> Result<CoverageStatus, RuntimeError> {
    match value {
        "healthy" => Ok(CoverageStatus::Healthy),
        "degraded" => Ok(CoverageStatus::Degraded),
        "unavailable" => Ok(CoverageStatus::Unavailable),
        _ => Err(invalid("invalid_coverage_status")),
    }
}

fn require_protocol(actual: &str, expected: &str) -> Result<(), RuntimeError> {
    if actual != expected {
        return Err(invalid("invalid_protocol"));
    }
    Ok(())
}

fn require_schema1(schema_version: u32) -> Result<(), RuntimeError> {
    if schema_version != 1 {
        return Err(invalid("incompatible_schema"));
    }
    Ok(())
}

fn bounded(value: &str, max_bytes: usize, code: &str) -> Result<(), RuntimeError> {
    if value.is_empty() {
        return Err(invalid("empty_required_text"));
    }
    if value.len() > max_bytes {
        return Err(invalid(code));
    }
    Ok(())
}

fn rfc3339(value: &str, code: &str) -> Result<(), RuntimeError> {
    if !value.is_ascii() || value.len() < 20 {
        return Err(invalid(code));
    }
    let (date, rest) = value.split_once('T').ok_or_else(|| invalid(code))?;
    let date_bytes = date.as_bytes();
    if date_bytes.len() != 10
        || date_bytes[4] != b'-'
        || date_bytes[7] != b'-'
        || !date_bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return Err(invalid(code));
    }
    let has_utc = rest.ends_with('Z');
    let has_offset = rest.len() >= 6
        && matches!(rest.as_bytes()[rest.len() - 6], b'+' | b'-')
        && rest.as_bytes()[rest.len() - 3] == b':';
    if !has_utc && !has_offset {
        return Err(invalid(code));
    }
    let clock = if has_utc {
        &rest[..rest.len() - 1]
    } else {
        &rest[..rest.len() - 6]
    };
    let clock = clock.split('.').next().ok_or_else(|| invalid(code))?;
    let parts: Vec<&str> = clock.split(':').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|part| part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(invalid(code));
    }
    Ok(())
}

fn ndjson<'a>(
    line: &'a [u8],
    max_payload_bytes: usize,
    size_code: &str,
) -> Result<&'a [u8], RuntimeError> {
    if line.is_empty() {
        return Err(invalid("invalid_ndjson_frame"));
    }
    let payload = line.strip_suffix(b"\n").unwrap_or(line);
    if payload.len() > max_payload_bytes {
        return Err(invalid(size_code));
    }
    if payload.is_empty() || payload.contains(&b'\n') {
        return Err(invalid("invalid_ndjson_frame"));
    }
    Ok(payload)
}

fn invalid(code: &str) -> RuntimeError {
    RuntimeError::InvalidConfiguration(format!("statememory_protocol:{code}"))
}
