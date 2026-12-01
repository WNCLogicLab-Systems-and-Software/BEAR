use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Component, Path};

pub const CAPSULE_PROTOCOL_VERSION: u16 = 2;
pub const STRICT_PROFILE_ID: &str = "bear.worker.strict-offline.v1";
pub const STRICT_APPARMOR_PROFILE: &str = "bear-worker-v1";
pub const STRICT_MIN_LANDLOCK_ABI: u32 = 8;
pub const MAX_CAPSULE_FRAME_BYTES: usize = 16 * 1024;
const MAX_ARG_COUNT: usize = 128;
const MAX_ARG_BYTES: usize = 4096;
const MAX_ID_BYTES: usize = 256;
const ALLOWED_ENVIRONMENT_KEYS: &[&str] = &[
    "CARGO_TERM_COLOR",
    "LANG",
    "LC_ALL",
    "PATH",
    "RUST_BACKTRACE",
    "TERM",
];

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceIdentities {
    pub mnt: String,
    pub pid: String,
    pub net: String,
    pub ipc: String,
    pub user: String,
}

impl NamespaceIdentities {
    fn validate(&self) -> Result<(), CapsuleProtocolError> {
        for (name, value) in [
            ("mnt", &self.mnt),
            ("pid", &self.pid),
            ("net", &self.net),
            ("ipc", &self.ipc),
            ("user", &self.user),
        ] {
            let prefix = format!("{name}:[");
            if !value.starts_with(&prefix)
                || !value.ends_with(']')
                || !value[prefix.len()..value.len() - 1]
                    .bytes()
                    .all(|byte| byte.is_ascii_digit())
            {
                return Err(CapsuleProtocolError::InvalidBootstrap);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleBootstrap {
    pub schema_version: u16,
    pub profile_id: String,
    pub capsule_uid: String,
    pub spec_digest: String,
    pub expected_unit_name: String,
    pub expected_control_group: String,
    pub apparmor_profile: String,
    pub minimum_landlock_abi: u32,
    pub host_namespaces: NamespaceIdentities,
    pub workspace_root: String,
    pub worker_executable: String,
    pub worker_argv: Vec<String>,
    pub working_directory: String,
    pub environment_keys: Vec<String>,
}

impl fmt::Debug for CapsuleBootstrap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CapsuleBootstrap")
            .field("schema_version", &self.schema_version)
            .field("profile_id", &self.profile_id)
            .field("capsule_uid", &self.capsule_uid)
            .field("spec_digest", &self.spec_digest)
            .field("expected_unit_name", &self.expected_unit_name)
            .field("expected_control_group", &"[REDACTED]")
            .field("apparmor_profile", &self.apparmor_profile)
            .field("minimum_landlock_abi", &self.minimum_landlock_abi)
            .field("host_namespaces", &self.host_namespaces)
            .field("workspace_root", &self.workspace_root)
            .field("worker_executable", &self.worker_executable)
            .field("worker_argv", &"[REDACTED]")
            .field("working_directory", &self.working_directory)
            .field("environment_keys", &self.environment_keys)
            .finish()
    }
}

impl CapsuleBootstrap {
    pub fn validate(&self) -> Result<(), CapsuleProtocolError> {
        if self.schema_version != CAPSULE_PROTOCOL_VERSION
            || self.profile_id != STRICT_PROFILE_ID
            || self.apparmor_profile != STRICT_APPARMOR_PROFILE
            || self.minimum_landlock_abi != STRICT_MIN_LANDLOCK_ABI
        {
            return Err(CapsuleProtocolError::InvalidBootstrap);
        }

        validate_identifier(&self.capsule_uid)?;
        validate_digest(&self.spec_digest)?;
        self.host_namespaces.validate()?;

        let expected_unit = format!("bear-worker-{}.service", self.capsule_uid);
        if self.expected_unit_name != expected_unit
            || !self.expected_control_group.starts_with('/')
            || !self
                .expected_control_group
                .ends_with(&format!("/{expected_unit}"))
        {
            return Err(CapsuleProtocolError::InvalidBootstrap);
        }

        if self.workspace_root != "/workspace"
            || !valid_absolute_path(&self.worker_executable)
            || !valid_absolute_path(&self.working_directory)
            || !path_is_within(&self.working_directory, "/workspace")
            || !(path_is_within(&self.worker_executable, "/workspace")
                || path_is_within(&self.worker_executable, "/usr")
                || path_is_within(&self.worker_executable, "/bin"))
        {
            return Err(CapsuleProtocolError::InvalidBootstrap);
        }

        if self.worker_argv.len() > MAX_ARG_COUNT
            || self
                .worker_argv
                .iter()
                .any(|arg| arg.len() > MAX_ARG_BYTES || arg.as_bytes().contains(&0))
        {
            return Err(CapsuleProtocolError::FrameTooLarge);
        }

        let mut seen = std::collections::BTreeSet::new();
        for key in &self.environment_keys {
            if !ALLOWED_ENVIRONMENT_KEYS.contains(&key.as_str()) || !seen.insert(key) {
                return Err(CapsuleProtocolError::InvalidBootstrap);
            }
        }

        Ok(())
    }
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessBindingClaim {
    pub schema_version: u16,
    pub binding_uid: String,
    pub capsule_uid: String,
    pub requester_uid: String,
    pub requester_instance_uid: String,
    pub runtime_epoch_uid: String,
}

impl fmt::Debug for ProcessBindingClaim {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProcessBindingClaim")
            .field("schema_version", &self.schema_version)
            .field("binding_uid", &self.binding_uid)
            .field("capsule_uid", &self.capsule_uid)
            .field("requester_uid", &self.requester_uid)
            .field("requester_instance_uid", &self.requester_instance_uid)
            .field("runtime_epoch_uid", &self.runtime_epoch_uid)
            .finish()
    }
}

impl ProcessBindingClaim {
    pub fn validate(&self) -> Result<(), CapsuleProtocolError> {
        if self.schema_version != CAPSULE_PROTOCOL_VERSION {
            return Err(CapsuleProtocolError::InvalidBootstrap);
        }
        for value in [
            &self.binding_uid,
            &self.capsule_uid,
            &self.requester_uid,
            &self.requester_instance_uid,
            &self.runtime_epoch_uid,
        ] {
            validate_identifier(value)?;
        }
        Ok(())
    }
}

pub fn read_process_binding_claim_frame<R: Read>(
    reader: &mut R,
) -> Result<ProcessBindingClaim, CapsuleProtocolError> {
    let bytes = read_frame(reader)?;
    let frame: ProcessBindingClaim =
        serde_json::from_slice(&bytes).map_err(|_| CapsuleProtocolError::InvalidJson)?;
    frame.validate()?;
    Ok(frame)
}

pub fn write_process_binding_claim_frame<W: Write>(
    writer: &mut W,
    claim: &ProcessBindingClaim,
) -> Result<(), CapsuleProtocolError> {
    claim.validate()?;
    write_json_frame(writer, claim)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessStatus {
    Ready,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleReadiness {
    pub schema_version: u16,
    pub capsule_uid: String,
    pub spec_digest: String,
    pub status: ReadinessStatus,
    pub reason_code: Option<String>,
}

impl CapsuleReadiness {
    pub fn ready(bootstrap: &CapsuleBootstrap) -> Self {
        Self {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
            status: ReadinessStatus::Ready,
            reason_code: None,
        }
    }

    pub fn failed(bootstrap: &CapsuleBootstrap, reason_code: &'static str) -> Self {
        Self {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
            status: ReadinessStatus::Failed,
            reason_code: Some(reason_code.to_string()),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapsuleProtocolError {
    Io,
    FrameTooLarge,
    InvalidLength,
    InvalidJson,
    InvalidBootstrap,
}

pub const fn capsule_protocol_reason(error: CapsuleProtocolError) -> &'static str {
    match error {
        CapsuleProtocolError::Io => "capsule_protocol_io",
        CapsuleProtocolError::FrameTooLarge => "capsule_frame_too_large",
        CapsuleProtocolError::InvalidLength => "capsule_frame_invalid_length",
        CapsuleProtocolError::InvalidJson => "capsule_frame_invalid_json",
        CapsuleProtocolError::InvalidBootstrap => "capsule_bootstrap_invalid",
    }
}

pub fn read_bootstrap_frame<R: Read>(
    reader: &mut R,
) -> Result<CapsuleBootstrap, CapsuleProtocolError> {
    let bytes = read_frame(reader)?;
    let frame: CapsuleBootstrap =
        serde_json::from_slice(&bytes).map_err(|_| CapsuleProtocolError::InvalidJson)?;
    frame.validate()?;
    Ok(frame)
}

pub fn write_bootstrap_frame<W: Write>(
    writer: &mut W,
    bootstrap: &CapsuleBootstrap,
) -> Result<(), CapsuleProtocolError> {
    bootstrap.validate()?;
    write_json_frame(writer, bootstrap)
}

pub fn write_readiness_frame<W: Write>(
    writer: &mut W,
    readiness: &CapsuleReadiness,
) -> Result<(), CapsuleProtocolError> {
    write_json_frame(writer, readiness)
}

pub fn read_readiness_frame<R: Read>(
    reader: &mut R,
) -> Result<CapsuleReadiness, CapsuleProtocolError> {
    let bytes = read_frame(reader)?;
    let frame: CapsuleReadiness =
        serde_json::from_slice(&bytes).map_err(|_| CapsuleProtocolError::InvalidJson)?;
    if frame.schema_version != CAPSULE_PROTOCOL_VERSION {
        return Err(CapsuleProtocolError::InvalidBootstrap);
    }
    validate_identifier(&frame.capsule_uid)?;
    validate_digest(&frame.spec_digest)?;
    if matches!(frame.status, ReadinessStatus::Ready) && frame.reason_code.is_some() {
        return Err(CapsuleProtocolError::InvalidBootstrap);
    }
    Ok(frame)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleActivation {
    pub schema_version: u16,
    pub capsule_uid: String,
    pub spec_digest: String,
}

impl CapsuleActivation {
    pub fn for_bootstrap(bootstrap: &CapsuleBootstrap) -> Self {
        Self {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
        }
    }

    pub fn validate_for(&self, bootstrap: &CapsuleBootstrap) -> Result<(), CapsuleProtocolError> {
        if self.schema_version != CAPSULE_PROTOCOL_VERSION
            || self.capsule_uid != bootstrap.capsule_uid
            || self.spec_digest != bootstrap.spec_digest
        {
            return Err(CapsuleProtocolError::InvalidBootstrap);
        }
        validate_identifier(&self.capsule_uid)?;
        validate_digest(&self.spec_digest)
    }
}

pub fn write_activation_frame<W: Write>(
    writer: &mut W,
    activation: &CapsuleActivation,
) -> Result<(), CapsuleProtocolError> {
    validate_identifier(&activation.capsule_uid)?;
    validate_digest(&activation.spec_digest)?;
    write_json_frame(writer, activation)
}

pub fn read_activation_frame<R: Read>(
    reader: &mut R,
    bootstrap: &CapsuleBootstrap,
) -> Result<CapsuleActivation, CapsuleProtocolError> {
    let bytes = read_frame(reader)?;
    let frame: CapsuleActivation =
        serde_json::from_slice(&bytes).map_err(|_| CapsuleProtocolError::InvalidJson)?;
    frame.validate_for(bootstrap)?;
    Ok(frame)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationStatus {
    Activated,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleActivationAck {
    pub schema_version: u16,
    pub capsule_uid: String,
    pub spec_digest: String,
    pub status: ActivationStatus,
    pub reason_code: Option<String>,
}

impl CapsuleActivationAck {
    pub fn activated(bootstrap: &CapsuleBootstrap) -> Self {
        Self {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
            status: ActivationStatus::Activated,
            reason_code: None,
        }
    }

    pub fn failed(bootstrap: &CapsuleBootstrap, reason_code: &'static str) -> Self {
        Self {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
            status: ActivationStatus::Failed,
            reason_code: Some(reason_code.to_string()),
        }
    }

    fn validate(&self) -> Result<(), CapsuleProtocolError> {
        if self.schema_version != CAPSULE_PROTOCOL_VERSION {
            return Err(CapsuleProtocolError::InvalidBootstrap);
        }
        validate_identifier(&self.capsule_uid)?;
        validate_digest(&self.spec_digest)?;
        match self.status {
            ActivationStatus::Activated if self.reason_code.is_none() => Ok(()),
            ActivationStatus::Failed => {
                let reason = self
                    .reason_code
                    .as_deref()
                    .ok_or(CapsuleProtocolError::InvalidBootstrap)?;
                validate_identifier(reason)
            }
            _ => Err(CapsuleProtocolError::InvalidBootstrap),
        }
    }
}

pub fn write_activation_ack_frame<W: Write>(
    writer: &mut W,
    ack: &CapsuleActivationAck,
) -> Result<(), CapsuleProtocolError> {
    ack.validate()?;
    write_json_frame(writer, ack)
}

pub fn read_activation_ack_frame<R: Read>(
    reader: &mut R,
) -> Result<CapsuleActivationAck, CapsuleProtocolError> {
    let bytes = read_frame(reader)?;
    let ack: CapsuleActivationAck =
        serde_json::from_slice(&bytes).map_err(|_| CapsuleProtocolError::InvalidJson)?;
    ack.validate()?;
    Ok(ack)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletionStatus {
    Exited,
    Signaled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleCompletion {
    pub schema_version: u16,
    pub capsule_uid: String,
    pub spec_digest: String,
    pub status: CompletionStatus,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

impl CapsuleCompletion {
    pub fn exited(bootstrap: &CapsuleBootstrap, exit_code: i32) -> Self {
        Self {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
            status: CompletionStatus::Exited,
            exit_code: Some(exit_code),
            signal: None,
        }
    }

    pub fn signaled(bootstrap: &CapsuleBootstrap, signal: i32) -> Self {
        Self {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
            status: CompletionStatus::Signaled,
            exit_code: None,
            signal: Some(signal),
        }
    }

    pub fn validate_for(&self, bootstrap: &CapsuleBootstrap) -> Result<(), CapsuleProtocolError> {
        if self.schema_version != CAPSULE_PROTOCOL_VERSION
            || self.capsule_uid != bootstrap.capsule_uid
            || self.spec_digest != bootstrap.spec_digest
        {
            return Err(CapsuleProtocolError::InvalidBootstrap);
        }
        validate_identifier(&self.capsule_uid)?;
        validate_digest(&self.spec_digest)?;
        match self.status {
            CompletionStatus::Exited
                if self.exit_code.is_some_and(|code| code >= 0) && self.signal.is_none() =>
            {
                Ok(())
            }
            CompletionStatus::Signaled
                if self.signal.is_some_and(|signal| signal > 0) && self.exit_code.is_none() =>
            {
                Ok(())
            }
            _ => Err(CapsuleProtocolError::InvalidBootstrap),
        }
    }
}

pub fn write_completion_frame<W: Write>(
    writer: &mut W,
    completion: &CapsuleCompletion,
    bootstrap: &CapsuleBootstrap,
) -> Result<(), CapsuleProtocolError> {
    completion.validate_for(bootstrap)?;
    write_json_frame(writer, completion)
}

pub fn read_completion_frame<R: Read>(
    reader: &mut R,
) -> Result<CapsuleCompletion, CapsuleProtocolError> {
    let bytes = read_frame(reader)?;
    let completion: CapsuleCompletion =
        serde_json::from_slice(&bytes).map_err(|_| CapsuleProtocolError::InvalidJson)?;
    if completion.schema_version != CAPSULE_PROTOCOL_VERSION {
        return Err(CapsuleProtocolError::InvalidBootstrap);
    }
    validate_identifier(&completion.capsule_uid)?;
    validate_digest(&completion.spec_digest)?;
    match completion.status {
        CompletionStatus::Exited
            if completion.exit_code.is_some_and(|code| code >= 0)
                && completion.signal.is_none() =>
        {
            Ok(completion)
        }
        CompletionStatus::Signaled
            if completion.signal.is_some_and(|signal| signal > 0)
                && completion.exit_code.is_none() =>
        {
            Ok(completion)
        }
        _ => Err(CapsuleProtocolError::InvalidBootstrap),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalizationCommand {
    Finalize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleFinalization {
    pub schema_version: u16,
    pub capsule_uid: String,
    pub spec_digest: String,
    pub command: FinalizationCommand,
}

impl CapsuleFinalization {
    pub fn for_bootstrap(bootstrap: &CapsuleBootstrap) -> Self {
        Self {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
            command: FinalizationCommand::Finalize,
        }
    }

    pub fn validate_for(&self, bootstrap: &CapsuleBootstrap) -> Result<(), CapsuleProtocolError> {
        if self.schema_version != CAPSULE_PROTOCOL_VERSION
            || self.capsule_uid != bootstrap.capsule_uid
            || self.spec_digest != bootstrap.spec_digest
        {
            return Err(CapsuleProtocolError::InvalidBootstrap);
        }
        validate_identifier(&self.capsule_uid)?;
        validate_digest(&self.spec_digest)
    }
}

pub fn write_finalization_frame<W: Write>(
    writer: &mut W,
    finalization: &CapsuleFinalization,
) -> Result<(), CapsuleProtocolError> {
    validate_identifier(&finalization.capsule_uid)?;
    validate_digest(&finalization.spec_digest)?;
    write_json_frame(writer, finalization)
}

pub fn read_finalization_frame<R: Read>(
    reader: &mut R,
    bootstrap: &CapsuleBootstrap,
) -> Result<CapsuleFinalization, CapsuleProtocolError> {
    let bytes = read_frame(reader)?;
    let finalization: CapsuleFinalization =
        serde_json::from_slice(&bytes).map_err(|_| CapsuleProtocolError::InvalidJson)?;
    finalization.validate_for(bootstrap)?;
    Ok(finalization)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalizationStatus {
    Finalized,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleFinalizationAck {
    pub schema_version: u16,
    pub capsule_uid: String,
    pub spec_digest: String,
    pub status: FinalizationStatus,
}

impl CapsuleFinalizationAck {
    pub fn finalized(bootstrap: &CapsuleBootstrap) -> Self {
        Self {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
            status: FinalizationStatus::Finalized,
        }
    }

    pub fn validate_for(&self, bootstrap: &CapsuleBootstrap) -> Result<(), CapsuleProtocolError> {
        if self.schema_version != CAPSULE_PROTOCOL_VERSION
            || self.capsule_uid != bootstrap.capsule_uid
            || self.spec_digest != bootstrap.spec_digest
        {
            return Err(CapsuleProtocolError::InvalidBootstrap);
        }
        validate_identifier(&self.capsule_uid)?;
        validate_digest(&self.spec_digest)
    }
}

pub fn write_finalization_ack_frame<W: Write>(
    writer: &mut W,
    ack: &CapsuleFinalizationAck,
) -> Result<(), CapsuleProtocolError> {
    validate_identifier(&ack.capsule_uid)?;
    validate_digest(&ack.spec_digest)?;
    write_json_frame(writer, ack)
}

pub fn read_finalization_ack_frame<R: Read>(
    reader: &mut R,
) -> Result<CapsuleFinalizationAck, CapsuleProtocolError> {
    let bytes = read_frame(reader)?;
    let ack: CapsuleFinalizationAck =
        serde_json::from_slice(&bytes).map_err(|_| CapsuleProtocolError::InvalidJson)?;
    if ack.schema_version != CAPSULE_PROTOCOL_VERSION {
        return Err(CapsuleProtocolError::InvalidBootstrap);
    }
    validate_identifier(&ack.capsule_uid)?;
    validate_digest(&ack.spec_digest)?;
    Ok(ack)
}

fn write_json_frame<W: Write, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), CapsuleProtocolError> {
    let bytes = serde_json::to_vec(value).map_err(|_| CapsuleProtocolError::InvalidJson)?;
    if bytes.is_empty() || bytes.len() > MAX_CAPSULE_FRAME_BYTES {
        return Err(CapsuleProtocolError::FrameTooLarge);
    }
    let length = u32::try_from(bytes.len()).map_err(|_| CapsuleProtocolError::FrameTooLarge)?;
    writer
        .write_all(&length.to_be_bytes())
        .map_err(|_| CapsuleProtocolError::Io)?;
    writer
        .write_all(&bytes)
        .map_err(|_| CapsuleProtocolError::Io)?;
    writer.flush().map_err(|_| CapsuleProtocolError::Io)
}

fn read_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, CapsuleProtocolError> {
    let mut length = [0_u8; 4];
    reader
        .read_exact(&mut length)
        .map_err(|_| CapsuleProtocolError::Io)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 {
        return Err(CapsuleProtocolError::InvalidLength);
    }
    if length > MAX_CAPSULE_FRAME_BYTES {
        return Err(CapsuleProtocolError::FrameTooLarge);
    }

    let mut bytes = vec![0_u8; length];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| CapsuleProtocolError::Io)?;
    Ok(bytes)
}

fn validate_identifier(value: &str) -> Result<(), CapsuleProtocolError> {
    if value.is_empty()
        || value.len() > MAX_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(CapsuleProtocolError::InvalidBootstrap);
    }
    Ok(())
}

fn validate_digest(value: &str) -> Result<(), CapsuleProtocolError> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CapsuleProtocolError::InvalidBootstrap);
    }
    Ok(())
}

fn valid_absolute_path(value: &str) -> bool {
    let path = Path::new(value);
    path.is_absolute()
        && path.to_str().is_some()
        && !path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
}

fn path_is_within(value: &str, root: &str) -> bool {
    let path = Path::new(value);
    let root = Path::new(root);
    path == root || path.starts_with(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bootstrap() -> CapsuleBootstrap {
        CapsuleBootstrap {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            profile_id: STRICT_PROFILE_ID.to_string(),
            capsule_uid: "capsule-task6".to_string(),
            spec_digest:
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            expected_unit_name: "bear-worker-capsule-task6.service".to_string(),
            expected_control_group:
                "/user.slice/user-1000.slice/user@1000.service/app.slice/bear-worker-capsule-task6.service"
                    .to_string(),
            apparmor_profile: STRICT_APPARMOR_PROFILE.to_string(),
            minimum_landlock_abi: STRICT_MIN_LANDLOCK_ABI,
            host_namespaces: NamespaceIdentities {
                mnt: "mnt:[4026531841]".to_string(),
                pid: "pid:[4026531842]".to_string(),
                net: "net:[4026531843]".to_string(),
                ipc: "ipc:[4026531844]".to_string(),
                user: "user:[4026531845]".to_string(),
            },
            workspace_root: "/workspace".to_string(),
            worker_executable: "/workspace/bin/fixture".to_string(),
            worker_argv: vec!["--mode".to_string(), "allowed-read".to_string()],
            working_directory: "/workspace".to_string(),
            environment_keys: vec!["PATH".to_string(), "LANG".to_string()],
        }
    }

    #[test]
    fn capsule_protocol_round_trips_bounded_bootstrap_and_readiness() {
        let bootstrap = bootstrap();
        let mut encoded = Vec::new();
        write_bootstrap_frame(&mut encoded, &bootstrap).unwrap();
        assert!(encoded.len() <= MAX_CAPSULE_FRAME_BYTES + 4);

        let decoded = read_bootstrap_frame(&mut encoded.as_slice()).unwrap();
        assert_eq!(decoded, bootstrap);

        let readiness = CapsuleReadiness::ready(&bootstrap);
        let mut encoded = Vec::new();
        write_readiness_frame(&mut encoded, &readiness).unwrap();
        assert_eq!(
            read_readiness_frame(&mut encoded.as_slice()).unwrap(),
            readiness
        );

        let activation = CapsuleActivation::for_bootstrap(&bootstrap);
        let mut encoded = Vec::new();
        write_activation_frame(&mut encoded, &activation).unwrap();
        assert_eq!(
            read_activation_frame(&mut encoded.as_slice(), &bootstrap).unwrap(),
            activation
        );

        let activation_ack = CapsuleActivationAck::activated(&bootstrap);
        let mut encoded = Vec::new();
        write_activation_ack_frame(&mut encoded, &activation_ack).unwrap();
        assert_eq!(
            read_activation_ack_frame(&mut encoded.as_slice()).unwrap(),
            activation_ack
        );

        let failed_ack = CapsuleActivationAck::failed(&bootstrap, "capsule_worker_launch_failed");
        let mut encoded = Vec::new();
        write_activation_ack_frame(&mut encoded, &failed_ack).unwrap();
        assert_eq!(
            read_activation_ack_frame(&mut encoded.as_slice()).unwrap(),
            failed_ack
        );

        let completion = CapsuleCompletion::exited(&bootstrap, 0);
        let mut encoded = Vec::new();
        write_completion_frame(&mut encoded, &completion, &bootstrap).unwrap();
        let decoded = read_completion_frame(&mut encoded.as_slice()).unwrap();
        decoded.validate_for(&bootstrap).unwrap();
        assert_eq!(decoded, completion);

        let finalization = CapsuleFinalization::for_bootstrap(&bootstrap);
        let mut encoded = Vec::new();
        write_finalization_frame(&mut encoded, &finalization).unwrap();
        assert_eq!(
            read_finalization_frame(&mut encoded.as_slice(), &bootstrap).unwrap(),
            finalization
        );

        let finalized = CapsuleFinalizationAck::finalized(&bootstrap);
        let mut encoded = Vec::new();
        write_finalization_ack_frame(&mut encoded, &finalized).unwrap();
        let decoded = read_finalization_ack_frame(&mut encoded.as_slice()).unwrap();
        decoded.validate_for(&bootstrap).unwrap();
        assert_eq!(decoded, finalized);
    }

    #[test]
    fn capsule_protocol_rejects_oversized_and_zero_length_frames() {
        let oversized = (MAX_CAPSULE_FRAME_BYTES as u32 + 1).to_be_bytes().to_vec();
        assert_eq!(
            read_bootstrap_frame(&mut oversized.as_slice()).unwrap_err(),
            CapsuleProtocolError::FrameTooLarge
        );

        let zero = 0_u32.to_be_bytes().to_vec();
        assert_eq!(
            read_bootstrap_frame(&mut zero.as_slice()).unwrap_err(),
            CapsuleProtocolError::InvalidLength
        );
    }

    #[test]
    fn capsule_protocol_rejects_duplicate_and_unknown_fields() {
        let original = serde_json::to_value(bootstrap()).unwrap();
        let object = original.as_object().unwrap();
        let capsule = serde_json::to_string(object.get("capsule_uid").unwrap()).unwrap();
        let mut raw = serde_json::to_string(&original).unwrap();
        raw.pop();
        raw.push_str(&format!(",\"capsule_uid\":{capsule}}}"));

        let mut framed = Vec::new();
        framed.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        framed.extend_from_slice(raw.as_bytes());
        assert_eq!(
            read_bootstrap_frame(&mut framed.as_slice()).unwrap_err(),
            CapsuleProtocolError::InvalidJson
        );

        let mut value = serde_json::to_value(bootstrap()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unreviewed".to_string(), serde_json::json!(true));
        let raw = serde_json::to_vec(&value).unwrap();
        let mut framed = Vec::new();
        framed.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        framed.extend_from_slice(&raw);
        assert_eq!(
            read_bootstrap_frame(&mut framed.as_slice()).unwrap_err(),
            CapsuleProtocolError::InvalidJson
        );
    }

    #[test]
    fn capsule_protocol_rejects_invalid_ids_paths_profiles_and_environment() {
        let mut cases = Vec::new();

        let mut candidate = bootstrap();
        candidate.schema_version = CAPSULE_PROTOCOL_VERSION.saturating_add(1);
        cases.push(candidate);

        let mut candidate = bootstrap();
        candidate.profile_id = "connected".to_string();
        cases.push(candidate);

        let mut candidate = bootstrap();
        candidate.capsule_uid = "../escape".to_string();
        cases.push(candidate);

        let mut candidate = bootstrap();
        candidate.working_directory = "/workspace/../home".to_string();
        cases.push(candidate);

        let mut candidate = bootstrap();
        candidate.environment_keys.push("SSH_AUTH_SOCK".to_string());
        cases.push(candidate);

        for candidate in cases {
            assert_eq!(
                candidate.validate().unwrap_err(),
                CapsuleProtocolError::InvalidBootstrap
            );
        }
    }

    #[test]
    fn process_binding_protocol_round_trips_logical_ids_without_process_identity() {
        let claim = ProcessBindingClaim {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            binding_uid: "binding-1".to_string(),
            capsule_uid: "capsule-1".to_string(),
            requester_uid: "bear-requester-1".to_string(),
            requester_instance_uid: "bear-instance-1-1".to_string(),
            runtime_epoch_uid: "runtime-1".to_string(),
        };
        let mut encoded = Vec::new();
        write_process_binding_claim_frame(&mut encoded, &claim).unwrap();
        let decoded = read_process_binding_claim_frame(&mut encoded.as_slice()).unwrap();
        assert_eq!(decoded, claim);

        let rendered = String::from_utf8(serde_json::to_vec(&claim).unwrap()).unwrap();
        assert!(!rendered.contains("\"pid\""));
        assert!(!rendered.contains("cgroup"));
    }

    #[test]
    fn process_binding_protocol_rejects_worker_supplied_pid_or_cgroup_fields() {
        let raw = br#"{
            "schema_version":1,
            "binding_uid":"binding-1",
            "capsule_uid":"capsule-1",
            "requester_uid":"bear-requester-1",
            "requester_instance_uid":"bear-instance-1-1",
            "runtime_epoch_uid":"runtime-1",
            "pid":4242
        }"#;
        let mut framed = Vec::new();
        framed.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        framed.extend_from_slice(raw);
        assert_eq!(
            read_process_binding_claim_frame(&mut framed.as_slice()).unwrap_err(),
            CapsuleProtocolError::InvalidJson
        );

        let raw = br#"{
            "schema_version":1,
            "binding_uid":"binding-1",
            "capsule_uid":"capsule-1",
            "requester_uid":"bear-requester-1",
            "requester_instance_uid":"bear-instance-1-1",
            "runtime_epoch_uid":"runtime-1",
            "cgroup":"/forged"
        }"#;
        let mut framed = Vec::new();
        framed.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        framed.extend_from_slice(raw);
        assert_eq!(
            read_process_binding_claim_frame(&mut framed.as_slice()).unwrap_err(),
            CapsuleProtocolError::InvalidJson
        );
    }

    #[test]
    fn lifecycle_protocol_rejects_wrong_frame_type_and_replayed_bootstrap() {
        let bootstrap = bootstrap();

        let readiness = CapsuleReadiness::ready(&bootstrap);
        let mut encoded_readiness = Vec::new();
        write_readiness_frame(&mut encoded_readiness, &readiness).unwrap();
        assert_eq!(
            read_activation_frame(&mut encoded_readiness.as_slice(), &bootstrap).unwrap_err(),
            CapsuleProtocolError::InvalidJson
        );

        let mut encoded_bootstrap = Vec::new();
        write_bootstrap_frame(&mut encoded_bootstrap, &bootstrap).unwrap();
        assert_eq!(
            read_activation_frame(&mut encoded_bootstrap.as_slice(), &bootstrap).unwrap_err(),
            CapsuleProtocolError::InvalidJson
        );
    }

    #[test]
    fn activation_replay_with_wrong_capsule_or_digest_fails_closed() {
        let bootstrap = bootstrap();

        let mut wrong_capsule = CapsuleActivation::for_bootstrap(&bootstrap);
        wrong_capsule.capsule_uid = "other-capsule".to_string();
        let mut encoded = Vec::new();
        write_activation_frame(&mut encoded, &wrong_capsule).unwrap();
        assert_eq!(
            read_activation_frame(&mut encoded.as_slice(), &bootstrap).unwrap_err(),
            CapsuleProtocolError::InvalidBootstrap
        );

        let mut wrong_digest = CapsuleActivation::for_bootstrap(&bootstrap);
        wrong_digest.spec_digest =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
        let mut encoded = Vec::new();
        write_activation_frame(&mut encoded, &wrong_digest).unwrap();
        assert_eq!(
            read_activation_frame(&mut encoded.as_slice(), &bootstrap).unwrap_err(),
            CapsuleProtocolError::InvalidBootstrap
        );
    }

    #[test]
    fn completion_and_finalization_are_bound_to_exact_capsule_and_digest() {
        let bootstrap = bootstrap();

        let mut completion = CapsuleCompletion::exited(&bootstrap, 0);
        completion.capsule_uid = "other-capsule".to_string();
        assert_eq!(
            completion.validate_for(&bootstrap).unwrap_err(),
            CapsuleProtocolError::InvalidBootstrap
        );

        let invalid = CapsuleCompletion {
            schema_version: CAPSULE_PROTOCOL_VERSION,
            capsule_uid: bootstrap.capsule_uid.clone(),
            spec_digest: bootstrap.spec_digest.clone(),
            status: CompletionStatus::Exited,
            exit_code: None,
            signal: Some(9),
        };
        let mut encoded = Vec::new();
        let raw = serde_json::to_vec(&invalid).unwrap();
        encoded.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        encoded.extend_from_slice(&raw);
        assert_eq!(
            read_completion_frame(&mut encoded.as_slice()).unwrap_err(),
            CapsuleProtocolError::InvalidBootstrap
        );

        let mut finalization = CapsuleFinalization::for_bootstrap(&bootstrap);
        finalization.spec_digest =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
        let mut encoded = Vec::new();
        write_finalization_frame(&mut encoded, &finalization).unwrap();
        assert_eq!(
            read_finalization_frame(&mut encoded.as_slice(), &bootstrap).unwrap_err(),
            CapsuleProtocolError::InvalidBootstrap
        );
    }

    #[test]
    fn capsule_protocol_debug_redacts_worker_arguments_and_control_group() {
        let mut bootstrap = bootstrap();
        bootstrap
            .worker_argv
            .push("super-secret-test-value".to_string());
        let rendered = format!("{bootstrap:?}");
        assert!(!rendered.contains("super-secret-test-value"));
        assert!(!rendered.contains("/user.slice/"));
        assert!(rendered.contains("[REDACTED]"));
    }
}
