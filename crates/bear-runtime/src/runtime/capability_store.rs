use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::runtime::error::RuntimeError;
use crate::runtime::hardware_capability::{
    CAPABILITY_RULESET_VERSION, HARDWARE_CAPABILITY_SCHEMA_VERSION, HardwareCapabilityProfile,
};
use crate::runtime::profile_automation::ProfileAutomationSettings;
use crate::runtime::resource_budget::ApprovedResourceBudget;

pub const MAX_CAPABILITY_RECORD_BYTES: usize = 1_048_576;
pub const REQUESTER_POLICY_STORE_SCHEMA_VERSION: u32 = 1;

pub trait CapabilityProfileStore: Send + Sync {
    fn load(&self) -> Result<Option<HardwareCapabilityProfile>, RuntimeError>;
    fn save(&self, value: &HardwareCapabilityProfile) -> Result<(), RuntimeError>;
}

pub trait ApprovedBudgetStore: Send + Sync {
    fn load(&self) -> Result<Option<ApprovedResourceBudget>, RuntimeError>;
    fn save(&self, value: &ApprovedResourceBudget) -> Result<(), RuntimeError>;
}

pub trait AutomationSettingsStore: Send + Sync {
    fn load(&self) -> Result<Option<ProfileAutomationSettings>, RuntimeError>;
    fn save(&self, value: &ProfileAutomationSettings) -> Result<(), RuntimeError>;
}

pub trait RequesterPolicyStore: Send + Sync {
    fn load(&self) -> Result<Option<DurableRequesterPolicyState>, RuntimeError>;
    fn save(&self, value: &DurableRequesterPolicyState) -> Result<(), RuntimeError>;
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DurableRequesterPolicyState {
    pub schema_version: u32,
    pub services: Vec<DurableServiceRequesterPolicy>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DurableServiceRequesterPolicy {
    pub requester_uid: String,
    pub display_name: String,
    pub permissions: Vec<String>,
    pub max_risk: String,
    pub auto_authorize_low_risk: bool,
    pub can_create_children: bool,
    pub policy_version: u64,
}

pub struct FileCapabilityProfileStore {
    inner: FileJsonStore<HardwareCapabilityProfile>,
}

pub struct FileApprovedBudgetStore {
    inner: FileJsonStore<ApprovedResourceBudget>,
}

pub struct FileAutomationSettingsStore {
    inner: FileJsonStore<ProfileAutomationSettings>,
}

pub struct FileRequesterPolicyStore {
    inner: FileJsonStore<DurableRequesterPolicyState>,
}

impl FileCapabilityProfileStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            inner: FileJsonStore::new(path),
        }
    }

    pub fn from_state_directory(directory: impl AsRef<Path>) -> Self {
        Self::new(directory.as_ref().join("capability_profile.json"))
    }
}

impl FileApprovedBudgetStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            inner: FileJsonStore::new(path),
        }
    }

    pub fn from_state_directory(directory: impl AsRef<Path>) -> Self {
        Self::new(directory.as_ref().join("approved_resource_budget.json"))
    }
}

impl FileAutomationSettingsStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            inner: FileJsonStore::new(path),
        }
    }

    pub fn from_state_directory(directory: impl AsRef<Path>) -> Self {
        Self::new(directory.as_ref().join("profile_automation_settings.json"))
    }
}

impl FileRequesterPolicyStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            inner: FileJsonStore::new(path),
        }
    }

    pub fn from_state_directory(directory: impl AsRef<Path>) -> Self {
        Self::new(directory.as_ref().join("requester_policy_store.json"))
    }
}

impl CapabilityProfileStore for FileCapabilityProfileStore {
    fn load(&self) -> Result<Option<HardwareCapabilityProfile>, RuntimeError> {
        self.inner.load(validate_capability_profile)
    }

    fn save(&self, value: &HardwareCapabilityProfile) -> Result<(), RuntimeError> {
        validate_capability_profile(value)?;
        self.inner.save(value)
    }
}

impl ApprovedBudgetStore for FileApprovedBudgetStore {
    fn load(&self) -> Result<Option<ApprovedResourceBudget>, RuntimeError> {
        self.inner.load(ApprovedResourceBudget::validate)
    }

    fn save(&self, value: &ApprovedResourceBudget) -> Result<(), RuntimeError> {
        value.validate()?;
        self.inner.save(value)
    }
}

impl AutomationSettingsStore for FileAutomationSettingsStore {
    fn load(&self) -> Result<Option<ProfileAutomationSettings>, RuntimeError> {
        self.inner.load(ProfileAutomationSettings::validate)
    }

    fn save(&self, value: &ProfileAutomationSettings) -> Result<(), RuntimeError> {
        value.validate()?;
        self.inner.save(value)
    }
}

impl RequesterPolicyStore for FileRequesterPolicyStore {
    fn load(&self) -> Result<Option<DurableRequesterPolicyState>, RuntimeError> {
        self.inner.load(validate_requester_policy_state)
    }

    fn save(&self, value: &DurableRequesterPolicyState) -> Result<(), RuntimeError> {
        validate_requester_policy_state(value)?;
        self.inner.save(value)
    }
}

struct FileJsonStore<T> {
    path: PathBuf,
    marker: PhantomData<T>,
}

impl<T> FileJsonStore<T> {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            marker: PhantomData,
        }
    }
}

impl<T> FileJsonStore<T>
where
    T: Serialize + DeserializeOwned,
{
    fn load(
        &self,
        validate: impl FnOnce(&T) -> Result<(), RuntimeError>,
    ) -> Result<Option<T>, RuntimeError> {
        load_json(
            &self.path,
            MAX_CAPABILITY_RECORD_BYTES,
            "capability record",
            validate,
        )
    }

    fn save(&self, value: &T) -> Result<(), RuntimeError> {
        save_json(
            &self.path,
            MAX_CAPABILITY_RECORD_BYTES,
            "capability record",
            value,
        )
    }
}

pub(crate) fn load_json<T: DeserializeOwned>(
    path: &Path,
    max_bytes: usize,
    label: &str,
    validate: impl FnOnce(&T) -> Result<(), RuntimeError>,
) -> Result<Option<T>, RuntimeError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(error)),
    };
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file() {
        return Err(RuntimeError::IOError(format!(
            "{label} is not a regular file"
        )));
    }
    if metadata.len() > max_bytes as u64 {
        return Err(limit_error(label, max_bytes));
    }

    let mut bytes = Vec::with_capacity((metadata.len() as usize).min(64 * 1024));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() > max_bytes {
        return Err(limit_error(label, max_bytes));
    }

    let json = String::from_utf8(bytes)
        .map_err(|error| RuntimeError::IOError(format!("{label} is not valid UTF-8: {error}")))?;
    let value: T = serde_json::from_str(&json)
        .map_err(|error| RuntimeError::IOError(format!("invalid {label}: {error}")))?;
    validate(&value)?;
    Ok(Some(value))
}

pub(crate) fn save_json<T: Serialize>(
    path: &Path,
    max_bytes: usize,
    label: &str,
    value: &T,
) -> Result<(), RuntimeError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(io_error)?;
    if bytes.len() > max_bytes {
        return Err(limit_error(label, max_bytes));
    }

    let parent = path.parent().ok_or_else(|| {
        RuntimeError::InvalidConfiguration(format!("{label} path has no parent directory"))
    })?;
    fs::create_dir_all(parent).map_err(io_error)?;

    let mut nonce = [0_u8; 8];
    getrandom::fill(&mut nonce).map_err(io_error)?;
    let temporary = parent.join(format!(
        ".validated-record-{}-{:016x}.tmp",
        std::process::id(),
        u64::from_le_bytes(nonce)
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temporary).map_err(io_error)?;

    let result = (|| -> Result<(), RuntimeError> {
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(io_error)?;
        file.write_all(&bytes).map_err(io_error)?;
        file.sync_all().map_err(io_error)?;
        drop(file);
        fs::rename(&temporary, path).map_err(io_error)?;
        File::open(parent)
            .map_err(io_error)?
            .sync_all()
            .map_err(io_error)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn validate_capability_profile(value: &HardwareCapabilityProfile) -> Result<(), RuntimeError> {
    if value.schema_version != HARDWARE_CAPABILITY_SCHEMA_VERSION {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "unsupported hardware capability schema {}",
            value.schema_version
        )));
    }
    for resource in [
        &value.cpu,
        &value.memory,
        &value.gpu,
        &value.storage,
        &value.network,
    ] {
        if resource.ruleset_version != CAPABILITY_RULESET_VERSION {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "unsupported hardware capability ruleset {}",
                resource.ruleset_version
            )));
        }
    }
    Ok(())
}

fn validate_requester_policy_state(
    value: &DurableRequesterPolicyState,
) -> Result<(), RuntimeError> {
    if value.schema_version != REQUESTER_POLICY_STORE_SCHEMA_VERSION {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "unsupported requester policy schema {}",
            value.schema_version
        )));
    }

    for service in &value.services {
        if service.policy_version == 0 {
            return Err(RuntimeError::InvalidConfiguration(
                "requester policy version must be nonzero".to_string(),
            ));
        }
    }

    Ok(())
}

fn limit_error(label: &str, max_bytes: usize) -> RuntimeError {
    let limit = if label.ends_with("cache") {
        "cache limit"
    } else {
        "limit"
    };
    RuntimeError::IOError(format!("{label} exceeds the {max_bytes}-byte {limit}"))
}

fn io_error(error: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::IOError(error.to_string())
}
