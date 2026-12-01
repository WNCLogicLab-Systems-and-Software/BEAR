use std::collections::{BTreeMap, BTreeSet};

use super::RuntimeError;
use super::steam_vdf::{VdfValue, parse_vdf};

const STATE_UNINSTALLED: u32 = 1 << 0;
const STATE_UPDATE_REQUIRED: u32 = 1 << 1;
const STATE_FULLY_INSTALLED: u32 = 1 << 2;
const STATE_ENCRYPTED: u32 = 1 << 3;
const STATE_LOCKED: u32 = 1 << 4;
const STATE_FILES_MISSING: u32 = 1 << 5;
const STATE_FILES_CORRUPT: u32 = 1 << 7;
const STATE_UPDATE_RUNNING: u32 = 1 << 8;
const STATE_UPDATE_PAUSED: u32 = 1 << 9;
const STATE_UPDATE_STARTED: u32 = 1 << 10;
const STATE_UNINSTALLING: u32 = 1 << 11;
const STATE_BACKUP_RUNNING: u32 = 1 << 12;
const STATE_RECONFIGURING: u32 = 1 << 13;
const STATE_VALIDATING: u32 = 1 << 14;
const STATE_ADDING_FILES: u32 = 1 << 15;
const STATE_PREALLOCATING: u32 = 1 << 16;
const STATE_DOWNLOADING: u32 = 1 << 17;
const STATE_STAGING: u32 = 1 << 18;
const STATE_COMMITTING: u32 = 1 << 19;
const STATE_UPDATE_STOPPING: u32 = 1 << 20;
const KNOWN_STATE_MASK: u32 = (1 << 21) - 1;
const MAX_GAME_NAME_BYTES: usize = 512;
const MAX_INSTALL_DIR_BYTES: usize = 512;

const UNAVAILABLE_MASK: u32 =
    STATE_UNINSTALLED | STATE_ENCRYPTED | STATE_LOCKED | STATE_UNINSTALLING;
const PARTIAL_MASK: u32 = STATE_FILES_MISSING
    | STATE_FILES_CORRUPT
    | STATE_UPDATE_RUNNING
    | STATE_UPDATE_PAUSED
    | STATE_UPDATE_STARTED
    | STATE_BACKUP_RUNNING
    | STATE_RECONFIGURING
    | STATE_VALIDATING
    | STATE_ADDING_FILES
    | STATE_PREALLOCATING
    | STATE_DOWNLOADING
    | STATE_STAGING
    | STATE_COMMITTING
    | STATE_UPDATE_STOPPING;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteamGameInstallState {
    Installed,
    Partial,
    Unavailable,
    UnknownMalformed,
}

impl SteamGameInstallState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
            Self::UnknownMalformed => "unknown/malformed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamGameRecord {
    app_id: u32,
    name: String,
    install_dir: String,
    state_flags: Option<u32>,
    state: SteamGameInstallState,
    update_required: bool,
    launchable: bool,
}

impl SteamGameRecord {
    pub const fn app_id(&self) -> u32 {
        self.app_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn state(&self) -> SteamGameInstallState {
        self.state
    }

    pub const fn update_required(&self) -> bool {
        self.update_required
    }

    pub const fn state_flags(&self) -> Option<u32> {
        self.state_flags
    }

    pub(crate) fn install_dir(&self) -> &str {
        &self.install_dir
    }

    pub fn to_launchable(&self) -> Option<LaunchableSteamGame> {
        self.launchable.then(|| LaunchableSteamGame {
            app_id: self.app_id,
            name: self.name.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchableSteamGame {
    app_id: u32,
    name: String,
}

impl LaunchableSteamGame {
    pub const fn app_id(&self) -> u32 {
        self.app_id
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteamInventoryCompleteness {
    Complete,
    Incomplete,
}

impl SteamInventoryCompleteness {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GameSummary {
    pub app_id: u32,
    pub name: String,
    pub state: SteamGameInstallState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GameLookupResult {
    Found(SteamGameRecord),
    NotInstalled,
    Ambiguous(Vec<GameSummary>),
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamInventory {
    completeness: SteamInventoryCompleteness,
    records: Vec<SteamGameRecord>,
}

impl SteamInventory {
    pub fn new(
        completeness: SteamInventoryCompleteness,
        mut records: Vec<SteamGameRecord>,
    ) -> Self {
        records.sort_by(|left, right| {
            left.name
                .to_ascii_lowercase()
                .cmp(&right.name.to_ascii_lowercase())
                .then_with(|| left.app_id.cmp(&right.app_id))
        });

        let mut app_ids = BTreeSet::new();
        let duplicate_app_id = records.iter().any(|record| !app_ids.insert(record.app_id));
        let completeness = if duplicate_app_id {
            SteamInventoryCompleteness::Incomplete
        } else {
            completeness
        };

        Self {
            completeness,
            records,
        }
    }

    pub const fn completeness(&self) -> SteamInventoryCompleteness {
        self.completeness
    }

    pub fn records(&self) -> &[SteamGameRecord] {
        &self.records
    }

    pub fn lookup_game(&self, query: &str) -> GameLookupResult {
        if self.completeness != SteamInventoryCompleteness::Complete {
            return GameLookupResult::Incomplete;
        }

        let query = normalize_game_name(query);
        if query.is_empty() {
            return GameLookupResult::NotInstalled;
        }

        let exact = self
            .records
            .iter()
            .filter(|record| normalize_game_name(record.name()) == query)
            .cloned()
            .collect::<Vec<_>>();
        if let Some(result) = classify_matches(exact) {
            return result;
        }

        let query_tokens = query.split_whitespace().collect::<Vec<_>>();
        let matches = self
            .records
            .iter()
            .filter(|record| {
                let normalized = normalize_game_name(record.name());
                let record_tokens = normalized.split_whitespace().collect::<BTreeSet<_>>();
                query_tokens
                    .iter()
                    .all(|token| record_tokens.contains(token))
            })
            .cloned()
            .collect::<Vec<_>>();

        classify_matches(matches).unwrap_or(GameLookupResult::NotInstalled)
    }

    pub fn resolve_launchable_game(&self, query: &str) -> Option<LaunchableSteamGame> {
        match self.lookup_game(query) {
            GameLookupResult::Found(record) => record.to_launchable(),
            GameLookupResult::NotInstalled
            | GameLookupResult::Ambiguous(_)
            | GameLookupResult::Incomplete => None,
        }
    }
}

pub fn parse_steam_app_manifest(
    bytes: &[u8],
    expected_app_id: u32,
    install_dir_exists: bool,
) -> Result<SteamGameRecord, RuntimeError> {
    let root = parse_vdf(bytes)?;
    let app_state = object_ci(
        root.as_object().ok_or_else(|| invalid("missing_root"))?,
        "AppState",
    )?
    .as_object()
    .ok_or_else(|| invalid("appstate_not_object"))?;

    let app_id = text_ci(app_state, "appid")?
        .parse::<u32>()
        .map_err(|_| invalid("invalid_appid"))?;
    if app_id == 0 {
        return Err(invalid("invalid_appid"));
    }
    if app_id != expected_app_id {
        return Err(invalid("appid_mismatch"));
    }

    let name = bounded_text(
        text_ci(app_state, "name")?,
        MAX_GAME_NAME_BYTES,
        "invalid_name",
    )?;
    let install_dir = bounded_text(
        text_ci(app_state, "installdir")?,
        MAX_INSTALL_DIR_BYTES,
        "invalid_install_dir",
    )?;
    if install_dir.contains('/')
        || install_dir.contains('\\')
        || install_dir.contains("..")
        || install_dir.contains(':')
    {
        return Err(invalid("invalid_install_dir"));
    }

    let state_flags =
        optional_text_ci(app_state, "StateFlags").and_then(|value| value.parse::<u32>().ok());
    let (state, update_required, launchable) = classify_state(state_flags, install_dir_exists);

    Ok(SteamGameRecord {
        app_id,
        name,
        install_dir,
        state_flags,
        state,
        update_required,
        launchable,
    })
}

fn classify_state(
    state_flags: Option<u32>,
    install_dir_exists: bool,
) -> (SteamGameInstallState, bool, bool) {
    let Some(flags) = state_flags else {
        return (SteamGameInstallState::UnknownMalformed, false, false);
    };
    let update_required = flags & STATE_UPDATE_REQUIRED != 0;
    if flags == 0 || flags & !KNOWN_STATE_MASK != 0 {
        return (
            SteamGameInstallState::UnknownMalformed,
            update_required,
            false,
        );
    }
    if flags & UNAVAILABLE_MASK != 0 {
        return (SteamGameInstallState::Unavailable, update_required, false);
    }
    if flags & PARTIAL_MASK != 0 {
        return (SteamGameInstallState::Partial, update_required, false);
    }
    if flags & STATE_FULLY_INSTALLED != 0 {
        if install_dir_exists {
            return (SteamGameInstallState::Installed, update_required, true);
        }
        return (SteamGameInstallState::Partial, update_required, false);
    }
    (SteamGameInstallState::Partial, update_required, false)
}

fn classify_matches(matches: Vec<SteamGameRecord>) -> Option<GameLookupResult> {
    match matches.as_slice() {
        [] => None,
        [one] => Some(GameLookupResult::Found(one.clone())),
        many => Some(GameLookupResult::Ambiguous(
            many.iter()
                .map(|record| GameSummary {
                    app_id: record.app_id,
                    name: record.name.clone(),
                    state: record.state,
                })
                .collect(),
        )),
    }
}

fn normalize_game_name(value: &str) -> String {
    value
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn object_ci<'a>(
    object: &'a BTreeMap<String, VdfValue>,
    key: &str,
) -> Result<&'a VdfValue, RuntimeError> {
    object
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
        .ok_or_else(|| invalid("missing_appstate"))
}

fn text_ci<'a>(object: &'a BTreeMap<String, VdfValue>, key: &str) -> Result<&'a str, RuntimeError> {
    optional_text_ci(object, key).ok_or_else(|| invalid("missing_required_field"))
}

fn optional_text_ci<'a>(object: &'a BTreeMap<String, VdfValue>, key: &str) -> Option<&'a str> {
    object
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(key))
        .and_then(|(_, value)| value.as_str())
}

fn bounded_text(value: &str, max_bytes: usize, code: &str) -> Result<String, RuntimeError> {
    let value = value.trim();
    if value.is_empty() || value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(invalid(code));
    }
    Ok(value.to_string())
}

fn invalid(code: &str) -> RuntimeError {
    RuntimeError::InvalidConfiguration(format!("steam_manifest:{code}"))
}
