use serde::{Deserialize, Serialize};

use crate::runtime::error::RuntimeError;
use crate::runtime::operating_profile::OperatingProfile;

const MAX_IDENTITY_BYTES: usize = 96;
const MAX_RECOMMENDATION_TEXT_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationCategory {
    Game,
    Development,
    Research,
    Media,
    General,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationIdentity {
    pub stable_label: String,
    pub package_identity: Option<String>,
    pub category: ApplicationCategory,
}

impl ApplicationIdentity {
    pub fn from_source(source: &str, package_identity: Option<&str>) -> Self {
        let source_label = normalize_identity(source);
        let package_label = package_identity
            .map(normalize_identity)
            .filter(|value| value != "unknown");
        let stable_label = package_label.clone().unwrap_or(source_label);
        let category = category_for_label(&stable_label);

        Self {
            stable_label,
            package_identity: package_label,
            category,
        }
    }

    pub fn unknown() -> Self {
        Self {
            stable_label: "unknown".to_string(),
            package_identity: None,
            category: ApplicationCategory::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerState {
    ExternalPower,
    Battery { percent: Option<u8> },
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureLevel {
    Normal,
    Elevated,
    High,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PressureSnapshot {
    pub cpu: PressureLevel,
    pub memory: PressureLevel,
    pub gpu: PressureLevel,
}

impl Default for PressureSnapshot {
    fn default() -> Self {
        Self {
            cpu: PressureLevel::Unavailable,
            memory: PressureLevel::Unavailable,
            gpu: PressureLevel::Unavailable,
        }
    }
}

impl PressureSnapshot {
    pub fn has_high_pressure(&self) -> bool {
        [self.cpu, self.memory, self.gpu]
            .into_iter()
            .any(|level| level == PressureLevel::High)
    }

    pub fn labels(&self) -> Vec<String> {
        [
            ("cpu", self.cpu),
            ("memory", self.memory),
            ("gpu", self.gpu),
        ]
        .into_iter()
        .map(|(label, level)| format!("{label}:{}", pressure_label(level)))
        .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendationSignals {
    pub application: ApplicationIdentity,
    pub power: PowerState,
    pub pressure: PressureSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRecommendation {
    pub profile: OperatingProfile,
    pub priority: u8,
    pub urgent: bool,
    pub reason_codes: Vec<String>,
    pub explanation: String,
}

pub trait RecommendationSignalSource: Send + Sync {
    fn snapshot(&self) -> Result<RecommendationSignals, RuntimeError>;
}

pub fn recommend_profile(
    signals: &RecommendationSignals,
    current: OperatingProfile,
) -> Option<ProfileRecommendation> {
    let candidate = if matches!(signals.power, PowerState::Battery { percent: Some(value) } if value < 10)
    {
        Some(recommendation(
            OperatingProfile::LowPower,
            100,
            true,
            vec!["battery_critical"],
            "Battery charge is below 10% without external-power evidence.",
        ))
    } else if matches!(signals.power, PowerState::Battery { percent: Some(value) } if value < 20) {
        Some(recommendation(
            OperatingProfile::LowPower,
            90,
            false,
            vec!["battery_low"],
            "Battery charge is below 20% without external-power evidence.",
        ))
    } else if signals.pressure.has_high_pressure() {
        Some(recommendation(
            OperatingProfile::LowPower,
            80,
            false,
            vec!["host_pressure_high"],
            "Sustained host pressure should prevent a more demanding profile.",
        ))
    } else {
        application_recommendation(&signals.application)
    }?;

    (candidate.profile != current).then_some(candidate)
}

fn application_recommendation(identity: &ApplicationIdentity) -> Option<ProfileRecommendation> {
    match identity.category {
        ApplicationCategory::Game => Some(recommendation(
            OperatingProfile::Gaming,
            60,
            false,
            vec!["recognized_game"],
            format!(
                "Recognized game or launcher identity: {}.",
                identity.stable_label
            ),
        )),
        ApplicationCategory::Development => Some(recommendation(
            OperatingProfile::Development,
            50,
            false,
            vec!["recognized_development_tool"],
            format!(
                "Recognized development-tool identity: {}.",
                identity.stable_label
            ),
        )),
        ApplicationCategory::Research => Some(recommendation(
            OperatingProfile::Research,
            50,
            false,
            vec!["recognized_research_tool"],
            format!(
                "Recognized research or local-model identity: {}.",
                identity.stable_label
            ),
        )),
        ApplicationCategory::Media => Some(recommendation(
            OperatingProfile::Media,
            50,
            false,
            vec!["recognized_media_tool"],
            format!("Recognized media-tool identity: {}.", identity.stable_label),
        )),
        ApplicationCategory::General | ApplicationCategory::Unknown => None,
    }
}

fn recommendation(
    profile: OperatingProfile,
    priority: u8,
    urgent: bool,
    reason_codes: Vec<&str>,
    explanation: impl AsRef<str>,
) -> ProfileRecommendation {
    ProfileRecommendation {
        profile,
        priority,
        urgent,
        reason_codes: reason_codes
            .into_iter()
            .map(|value| truncate_utf8(value, MAX_IDENTITY_BYTES))
            .collect(),
        explanation: truncate_utf8(explanation.as_ref(), MAX_RECOMMENDATION_TEXT_BYTES),
    }
}

fn category_for_label(label: &str) -> ApplicationCategory {
    const GAMES: &[&str] = &[
        "steam",
        "steamwebhelper",
        "heroic",
        "lutris",
        "gamescope",
        "wine",
        "proton",
    ];
    const DEVELOPMENT: &[&str] = &[
        "code", "codium", "rustc", "cargo", "gcc", "clang", "cmake", "make", "idea", "pycharm",
        "zed",
    ];
    const RESEARCH: &[&str] = &[
        "ollama",
        "python",
        "python3",
        "jupyter",
        "jupyter-lab",
        "r",
        "rstudio",
        "matlab",
        "octave",
        "blender-benchmark",
    ];
    const MEDIA: &[&str] = &[
        "blender",
        "kdenlive",
        "obs",
        "obs-studio",
        "ffmpeg",
        "handbrake",
        "krita",
        "davinci-resolve",
    ];
    const GENERAL: &[&str] = &["firefox", "chromium", "google-chrome", "dolphin", "konsole"];

    if GAMES.contains(&label) {
        ApplicationCategory::Game
    } else if DEVELOPMENT.contains(&label) {
        ApplicationCategory::Development
    } else if RESEARCH.contains(&label) {
        ApplicationCategory::Research
    } else if MEDIA.contains(&label) {
        ApplicationCategory::Media
    } else if GENERAL.contains(&label) {
        ApplicationCategory::General
    } else {
        ApplicationCategory::Unknown
    }
}

fn normalize_identity(source: &str) -> String {
    let first_token = source.split_whitespace().next().unwrap_or_default();
    let basename = first_token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .trim();
    let without_desktop = basename.strip_suffix(".desktop").unwrap_or(basename);
    let without_exe = without_desktop
        .strip_suffix(".exe")
        .unwrap_or(without_desktop);
    let normalized = without_exe
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
        .flat_map(char::to_lowercase)
        .collect::<String>();

    if normalized.is_empty() {
        "unknown".to_string()
    } else {
        truncate_utf8(&normalized, MAX_IDENTITY_BYTES)
    }
}

fn pressure_label(level: PressureLevel) -> &'static str {
    match level {
        PressureLevel::Normal => "normal",
        PressureLevel::Elevated => "elevated",
        PressureLevel::High => "high",
        PressureLevel::Unavailable => "unavailable",
    }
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
