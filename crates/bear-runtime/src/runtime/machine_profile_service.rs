use std::fmt::Write;
use std::path::{Path, PathBuf};

use crate::runtime::capability_store::{load_json, save_json};
use crate::runtime::error::RuntimeError;
use crate::runtime::machine_profile::{
    HardwareFingerprint, MACHINE_PROFILE_SCHEMA_VERSION, MAX_PROFILE_RENDER_BYTES, MachineProfile,
    MachineProfileDiff, ProfileSection, truncate_utf8,
};

pub const PROFILE_MAX_AGE_SECONDS: u64 = 7 * 24 * 60 * 60;
pub const MAX_MACHINE_PROFILE_CACHE_BYTES: usize = 1024 * 1024;
const MAX_FINGERPRINT_SOURCES: usize = 4096;

pub trait SystemProbe: Send {
    fn fingerprint(&self) -> Result<HardwareFingerprint, RuntimeError>;

    fn probe(&self, captured_at_unix_seconds: u64) -> Result<MachineProfile, RuntimeError>;
}

pub trait MachineProfileStore: Send + Sync {
    fn load(&self) -> Result<Option<MachineProfile>, RuntimeError>;
    fn save(&self, profile: &MachineProfile) -> Result<(), RuntimeError>;
}

pub struct FileMachineProfileStore {
    path: PathBuf,
}

impl FileMachineProfileStore {
    pub fn new(storage_root: impl AsRef<Path>) -> Self {
        Self {
            path: storage_root.as_ref().join("machine_profile.json"),
        }
    }
}

impl MachineProfileStore for FileMachineProfileStore {
    fn load(&self) -> Result<Option<MachineProfile>, RuntimeError> {
        load_json(
            &self.path,
            MAX_MACHINE_PROFILE_CACHE_BYTES,
            "machine profile cache",
            validate_cached_profile,
        )
    }

    fn save(&self, profile: &MachineProfile) -> Result<(), RuntimeError> {
        validate_cached_profile(profile)?;
        save_json(
            &self.path,
            MAX_MACHINE_PROFILE_CACHE_BYTES,
            "machine profile cache",
            profile,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineProfileRefresh {
    NotInitialized,
    CreatedInitialProfile,
    ReusedFreshCache,
    ReusedCacheAfterRefreshFailure,
    RefreshedStaleCache,
    RefreshedOnRequest,
    HardwareChangePending,
    ApprovedHardwareChange,
    RejectedHardwareChange,
}

impl MachineProfileRefresh {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotInitialized => "not initialized",
            Self::CreatedInitialProfile => "created initial profile",
            Self::ReusedFreshCache => "reused fresh cache",
            Self::ReusedCacheAfterRefreshFailure => "reused cache after refresh failure",
            Self::RefreshedStaleCache => "refreshed stale cache",
            Self::RefreshedOnRequest => "refreshed on request",
            Self::HardwareChangePending => "hardware change pending approval",
            Self::ApprovedHardwareChange => "approved hardware change",
            Self::RejectedHardwareChange => "rejected hardware change",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingMachineProfileUpdate {
    pub candidate: MachineProfile,
    pub diff: MachineProfileDiff,
    pub detected_at_unix_seconds: u64,
}

pub struct MachineProfileService {
    probe: Box<dyn SystemProbe>,
    store: Box<dyn MachineProfileStore>,
    active: Option<MachineProfile>,
    pending: Option<PendingMachineProfileUpdate>,
    last_refresh: MachineProfileRefresh,
    last_warning: Option<String>,
}

impl MachineProfileService {
    pub fn new(probe: Box<dyn SystemProbe>, store: Box<dyn MachineProfileStore>) -> Self {
        Self {
            probe,
            store,
            active: None,
            pending: None,
            last_refresh: MachineProfileRefresh::NotInitialized,
            last_warning: None,
        }
    }

    pub fn initialize(
        &mut self,
        now_unix_seconds: u64,
    ) -> Result<MachineProfileRefresh, RuntimeError> {
        self.pending = None;
        self.last_warning = None;
        self.active = match self.store.load() {
            Ok(profile) => profile,
            Err(error) => {
                self.last_warning = Some(truncate_utf8(error.to_string(), 240));
                None
            }
        };

        let Some(active) = self.active.as_ref() else {
            return self.probe_and_apply(
                now_unix_seconds,
                MachineProfileRefresh::CreatedInitialProfile,
            );
        };

        let active_fingerprint = active.fingerprint.clone();
        let cache_age = profile_age_seconds(active, now_unix_seconds);
        let fingerprint_changed = match self.probe.fingerprint() {
            Ok(current) => {
                active_fingerprint.is_available()
                    && current.is_available()
                    && active_fingerprint != current
            }
            Err(error) => {
                self.last_warning = Some(truncate_utf8(error.to_string(), 240));
                false
            }
        };

        if fingerprint_changed {
            return self.refresh_cached_or_reuse(
                now_unix_seconds,
                MachineProfileRefresh::RefreshedOnRequest,
            );
        }

        if cache_age >= PROFILE_MAX_AGE_SECONDS {
            return self.refresh_cached_or_reuse(
                now_unix_seconds,
                MachineProfileRefresh::RefreshedStaleCache,
            );
        }

        self.last_refresh = MachineProfileRefresh::ReusedFreshCache;
        Ok(self.last_refresh)
    }

    pub fn refresh(
        &mut self,
        now_unix_seconds: u64,
    ) -> Result<MachineProfileRefresh, RuntimeError> {
        self.last_warning = None;
        self.probe_and_apply(now_unix_seconds, MachineProfileRefresh::RefreshedOnRequest)
    }

    pub fn active_profile(&self) -> Option<&MachineProfile> {
        self.active.as_ref()
    }

    pub fn pending_update(&self) -> Option<&PendingMachineProfileUpdate> {
        self.pending.as_ref()
    }

    pub fn last_refresh(&self) -> MachineProfileRefresh {
        self.last_refresh
    }

    pub fn approve_pending(&mut self) -> Result<Option<MachineProfile>, RuntimeError> {
        let Some(pending) = self.pending.as_ref() else {
            return Ok(None);
        };

        self.store.save(&pending.candidate)?;
        let accepted = pending.candidate.clone();
        self.active = Some(accepted.clone());
        self.pending = None;
        self.last_refresh = MachineProfileRefresh::ApprovedHardwareChange;
        Ok(Some(accepted))
    }

    pub fn reject_pending(&mut self) -> Option<PendingMachineProfileUpdate> {
        let rejected = self.pending.take();
        if rejected.is_some() {
            self.last_refresh = MachineProfileRefresh::RejectedHardwareChange;
        }
        rejected
    }

    pub fn render_status(&self, now_unix_seconds: u64) -> String {
        let mut output = String::new();
        output.push_str("MACHINE PROFILE STATUS\n");
        output.push_str("=========================================\n");
        let _ = writeln!(output, "  Last action:       {}", self.last_refresh.label());

        if let Some(profile) = self.active.as_ref() {
            let _ = writeln!(
                output,
                "  Captured at:       {}",
                profile.captured_at_unix_seconds
            );
            let _ = writeln!(
                output,
                "  Cache age:         {} seconds",
                profile_age_seconds(profile, now_unix_seconds)
            );
            let _ = writeln!(
                output,
                "  Sections ready:    {}/8",
                profile.available_section_count()
            );
            let _ = writeln!(
                output,
                "  Platform:          {}",
                profile.platform.status_label()
            );
            let _ = writeln!(
                output,
                "  CPU:               {}",
                profile.cpu.status_label()
            );
            let _ = writeln!(
                output,
                "  Memory:            {}",
                profile.memory.status_label()
            );
            let _ = writeln!(
                output,
                "  GPU:               {}",
                profile.gpus.status_label()
            );
            let _ = writeln!(
                output,
                "  Storage:           {}",
                profile.storage.status_label()
            );
            let _ = writeln!(
                output,
                "  Battery:           {}",
                profile.batteries.status_label()
            );
            let _ = writeln!(
                output,
                "  Displays:          {}",
                profile.displays.status_label()
            );
            let _ = writeln!(
                output,
                "  Network:           {}",
                profile.network.status_label()
            );
        } else {
            output.push_str("  Active profile:    unavailable\n");
        }

        let _ = writeln!(
            output,
            "  Change pending:    {}",
            if self.pending.is_some() { "yes" } else { "no" }
        );
        if let Some(pending) = self.pending.as_ref() {
            output.push('\n');
            output.push_str(&pending_summary(pending));
            output.push('\n');
        }
        if let Some(warning) = self.last_warning.as_ref() {
            let _ = writeln!(output, "  Warning:           {warning}");
        }
        output.push_str("=========================================\n");
        truncate_utf8(output, MAX_PROFILE_RENDER_BYTES)
    }

    pub fn render_active_profile(&self) -> String {
        let Some(profile) = self.active.as_ref() else {
            return "No authoritative machine profile is available.".to_string();
        };

        let mut output = render_profile(profile);
        if let Some(pending) = self.pending.as_ref() {
            output.push_str(
                "\n\nPENDING HARDWARE DIFFERENCES:\n-----------------------------------------\n",
            );
            output.push_str(&pending_summary(pending));
            output.push_str("\nStatus: Pending hardware differences require explicit administrator review (`hardware.change.show`, `hardware.change.approve`).\n");
        } else {
            output.push_str(
                "\nPENDING HARDWARE DIFFERENCES:\n-----------------------------------------\n",
            );
            output.push_str("  none (no unapproved hardware differences pending review)\n");
        }
        output
    }

    pub fn render_pending_diff(&self) -> Option<String> {
        self.pending.as_ref().map(|pending| {
            if pending.diff.is_empty() {
                "Pending hardware change:\n- Hardware identity changed\n\nNo non-sensitive profile fields changed."
                    .to_string()
            } else {
                pending.diff.render_details()
            }
        })
    }

    fn refresh_cached_or_reuse(
        &mut self,
        now_unix_seconds: u64,
        unchanged_outcome: MachineProfileRefresh,
    ) -> Result<MachineProfileRefresh, RuntimeError> {
        debug_assert!(self.active.is_some());
        match self.probe_and_apply(now_unix_seconds, unchanged_outcome) {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                self.last_warning = Some(truncate_utf8(error.to_string(), 240));
                self.last_refresh = MachineProfileRefresh::ReusedCacheAfterRefreshFailure;
                Ok(self.last_refresh)
            }
        }
    }

    fn probe_and_apply(
        &mut self,
        now_unix_seconds: u64,
        unchanged_outcome: MachineProfileRefresh,
    ) -> Result<MachineProfileRefresh, RuntimeError> {
        let mut candidate = self.probe.probe(now_unix_seconds)?;

        if let Some(active) = self.active.as_ref() {
            if fingerprints_indicate_change(active, &candidate) {
                self.stage_candidate(candidate, now_unix_seconds);
                self.last_refresh = MachineProfileRefresh::HardwareChangePending;
                return Ok(self.last_refresh);
            }

            if !candidate.fingerprint.is_available() && active.fingerprint.is_available() {
                candidate.fingerprint = active.fingerprint.clone();
                self.last_warning = Some(
                    "Current hardware fingerprint was unavailable; retained the last accepted fingerprint"
                        .to_string(),
                );
            }
        }

        self.store.save(&candidate)?;
        self.active = Some(candidate);
        self.pending = None;
        self.last_refresh = unchanged_outcome;
        Ok(self.last_refresh)
    }

    fn stage_candidate(&mut self, candidate: MachineProfile, now_unix_seconds: u64) {
        let diff = self
            .active
            .as_ref()
            .map(|active| active.diff(&candidate))
            .unwrap_or_default();
        self.pending = Some(PendingMachineProfileUpdate {
            candidate,
            diff,
            detected_at_unix_seconds: now_unix_seconds,
        });
    }

    #[cfg(test)]
    pub fn replace_probe_for_test(&mut self, probe: Box<dyn SystemProbe>) {
        self.probe = probe;
    }
}

fn validate_cached_profile(profile: &MachineProfile) -> Result<(), RuntimeError> {
    if profile.schema_version != MACHINE_PROFILE_SCHEMA_VERSION {
        return Err(RuntimeError::InvalidConfiguration(format!(
            "unsupported machine profile schema {}; expected {}",
            profile.schema_version, MACHINE_PROFILE_SCHEMA_VERSION
        )));
    }
    if !valid_fingerprint(&profile.fingerprint) {
        return Err(RuntimeError::InvalidConfiguration(
            "invalid hardware fingerprint in machine profile cache".to_string(),
        ));
    }
    Ok(())
}

fn valid_fingerprint(fingerprint: &HardwareFingerprint) -> bool {
    if fingerprint.source_count == 0 {
        return fingerprint.digest.is_empty();
    }
    fingerprint.source_count <= MAX_FINGERPRINT_SOURCES
        && fingerprint.digest.len() == 64
        && fingerprint
            .digest
            .bytes()
            .all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
}

fn fingerprints_indicate_change(active: &MachineProfile, candidate: &MachineProfile) -> bool {
    active.fingerprint.is_available()
        && candidate.fingerprint.is_available()
        && active.fingerprint != candidate.fingerprint
}

fn profile_age_seconds(profile: &MachineProfile, now_unix_seconds: u64) -> u64 {
    now_unix_seconds.saturating_sub(profile.captured_at_unix_seconds)
}

fn pending_summary(pending: &PendingMachineProfileUpdate) -> String {
    if pending.diff.is_empty() {
        "Pending hardware change:\n- Hardware identity changed".to_string()
    } else {
        pending.diff.render_summary()
    }
}

fn current_unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn render_profile(profile: &MachineProfile) -> String {
    let mut output = String::new();
    output.push_str("MACHINE PROFILE (Approved Historical Baseline)\n");
    output.push_str("=========================================\n");
    let _ = writeln!(
        output,
        "  Authority:         Approved historical hardware baseline"
    );
    let _ = writeln!(output, "  Schema:            {}", profile.schema_version);
    let _ = writeln!(
        output,
        "  Captured at:       {}",
        profile.captured_at_unix_seconds
    );
    let now = current_unix_seconds();
    let age = profile_age_seconds(profile, now);
    let _ = writeln!(
        output,
        "  Baseline age:      {} seconds (readable age: {}m {}s)",
        age,
        age / 60,
        age % 60
    );
    let _ = writeln!(
        output,
        "  Live observation:  Approved historical baseline in use (live hardware sensors unavailable without privileged telemetry)"
    );

    render_section(
        &mut output,
        "Platform",
        &profile.platform,
        |output, value| {
            let _ = writeln!(output, "    OS:               {}", value.os_name);
            if let Some(version) = value.os_version.as_ref() {
                let _ = writeln!(output, "    OS version:       {version}");
            }
            let _ = writeln!(output, "    Kernel:           {}", value.kernel_release);
            let _ = writeln!(output, "    Architecture:     {}", value.architecture);
            if let Some(desktop) = value.desktop_environment.as_ref() {
                let _ = writeln!(output, "    Desktop:          {desktop}");
            }
            if let Some(session) = value.session_type.as_ref() {
                let _ = writeln!(output, "    Session:          {session}");
            }
        },
    );
    render_section(&mut output, "CPU", &profile.cpu, |output, value| {
        let _ = writeln!(output, "    Model:            {}", value.model);
        let _ = writeln!(output, "    Logical CPUs:     {}", value.logical_processors);
        if let Some(cores) = value.physical_cores {
            let _ = writeln!(output, "    Physical cores:   {cores}");
        }
        if let Some(mhz) = value.max_mhz {
            let _ = writeln!(output, "    Maximum MHz:      {mhz}");
        }
    });
    render_section(&mut output, "Memory", &profile.memory, |output, value| {
        let _ = writeln!(output, "    Total bytes:      {}", value.total_bytes);
        let _ = writeln!(output, "    Available bytes:  {}", value.available_bytes);
    });
    render_section(&mut output, "GPUs", &profile.gpus, |output, values| {
        for value in values {
            let _ = writeln!(output, "    - {}", value.name);
            if let Some(driver) = value.driver.as_ref() {
                let _ = writeln!(output, "      Driver: {driver}");
            }
        }
    });
    render_section(
        &mut output,
        "Storage",
        &profile.storage,
        |output, values| {
            for value in values {
                let _ = writeln!(
                    output,
                    "    - {} {} bytes{}",
                    value.kernel_name,
                    value.size_bytes,
                    value
                        .model
                        .as_ref()
                        .map(|model| format!(" ({model})"))
                        .unwrap_or_default()
                );
            }
        },
    );
    render_section(
        &mut output,
        "Batteries",
        &profile.batteries,
        |output, values| {
            if values.is_empty() {
                output.push_str("    none\n");
            }
            for value in values {
                let _ = writeln!(
                    output,
                    "    - {}{}",
                    value.status,
                    value
                        .charge_percent
                        .map(|charge| format!(" at {charge}%"))
                        .unwrap_or_default()
                );
            }
        },
    );
    render_section(
        &mut output,
        "Displays",
        &profile.displays,
        |output, values| {
            for value in values {
                let _ = writeln!(
                    output,
                    "    - {}: {}",
                    value.connector,
                    if value.connected {
                        "connected"
                    } else {
                        "disconnected"
                    }
                );
            }
        },
    );
    render_section(
        &mut output,
        "Network",
        &profile.network,
        |output, values| {
            for value in values {
                let _ = writeln!(
                    output,
                    "    - {} ({}, {})",
                    value.name, value.kind, value.operational_state
                );
            }
        },
    );

    output.push_str("=========================================\n");
    truncate_utf8(output, MAX_PROFILE_RENDER_BYTES)
}

fn render_section<T>(
    output: &mut String,
    title: &str,
    section: &ProfileSection<T>,
    render_available: impl FnOnce(&mut String, &T),
) {
    let _ = writeln!(output, "\n  {title}: {}", section.status_label());
    match section {
        ProfileSection::Available { value } => render_available(output, value),
        ProfileSection::Unavailable { reason } => {
            let _ = writeln!(output, "    Reason: {reason}");
        }
        ProfileSection::Failed { error } => {
            let _ = writeln!(output, "    Error: {error}");
        }
    }
}
