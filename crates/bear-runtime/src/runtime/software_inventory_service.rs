use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use super::error::RuntimeError;
use super::software_inventory::{
    PackageManagerKind, SoftwareInventory, SoftwareSection, truncate_utf8,
};
use super::software_inventory_store::SoftwareInventoryStore;

pub const SOFTWARE_INVENTORY_MAX_AGE_SECONDS: u64 = 24 * 60 * 60;
pub const MAX_SOFTWARE_INVENTORY_RENDER_BYTES: usize = 16_384;
const MAX_SOFTWARE_WARNING_BYTES: usize = 256;

pub trait SoftwareProbe: Send + Sync {
    fn probe(&self, captured_at_unix_seconds: u64) -> Result<SoftwareInventory, RuntimeError>;
}

pub trait SoftwareClock: Send + Sync {
    fn now_unix_seconds(&self) -> u64;
}

pub struct SystemSoftwareClock;

impl SoftwareClock for SystemSoftwareClock {
    fn now_unix_seconds(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoftwareInventoryRefresh {
    CreatedInitialInventory,
    ReusedFreshCache,
    RefreshedStaleCache,
    RefreshedOnRequest,
    ReusedCacheAfterRefreshFailure,
}

impl SoftwareInventoryRefresh {
    pub const fn label(self) -> &'static str {
        match self {
            Self::CreatedInitialInventory => "created initial inventory",
            Self::ReusedFreshCache => "reused fresh cache",
            Self::RefreshedStaleCache => "refreshed stale cache",
            Self::RefreshedOnRequest => "refreshed on request",
            Self::ReusedCacheAfterRefreshFailure => "reused cache after refresh failure",
        }
    }
}

pub struct SoftwareInventoryService {
    probe: Box<dyn SoftwareProbe>,
    store: Box<dyn SoftwareInventoryStore>,
    clock: Box<dyn SoftwareClock>,
    active: Option<SoftwareInventory>,
    last_refresh: Option<SoftwareInventoryRefresh>,
    warning: Option<String>,
}

impl SoftwareInventoryService {
    pub fn new(
        probe: Box<dyn SoftwareProbe>,
        store: Box<dyn SoftwareInventoryStore>,
        clock: Box<dyn SoftwareClock>,
    ) -> Self {
        Self {
            probe,
            store,
            clock,
            active: None,
            last_refresh: None,
            warning: None,
        }
    }

    pub fn initialize(&mut self) -> Result<SoftwareInventoryRefresh, RuntimeError> {
        self.warning = None;
        let now = self.clock.now_unix_seconds();

        let cached = match self.store.load() {
            Ok(cached) => cached,
            Err(error) => {
                self.warning = Some(bounded_warning(&error));
                None
            }
        };

        let Some(cached) = cached else {
            let candidate = self.probe_validate_and_save(now)?;
            self.active = Some(candidate);
            return Ok(self.record_refresh(SoftwareInventoryRefresh::CreatedInitialInventory));
        };

        cached.validate()?;
        let age = inventory_age_seconds(&cached, now);
        self.active = Some(cached);

        if age < SOFTWARE_INVENTORY_MAX_AGE_SECONDS {
            return Ok(self.record_refresh(SoftwareInventoryRefresh::ReusedFreshCache));
        }

        match self.probe_validate_and_save(now) {
            Ok(candidate) => {
                self.active = Some(candidate);
                self.warning = None;
                Ok(self.record_refresh(SoftwareInventoryRefresh::RefreshedStaleCache))
            }
            Err(error) => {
                self.warning = Some(bounded_warning(&error));
                Ok(self.record_refresh(SoftwareInventoryRefresh::ReusedCacheAfterRefreshFailure))
            }
        }
    }

    pub fn refresh(&mut self) -> Result<SoftwareInventoryRefresh, RuntimeError> {
        let now = self.clock.now_unix_seconds();
        self.warning = None;

        match self.probe_validate_and_save(now) {
            Ok(candidate) => {
                self.active = Some(candidate);
                Ok(self.record_refresh(SoftwareInventoryRefresh::RefreshedOnRequest))
            }
            Err(error) => {
                self.warning = Some(bounded_warning(&error));
                Err(error)
            }
        }
    }

    pub fn active(&self) -> Result<&SoftwareInventory, RuntimeError> {
        self.active.as_ref().ok_or_else(|| {
            RuntimeError::ResourceUnavailable(
                "software inventory has not been initialized".to_string(),
            )
        })
    }

    pub fn last_refresh(&self) -> Option<SoftwareInventoryRefresh> {
        self.last_refresh
    }

    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    pub fn render_status(&self) -> Result<String, RuntimeError> {
        let inventory = self.active()?;
        let now = self.clock.now_unix_seconds();
        let age = inventory_age_seconds(inventory, now);
        let mut output = String::new();

        writeln!(&mut output, "SOFTWARE INVENTORY STATUS").map_err(render_error)?;
        writeln!(&mut output, "=========================================").map_err(render_error)?;
        writeln!(
            &mut output,
            "  Last action:       {}",
            self.last_refresh
                .map(SoftwareInventoryRefresh::label)
                .unwrap_or("not initialized")
        )
        .map_err(render_error)?;
        writeln!(
            &mut output,
            "  Captured at:       {}",
            inventory.captured_at_unix_seconds
        )
        .map_err(render_error)?;
        writeln!(&mut output, "  Cache age:         {age} seconds").map_err(render_error)?;
        writeln!(
            &mut output,
            "  Sections ready:    {}/3",
            inventory.available_section_count()
        )
        .map_err(render_error)?;
        writeln!(
            &mut output,
            "  Package managers:  {}",
            inventory.package_managers.status_label()
        )
        .map_err(render_error)?;
        writeln!(
            &mut output,
            "  Tools:             {}",
            inventory.tools.status_label()
        )
        .map_err(render_error)?;
        writeln!(
            &mut output,
            "  Proton:            {}",
            inventory.proton.status_label()
        )
        .map_err(render_error)?;

        if let SoftwareSection::Available { value } = &inventory.package_managers {
            let total = value.iter().fold(0_u64, |sum, manager| {
                sum.saturating_add(u64::from(manager.installed_count))
            });
            writeln!(&mut output, "  Installed records: {total}").map_err(render_error)?;
        }

        writeln!(
            &mut output,
            "  Warning:           {}",
            self.warning.as_deref().unwrap_or("none")
        )
        .map_err(render_error)?;
        writeln!(&mut output, "=========================================").map_err(render_error)?;

        Ok(truncate_utf8(&output, MAX_SOFTWARE_INVENTORY_RENDER_BYTES))
    }

    pub fn render_inventory(&self) -> Result<String, RuntimeError> {
        let inventory = self.active()?;
        let mut output = String::new();

        writeln!(&mut output, "SOFTWARE INVENTORY").map_err(render_error)?;
        writeln!(&mut output, "=========================================").map_err(render_error)?;
        writeln!(
            &mut output,
            "  Schema:            {}",
            inventory.schema_version
        )
        .map_err(render_error)?;
        writeln!(
            &mut output,
            "  Captured at:       {}",
            inventory.captured_at_unix_seconds
        )
        .map_err(render_error)?;
        writeln!(&mut output).map_err(render_error)?;

        writeln!(
            &mut output,
            "  Package managers: {}",
            inventory.package_managers.status_label()
        )
        .map_err(render_error)?;
        match &inventory.package_managers {
            SoftwareSection::Available { value } => {
                for manager in value {
                    write!(
                        &mut output,
                        "    - {}: {} installed",
                        package_manager_label(manager.kind),
                        manager.installed_count
                    )
                    .map_err(render_error)?;
                    if let Some(version) = manager.manager_version.as_deref() {
                        write!(&mut output, " (manager {version})").map_err(render_error)?;
                    }
                    if manager.truncated {
                        write!(&mut output, " [records truncated]").map_err(render_error)?;
                    }
                    writeln!(&mut output).map_err(render_error)?;
                }
            }
            SoftwareSection::Unavailable { reason } => {
                writeln!(&mut output, "    {reason}").map_err(render_error)?;
            }
            SoftwareSection::Failed { error } => {
                writeln!(&mut output, "    {error}").map_err(render_error)?;
            }
        }

        writeln!(&mut output).map_err(render_error)?;
        writeln!(&mut output, "  Tools: {}", inventory.tools.status_label())
            .map_err(render_error)?;
        match &inventory.tools {
            SoftwareSection::Available { value } => {
                for tool in value {
                    if tool.available {
                        writeln!(
                            &mut output,
                            "    - {}: {}",
                            tool.display_name,
                            tool.version.as_deref().unwrap_or("available")
                        )
                        .map_err(render_error)?;
                    } else {
                        writeln!(&mut output, "    - {}: not detected", tool.display_name)
                            .map_err(render_error)?;
                    }
                }
            }
            SoftwareSection::Unavailable { reason } => {
                writeln!(&mut output, "    {reason}").map_err(render_error)?;
            }
            SoftwareSection::Failed { error } => {
                writeln!(&mut output, "    {error}").map_err(render_error)?;
            }
        }

        writeln!(&mut output).map_err(render_error)?;
        writeln!(&mut output, "  Proton: {}", inventory.proton.status_label())
            .map_err(render_error)?;
        match &inventory.proton {
            SoftwareSection::Available { value } if value.is_empty() => {
                writeln!(&mut output, "    none detected").map_err(render_error)?;
            }
            SoftwareSection::Available { value } => {
                for installation in value {
                    if let Some(version) = installation.version.as_deref() {
                        writeln!(&mut output, "    - {} ({version})", installation.label)
                            .map_err(render_error)?;
                    } else {
                        writeln!(&mut output, "    - {}", installation.label)
                            .map_err(render_error)?;
                    }
                }
            }
            SoftwareSection::Unavailable { reason } => {
                writeln!(&mut output, "    {reason}").map_err(render_error)?;
            }
            SoftwareSection::Failed { error } => {
                writeln!(&mut output, "    {error}").map_err(render_error)?;
            }
        }

        if let Some(warning) = self.warning.as_deref() {
            writeln!(&mut output).map_err(render_error)?;
            writeln!(&mut output, "  Warning: {warning}").map_err(render_error)?;
        }
        writeln!(&mut output, "=========================================").map_err(render_error)?;

        Ok(truncate_utf8(&output, MAX_SOFTWARE_INVENTORY_RENDER_BYTES))
    }

    fn probe_validate_and_save(
        &self,
        captured_at_unix_seconds: u64,
    ) -> Result<SoftwareInventory, RuntimeError> {
        let mut candidate = self.probe.probe(captured_at_unix_seconds)?;
        candidate.normalize()?;
        if !candidate.has_useful_data() {
            return Err(RuntimeError::ResourceUnavailable(
                "software inventory probe produced no useful sections".to_string(),
            ));
        }
        self.store.save(&candidate)?;
        Ok(candidate)
    }

    fn record_refresh(&mut self, refresh: SoftwareInventoryRefresh) -> SoftwareInventoryRefresh {
        self.last_refresh = Some(refresh);
        refresh
    }
}

fn inventory_age_seconds(inventory: &SoftwareInventory, now_unix_seconds: u64) -> u64 {
    now_unix_seconds.saturating_sub(inventory.captured_at_unix_seconds)
}

fn package_manager_label(kind: PackageManagerKind) -> &'static str {
    match kind {
        PackageManagerKind::Dpkg => "Dpkg",
        PackageManagerKind::Pacman => "Pacman",
        PackageManagerKind::Rpm => "RPM",
        PackageManagerKind::Flatpak => "Flatpak",
        PackageManagerKind::Snap => "Snap",
    }
}

fn bounded_warning(error: &RuntimeError) -> String {
    let flattened = error
        .to_string()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>();
    let normalized = flattened.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_utf8(&normalized, MAX_SOFTWARE_WARNING_BYTES)
}

fn render_error(error: std::fmt::Error) -> RuntimeError {
    RuntimeError::IOError(format!("failed to render software inventory: {error}"))
}
