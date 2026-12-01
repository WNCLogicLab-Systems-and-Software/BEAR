use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::runtime::error::RuntimeError;

pub const SOFTWARE_INVENTORY_SCHEMA_VERSION: u32 = 1;
pub const MAX_SOFTWARE_CACHE_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_INSTALLED_PACKAGES: usize = 25_000;
pub const MAX_PROTON_INSTALLATIONS: usize = 32;
pub const MAX_SOFTWARE_TEXT_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SoftwareSection<T> {
    Available { value: T },
    Unavailable { reason: String },
    Failed { error: String },
}

impl<T> SoftwareSection<T> {
    pub fn available(value: T) -> Self {
        Self::Available { value }
    }

    pub fn unavailable(reason: impl AsRef<str>) -> Self {
        Self::Unavailable {
            reason: sanitize_message(reason.as_ref()),
        }
    }

    pub fn failed(error: impl AsRef<str>) -> Self {
        Self::Failed {
            error: sanitize_message(error.as_ref()),
        }
    }

    pub const fn status_label(&self) -> &'static str {
        match self {
            Self::Available { .. } => "available",
            Self::Unavailable { .. } => "unavailable",
            Self::Failed { .. } => "failed",
        }
    }

    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Available { value } => Some(value),
            Self::Unavailable { .. } | Self::Failed { .. } => None,
        }
    }

    pub fn value_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::Available { value } => Some(value),
            Self::Unavailable { .. } | Self::Failed { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageManagerKind {
    Dpkg,
    Pacman,
    Rpm,
    Flatpak,
    Snap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackage {
    pub name: String,
    pub version: Option<String>,
}

impl InstalledPackage {
    pub fn new<N, V>(name: N, version: Option<V>) -> Result<Self, RuntimeError>
    where
        N: AsRef<str>,
        V: AsRef<str>,
    {
        Ok(Self {
            name: normalize_name(name.as_ref(), "package name")?,
            version: normalize_optional_text(
                version.as_ref().map(AsRef::as_ref),
                "package version",
            )?,
        })
    }

    fn normalize(&mut self) -> Result<(), RuntimeError> {
        self.name = normalize_name(&self.name, "package name")?;
        self.version = normalize_optional_text(self.version.as_deref(), "package version")?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageManagerInventory {
    pub kind: PackageManagerKind,
    pub manager_version: Option<String>,
    pub installed_count: u32,
    pub packages: Vec<InstalledPackage>,
    pub truncated: bool,
}

impl PackageManagerInventory {
    fn normalize(&mut self) -> Result<(), RuntimeError> {
        self.manager_version =
            normalize_optional_text(self.manager_version.as_deref(), "package manager version")?;

        for package in &mut self.packages {
            package.normalize()?;
        }

        self.packages.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.version.cmp(&right.version))
        });

        let mut names = BTreeSet::new();
        for package in &self.packages {
            if !names.insert(package.name.as_str()) {
                return Err(invalid(format!(
                    "duplicate package '{}' in {:?} inventory",
                    package.name, self.kind
                )));
            }
        }

        let package_count = u32::try_from(self.packages.len())
            .map_err(|_| invalid("package record count exceeds u32"))?;
        if self.truncated {
            if self.installed_count < package_count {
                return Err(invalid(
                    "truncated package inventory count is smaller than retained records",
                ));
            }
        } else if self.installed_count != package_count {
            return Err(invalid(
                "non-truncated package inventory count does not match retained records",
            ));
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareToolId {
    Git,
    Rustc,
    Cargo,
    Python3,
    Node,
    Npm,
    Ollama,
    Steam,
    Wine,
    Flatpak,
    Snap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareTool {
    pub id: SoftwareToolId,
    pub display_name: String,
    pub version: Option<String>,
    pub available: bool,
}

impl SoftwareTool {
    pub fn new<N, V>(
        id: SoftwareToolId,
        display_name: N,
        version: Option<V>,
        available: bool,
    ) -> Result<Self, RuntimeError>
    where
        N: AsRef<str>,
        V: AsRef<str>,
    {
        Ok(Self {
            id,
            display_name: normalize_display_text(display_name.as_ref(), "tool display name")?,
            version: normalize_optional_text(version.as_ref().map(AsRef::as_ref), "tool version")?,
            available,
        })
    }

    fn normalize(&mut self) -> Result<(), RuntimeError> {
        self.display_name = normalize_display_text(&self.display_name, "tool display name")?;
        self.version = normalize_optional_text(self.version.as_deref(), "tool version")?;
        if !self.available && self.version.is_some() {
            return Err(invalid(format!(
                "unavailable tool {:?} cannot claim a version",
                self.id
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtonInstallation {
    pub label: String,
    pub version: Option<String>,
}

impl ProtonInstallation {
    pub fn new(label: impl AsRef<str>) -> Result<Self, RuntimeError> {
        Self::with_version(label, None::<&str>)
    }

    pub fn with_version<L, V>(label: L, version: Option<V>) -> Result<Self, RuntimeError>
    where
        L: AsRef<str>,
        V: AsRef<str>,
    {
        Ok(Self {
            label: normalize_name(label.as_ref(), "Proton label")?,
            version: normalize_optional_text(
                version.as_ref().map(AsRef::as_ref),
                "Proton version",
            )?,
        })
    }

    fn normalize(&mut self) -> Result<(), RuntimeError> {
        self.label = normalize_name(&self.label, "Proton label")?;
        self.version = normalize_optional_text(self.version.as_deref(), "Proton version")?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwareInventory {
    pub schema_version: u32,
    pub captured_at_unix_seconds: u64,
    pub package_managers: SoftwareSection<Vec<PackageManagerInventory>>,
    pub tools: SoftwareSection<Vec<SoftwareTool>>,
    pub proton: SoftwareSection<Vec<ProtonInstallation>>,
}

impl SoftwareInventory {
    pub fn normalize(&mut self) -> Result<(), RuntimeError> {
        if self.schema_version != SOFTWARE_INVENTORY_SCHEMA_VERSION {
            return Err(invalid(format!(
                "unsupported software inventory schema {}; expected {}",
                self.schema_version, SOFTWARE_INVENTORY_SCHEMA_VERSION
            )));
        }

        normalize_section_message(&mut self.package_managers);
        normalize_section_message(&mut self.tools);
        normalize_section_message(&mut self.proton);

        let mut combined_package_records = 0_usize;
        if let Some(managers) = self.package_managers.value_mut() {
            for manager in managers.iter_mut() {
                manager.normalize()?;
                combined_package_records = combined_package_records
                    .checked_add(manager.packages.len())
                    .ok_or_else(|| invalid("combined package record count overflow"))?;
            }

            if combined_package_records > MAX_INSTALLED_PACKAGES {
                return Err(invalid(format!(
                    "combined package record limit exceeded: {combined_package_records} > {MAX_INSTALLED_PACKAGES}"
                )));
            }

            managers.sort_by_key(|manager| manager.kind);
            for pair in managers.windows(2) {
                if pair[0].kind == pair[1].kind {
                    return Err(invalid(format!(
                        "duplicate package manager {:?}",
                        pair[0].kind
                    )));
                }
            }
        }

        if let Some(tools) = self.tools.value_mut() {
            for tool in tools.iter_mut() {
                tool.normalize()?;
            }
            tools.sort_by_key(|tool| tool.id);
            for pair in tools.windows(2) {
                if pair[0].id == pair[1].id {
                    return Err(invalid(format!("duplicate software tool {:?}", pair[0].id)));
                }
            }
        }

        if let Some(proton) = self.proton.value_mut() {
            if proton.len() > MAX_PROTON_INSTALLATIONS {
                return Err(invalid(format!(
                    "Proton installation limit exceeded: {} > {}",
                    proton.len(),
                    MAX_PROTON_INSTALLATIONS
                )));
            }
            for installation in proton.iter_mut() {
                installation.normalize()?;
            }
            proton.sort_by(|left, right| {
                left.label
                    .cmp(&right.label)
                    .then_with(|| left.version.cmp(&right.version))
            });
            for pair in proton.windows(2) {
                if pair[0].label == pair[1].label {
                    return Err(invalid(format!(
                        "duplicate Proton installation '{}'",
                        pair[0].label
                    )));
                }
            }
        }

        Ok(())
    }

    pub fn validate(&self) -> Result<(), RuntimeError> {
        let mut normalized = self.clone();
        normalized.normalize()?;
        if normalized != *self {
            return Err(invalid("software inventory is not in canonical form"));
        }
        Ok(())
    }

    pub fn available_section_count(&self) -> usize {
        [
            self.package_managers.status_label(),
            self.tools.status_label(),
            self.proton.status_label(),
        ]
        .into_iter()
        .filter(|status| *status == "available")
        .count()
    }

    pub fn has_useful_data(&self) -> bool {
        self.available_section_count() > 0
    }
}

fn normalize_section_message<T>(section: &mut SoftwareSection<T>) {
    match section {
        SoftwareSection::Available { .. } => {}
        SoftwareSection::Unavailable { reason } => *reason = sanitize_message(reason),
        SoftwareSection::Failed { error } => *error = sanitize_message(error),
    }
}

fn normalize_name(value: &str, field: &str) -> Result<String, RuntimeError> {
    let normalized = normalize_display_text(value, field)?;
    if normalized.contains('/') || normalized.contains('\\') {
        return Err(invalid(format!("{field} cannot contain a filesystem path")));
    }
    Ok(normalized)
}

fn normalize_display_text(value: &str, field: &str) -> Result<String, RuntimeError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(invalid(format!("{field} cannot be empty")));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(invalid(format!("{field} must be a single printable line")));
    }
    Ok(truncate_utf8(trimmed, MAX_SOFTWARE_TEXT_BYTES))
}

fn normalize_optional_text(
    value: Option<&str>,
    field: &str,
) -> Result<Option<String>, RuntimeError> {
    value
        .map(|value| normalize_display_text(value, field))
        .transpose()
}

fn sanitize_message(value: &str) -> String {
    let sanitized = value
        .trim()
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>();
    let normalized = sanitized.split_whitespace().collect::<Vec<_>>().join(" ");
    let message = if normalized.is_empty() {
        "unspecified"
    } else {
        normalized.as_str()
    };
    truncate_utf8(message, MAX_SOFTWARE_TEXT_BYTES)
}

pub fn truncate_utf8(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }

    let mut end = max_bytes.min(value.len());
    while !value.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    value[..end].to_string()
}

fn invalid(message: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidConfiguration(message.into())
}
