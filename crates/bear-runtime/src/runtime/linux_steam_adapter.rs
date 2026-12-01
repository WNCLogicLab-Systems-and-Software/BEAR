use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::RuntimeError;
use super::known_application::KnownApplication;
use super::linux_software_probe::{ExecutableLocator, PathExecutableLocator, SoftwareCommand};
use super::software_inventory::SoftwareToolId;
use super::steam_inventory::{
    LaunchableSteamGame, SteamGameRecord, SteamInventory, SteamInventoryCompleteness,
    parse_steam_app_manifest,
};
use super::steam_vdf::{MAX_VDF_BYTES, VdfValue, parse_vdf};

pub const MAX_STEAM_LIBRARIES: usize = 64;
pub const MAX_STEAM_MANIFESTS_PER_LIBRARY: usize = 25_000;

pub trait SteamFileSystem: Send + Sync {
    fn trusted_steam_roots(&self) -> Vec<PathBuf>;
    fn read(&self, path: &Path) -> Result<Vec<u8>, RuntimeError>;
    fn read_dir_names(&self, path: &Path) -> Result<Vec<String>, RuntimeError>;
    fn is_dir(&self, path: &Path) -> bool;
}

pub struct HostSteamFileSystem;

impl SteamFileSystem for HostSteamFileSystem {
    fn trusted_steam_roots(&self) -> Vec<PathBuf> {
        let Some(home) = std::env::var_os("HOME") else {
            return Vec::new();
        };
        let home = PathBuf::from(home);
        let mut roots = vec![
            home.join(".local/share/Steam"),
            home.join(".steam/root"),
            home.join(".steam/steam"),
            home.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"),
        ];
        roots.sort();
        roots.dedup();
        roots
    }

    fn read(&self, path: &Path) -> Result<Vec<u8>, RuntimeError> {
        let metadata = fs::metadata(path).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!("Steam metadata unavailable: {error}"))
        })?;
        if metadata.len() > MAX_VDF_BYTES as u64 {
            return Err(RuntimeError::InvalidConfiguration(
                "steam_metadata:file_too_large".to_string(),
            ));
        }
        fs::read(path).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!("Steam metadata unreadable: {error}"))
        })
    }

    fn read_dir_names(&self, path: &Path) -> Result<Vec<String>, RuntimeError> {
        let entries = fs::read_dir(path).map_err(|error| {
            RuntimeError::ResourceUnavailable(format!("Steam library unreadable: {error}"))
        })?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| RuntimeError::IOError(error.to_string()))?;
            let name = entry.file_name().into_string().map_err(|_| {
                RuntimeError::ResourceUnavailable(
                    "Steam library contained a non-UTF-8 filename".to_string(),
                )
            })?;
            names.push(name);
            if names.len() > MAX_STEAM_MANIFESTS_PER_LIBRARY + 1024 {
                break;
            }
        }
        names.sort();
        Ok(names)
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteamIntegrationState {
    Ready,
    Incomplete,
    Unavailable,
}

impl SteamIntegrationState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Incomplete => "incomplete",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamScanResult {
    pub integration_state: SteamIntegrationState,
    pub library_count: usize,
    pub readable_library_count: usize,
    pub inventory: SteamInventory,
}

impl SteamScanResult {
    pub fn render_status(&self) -> String {
        format!(
            "STEAM INTEGRATION STATUS\nMetadata: {}\nLibraries: {}\nReadable: {}\nInventory: {}",
            self.integration_state.label(),
            self.library_count,
            self.readable_library_count,
            self.inventory.completeness().label()
        )
    }

    pub fn render_libraries(&self) -> String {
        format!(
            "STEAM LIBRARIES\nLibraries: {}\nReadable: {}\nUnavailable: {}\nInventory: {}\nPaths: hidden",
            self.library_count,
            self.readable_library_count,
            self.library_count
                .saturating_sub(self.readable_library_count),
            self.inventory.completeness().label()
        )
    }
}

pub struct SteamMetadataScanner {
    files: Box<dyn SteamFileSystem>,
}

impl Default for SteamMetadataScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl SteamMetadataScanner {
    pub fn new() -> Self {
        Self::with_files(Box::new(HostSteamFileSystem))
    }

    pub fn with_files(files: Box<dyn SteamFileSystem>) -> Self {
        Self { files }
    }

    pub fn scan(&self) -> SteamScanResult {
        let Some((_, library_bytes)) = self.read_trusted_library_config() else {
            return unavailable_scan();
        };

        let parsed = match parse_vdf(&library_bytes) {
            Ok(parsed) => parsed,
            Err(_) => return incomplete_scan(0, 0, Vec::new()),
        };
        let Some(libraries) = configured_library_paths(&parsed) else {
            return incomplete_scan(0, 0, Vec::new());
        };
        if libraries.is_empty() || libraries.len() > MAX_STEAM_LIBRARIES {
            return incomplete_scan(libraries.len(), 0, Vec::new());
        }

        let mut records = Vec::new();
        let mut readable_libraries = 0usize;
        let mut incomplete = false;

        for library in &libraries {
            let steamapps = library.join("steamapps");
            let names = match self.files.read_dir_names(&steamapps) {
                Ok(names) => names,
                Err(_) => {
                    incomplete = true;
                    continue;
                }
            };
            readable_libraries = readable_libraries.saturating_add(1);

            let manifests = names
                .into_iter()
                .filter_map(|name| manifest_filename_app_id(&name).map(|app_id| (name, app_id)))
                .collect::<Vec<_>>();
            if manifests.len() > MAX_STEAM_MANIFESTS_PER_LIBRARY {
                incomplete = true;
                continue;
            }

            for (name, app_id) in manifests {
                let path = steamapps.join(name);
                let bytes = match self.files.read(&path) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        incomplete = true;
                        continue;
                    }
                };
                let optimistic = match parse_steam_app_manifest(&bytes, app_id, true) {
                    Ok(record) => record,
                    Err(_) => {
                        incomplete = true;
                        continue;
                    }
                };
                let install_dir_exists = self
                    .files
                    .is_dir(&steamapps.join("common").join(optimistic.install_dir()));
                let record = if install_dir_exists {
                    optimistic
                } else {
                    match parse_steam_app_manifest(&bytes, app_id, false) {
                        Ok(record) => record,
                        Err(_) => {
                            incomplete = true;
                            continue;
                        }
                    }
                };
                records.push(record);
            }
        }

        let requested_completeness = if incomplete {
            SteamInventoryCompleteness::Incomplete
        } else {
            SteamInventoryCompleteness::Complete
        };
        let inventory = SteamInventory::new(requested_completeness, records);
        let integration_state = if inventory.completeness() == SteamInventoryCompleteness::Complete
        {
            SteamIntegrationState::Ready
        } else {
            SteamIntegrationState::Incomplete
        };

        SteamScanResult {
            integration_state,
            library_count: libraries.len(),
            readable_library_count: readable_libraries,
            inventory,
        }
    }

    fn read_trusted_library_config(&self) -> Option<(PathBuf, Vec<u8>)> {
        self.files
            .trusted_steam_roots()
            .into_iter()
            .find_map(|root| {
                let path = root.join("steamapps/libraryfolders.vdf");
                self.files.read(&path).ok().map(|bytes| (root, bytes))
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchOutcome {
    pub process_id: u32,
}

pub trait TrustedLaunchProcess: Send + Sync {
    fn spawn(&self, executable: &Path, arguments: &[String]) -> Result<u32, RuntimeError>;
}

pub struct HostTrustedLaunchProcess;

impl TrustedLaunchProcess for HostTrustedLaunchProcess {
    fn spawn(&self, executable: &Path, arguments: &[String]) -> Result<u32, RuntimeError> {
        let child = Command::new(executable)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| {
                RuntimeError::ResourceUnavailable(format!(
                    "unable to start trusted Steam process: {error}"
                ))
            })?;
        Ok(child.id())
    }
}

pub struct TrustedSteamLauncher {
    locator: Box<dyn ExecutableLocator>,
    process: Box<dyn TrustedLaunchProcess>,
}

impl Default for TrustedSteamLauncher {
    fn default() -> Self {
        Self::new()
    }
}

impl TrustedSteamLauncher {
    pub fn new() -> Self {
        Self::with_sources(
            Box::new(PathExecutableLocator::new()),
            Box::new(HostTrustedLaunchProcess),
        )
    }

    pub fn with_sources(
        locator: Box<dyn ExecutableLocator>,
        process: Box<dyn TrustedLaunchProcess>,
    ) -> Self {
        Self { locator, process }
    }

    pub fn launch_application(
        &self,
        application: KnownApplication,
    ) -> Result<LaunchOutcome, RuntimeError> {
        match application {
            KnownApplication::Steam => {
                let executable = self.trusted_steam_executable()?;
                let process_id = self.process.spawn(&executable, &[])?;
                Ok(LaunchOutcome { process_id })
            }
        }
    }

    pub fn launch_game(&self, game: &LaunchableSteamGame) -> Result<LaunchOutcome, RuntimeError> {
        let executable = self.trusted_steam_executable()?;
        let arguments = vec!["-applaunch".to_string(), game.app_id().to_string()];
        let process_id = self.process.spawn(&executable, &arguments)?;
        Ok(LaunchOutcome { process_id })
    }

    fn trusted_steam_executable(&self) -> Result<PathBuf, RuntimeError> {
        self.locator
            .locate(SoftwareCommand::ToolVersion(SoftwareToolId::Steam))?
            .ok_or_else(|| {
                RuntimeError::ResourceUnavailable(
                    "trusted Steam executable is unavailable".to_string(),
                )
            })
    }
}

fn configured_library_paths(root: &VdfValue) -> Option<Vec<PathBuf>> {
    let libraries = root.get("libraryfolders")?.as_object()?;
    let mut numbered = libraries
        .iter()
        .filter_map(|(key, value)| key.parse::<u32>().ok().map(|index| (index, value)))
        .collect::<Vec<_>>();
    numbered.sort_by_key(|(index, _)| *index);

    let mut paths = Vec::new();
    for (_, value) in numbered {
        let object = value.as_object()?;
        let path = object
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("path"))?
            .1
            .as_str()?;
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return None;
        }
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    Some(paths)
}

fn manifest_filename_app_id(name: &str) -> Option<u32> {
    let value = name.strip_prefix("appmanifest_")?.strip_suffix(".acf")?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok().filter(|app_id| *app_id != 0)
}

fn unavailable_scan() -> SteamScanResult {
    SteamScanResult {
        integration_state: SteamIntegrationState::Unavailable,
        library_count: 0,
        readable_library_count: 0,
        inventory: SteamInventory::new(SteamInventoryCompleteness::Incomplete, Vec::new()),
    }
}

fn incomplete_scan(
    library_count: usize,
    readable_library_count: usize,
    records: Vec<SteamGameRecord>,
) -> SteamScanResult {
    SteamScanResult {
        integration_state: SteamIntegrationState::Incomplete,
        library_count,
        readable_library_count,
        inventory: SteamInventory::new(SteamInventoryCompleteness::Incomplete, records),
    }
}
