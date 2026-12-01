use std::path::{Path, PathBuf};

use super::capability_store::{load_json, save_json};

use super::error::RuntimeError;
use super::software_inventory::{MAX_SOFTWARE_CACHE_BYTES, SoftwareInventory};

pub trait SoftwareInventoryStore: Send + Sync {
    fn load(&self) -> Result<Option<SoftwareInventory>, RuntimeError>;
    fn save(&self, inventory: &SoftwareInventory) -> Result<(), RuntimeError>;
}

pub struct FileSoftwareInventoryStore {
    path: PathBuf,
}

impl FileSoftwareInventoryStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn from_state_directory(directory: impl AsRef<Path>) -> Self {
        Self::new(directory.as_ref().join("software_inventory.json"))
    }
}

impl SoftwareInventoryStore for FileSoftwareInventoryStore {
    fn load(&self) -> Result<Option<SoftwareInventory>, RuntimeError> {
        load_json(
            &self.path,
            MAX_SOFTWARE_CACHE_BYTES as usize,
            "software inventory cache",
            SoftwareInventory::validate,
        )
    }

    fn save(&self, inventory: &SoftwareInventory) -> Result<(), RuntimeError> {
        inventory.validate()?;
        save_json(
            &self.path,
            MAX_SOFTWARE_CACHE_BYTES as usize,
            "software inventory cache",
            inventory,
        )
    }
}
