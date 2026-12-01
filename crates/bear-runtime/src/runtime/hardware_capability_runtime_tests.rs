use std::sync::{Arc, Mutex};

use crate::runtime::capability_store::{ApprovedBudgetStore, CapabilityProfileStore};
use crate::runtime::error::RuntimeError;
use crate::runtime::hardware_capability::HardwareCapabilityProfile;
use crate::runtime::hardware_capability_runtime::{
    HardwareCapabilityAccess, HardwareCapabilityRuntimeService,
};
use crate::runtime::health::HealthStatus;
use crate::runtime::machine_profile::{
    BatteryInfo, CpuInfo, DisplayInfo, GpuInfo, HardwareFingerprint, MachineProfile, MemoryInfo,
    NetworkAdapter, PlatformInfo, ProfileSection, StorageDevice,
};
use crate::runtime::resource_budget::{ApprovedResourceBudget, BudgetResource};
use crate::runtime::service::RuntimeService;

const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Default)]
struct MemoryCapabilityStore {
    value: Arc<Mutex<Option<HardwareCapabilityProfile>>>,
    load_error: Arc<Mutex<Option<String>>>,
}

impl CapabilityProfileStore for MemoryCapabilityStore {
    fn load(&self) -> Result<Option<HardwareCapabilityProfile>, RuntimeError> {
        if let Some(error) = self.load_error.lock().unwrap().clone() {
            return Err(RuntimeError::IOError(error));
        }
        Ok(self.value.lock().unwrap().clone())
    }

    fn save(&self, value: &HardwareCapabilityProfile) -> Result<(), RuntimeError> {
        *self.value.lock().unwrap() = Some(value.clone());
        Ok(())
    }
}

#[derive(Clone, Default)]
struct MemoryApprovedStore {
    value: Arc<Mutex<Option<ApprovedResourceBudget>>>,
    load_error: Arc<Mutex<Option<String>>>,
    fail_save: Arc<Mutex<bool>>,
}

impl ApprovedBudgetStore for MemoryApprovedStore {
    fn load(&self) -> Result<Option<ApprovedResourceBudget>, RuntimeError> {
        if let Some(error) = self.load_error.lock().unwrap().clone() {
            return Err(RuntimeError::IOError(error));
        }
        Ok(self.value.lock().unwrap().clone())
    }

    fn save(&self, value: &ApprovedResourceBudget) -> Result<(), RuntimeError> {
        if *self.fail_save.lock().unwrap() {
            return Err(RuntimeError::IOError("fixture save failure".to_string()));
        }
        *self.value.lock().unwrap() = Some(value.clone());
        Ok(())
    }
}

fn machine(identity: &str, memory_gib: u64) -> MachineProfile {
    machine_at(identity, memory_gib, 100)
}

fn machine_at(identity: &str, memory_gib: u64, captured_at: u64) -> MachineProfile {
    MachineProfile {
        schema_version: 1,
        captured_at_unix_seconds: captured_at,
        fingerprint: HardwareFingerprint::from_identifiers([identity]),
        platform: ProfileSection::available(PlatformInfo {
            os_name: "Kubuntu".to_string(),
            os_version: None,
            kernel_release: "fixture".to_string(),
            architecture: "x86_64".to_string(),
            desktop_environment: None,
            session_type: None,
        }),
        cpu: ProfileSection::available(CpuInfo {
            model: "fixture".to_string(),
            physical_packages: Some(1),
            physical_cores: Some(4),
            logical_processors: 8,
            max_mhz: None,
        }),
        memory: ProfileSection::available(MemoryInfo {
            total_bytes: memory_gib * GIB,
            available_bytes: memory_gib * GIB,
        }),
        gpus: ProfileSection::available(vec![GpuInfo {
            name: "fixture GPU".to_string(),
            vendor_id: None,
            device_id: None,
            driver: Some("fixture".to_string()),
            dedicated_memory_bytes: Some(8 * GIB),
        }]),
        storage: ProfileSection::available(vec![StorageDevice {
            kernel_name: "fixture0".to_string(),
            model: None,
            transport: None,
            size_bytes: 512 * GIB,
            rotational: Some(false),
            removable: false,
            mount_points: Vec::new(),
        }]),
        batteries: ProfileSection::<Vec<BatteryInfo>>::available(Vec::new()),
        displays: ProfileSection::<Vec<DisplayInfo>>::unavailable("not needed"),
        network: ProfileSection::available(vec![NetworkAdapter {
            name: "eth0".to_string(),
            kind: "ethernet".to_string(),
            operational_state: "up".to_string(),
            speed_mbps: Some(1_000),
        }]),
    }
}

#[test]
fn first_derivation_creates_capability_workloads_and_pending_proposal() {
    let service = HardwareCapabilityRuntimeService::new(
        Box::new(MemoryCapabilityStore::default()),
        Box::new(MemoryApprovedStore::default()),
        None,
    );

    service
        .derive_from_machine(&machine("first", 16), 200)
        .unwrap();

    assert!(service.capability_profile().is_ok());
    assert!(service.workload_assessments().is_ok());
    assert!(service.proposal().unwrap().is_some());
    assert!(service.approved_budget().unwrap().is_none());
}

#[test]
fn approval_is_persisted_before_becoming_authoritative() {
    let approved_store = MemoryApprovedStore::default();
    let inspect = approved_store.clone();
    let service = HardwareCapabilityRuntimeService::new(
        Box::new(MemoryCapabilityStore::default()),
        Box::new(approved_store),
        None,
    );
    service
        .derive_from_machine(&machine("first", 16), 200)
        .unwrap();

    let approved = service.approve_proposal(201, "approved by user").unwrap();

    assert_eq!(inspect.load().unwrap(), Some(approved.clone()));
    assert_eq!(service.approved_budget().unwrap(), Some(approved));
    assert!(service.proposal().unwrap().is_none());
}

#[test]
fn failed_persistence_does_not_publish_new_authority() {
    let approved_store = MemoryApprovedStore::default();
    *approved_store.fail_save.lock().unwrap() = true;
    let service = HardwareCapabilityRuntimeService::new(
        Box::new(MemoryCapabilityStore::default()),
        Box::new(approved_store),
        None,
    );
    service
        .derive_from_machine(&machine("first", 16), 200)
        .unwrap();

    assert!(service.approve_proposal(201, "approval").is_err());
    assert!(service.approved_budget().unwrap().is_none());
    assert!(service.proposal().unwrap().is_some());
}

#[test]
fn pending_override_does_not_mutate_existing_approval() {
    let service = HardwareCapabilityRuntimeService::new(
        Box::new(MemoryCapabilityStore::default()),
        Box::new(MemoryApprovedStore::default()),
        None,
    );
    service
        .derive_from_machine(&machine("first", 16), 200)
        .unwrap();
    let original = service.approve_proposal(201, "initial").unwrap();

    service
        .derive_from_machine(&machine("replacement", 32), 300)
        .unwrap();
    service.set_override(BudgetResource::Cpu, 4).unwrap();

    assert_eq!(service.approved_budget().unwrap(), Some(original));
    assert_eq!(
        service
            .proposal()
            .unwrap()
            .unwrap()
            .effective_values()
            .cpu_units,
        Some(4)
    );
}

#[test]
fn hardware_change_preserves_old_approval_and_creates_replacement_proposal() {
    let service = HardwareCapabilityRuntimeService::new(
        Box::new(MemoryCapabilityStore::default()),
        Box::new(MemoryApprovedStore::default()),
        None,
    );
    service
        .derive_from_machine(&machine("first", 16), 200)
        .unwrap();
    let original = service.approve_proposal(201, "initial").unwrap();

    service
        .derive_from_machine(&machine("replacement", 32), 300)
        .unwrap();

    assert_eq!(service.approved_budget().unwrap(), Some(original));
    assert!(service.proposal().unwrap().is_some());
}

#[test]
fn same_hardware_with_fresh_capture_reuses_existing_approval() {
    let service = HardwareCapabilityRuntimeService::new(
        Box::new(MemoryCapabilityStore::default()),
        Box::new(MemoryApprovedStore::default()),
        None,
    );
    service
        .derive_from_machine(&machine_at("same", 16, 100), 200)
        .unwrap();
    let original = service.approve_proposal(201, "initial").unwrap();

    service
        .derive_from_machine(&machine_at("same", 16, 999), 1_000)
        .unwrap();

    assert_eq!(service.approved_budget().unwrap(), Some(original));
    assert!(service.proposal().unwrap().is_none());
}

#[test]
fn rejection_preserves_existing_approval() {
    let service = HardwareCapabilityRuntimeService::new(
        Box::new(MemoryCapabilityStore::default()),
        Box::new(MemoryApprovedStore::default()),
        None,
    );
    service
        .derive_from_machine(&machine("first", 16), 200)
        .unwrap();
    let original = service.approve_proposal(201, "initial").unwrap();
    service
        .derive_from_machine(&machine("replacement", 32), 300)
        .unwrap();

    assert!(service.reject_proposal("user_rejected").unwrap());
    assert_eq!(service.approved_budget().unwrap(), Some(original));
    assert!(service.proposal().unwrap().is_none());
}

#[test]
fn reload_restores_approved_budget_without_inventing_pending_authority() {
    let capability_store = MemoryCapabilityStore::default();
    let approved_store = MemoryApprovedStore::default();
    let first = HardwareCapabilityRuntimeService::new(
        Box::new(capability_store.clone()),
        Box::new(approved_store.clone()),
        None,
    );
    first
        .derive_from_machine(&machine("first", 16), 200)
        .unwrap();
    let approved = first.approve_proposal(201, "initial").unwrap();

    let second = HardwareCapabilityRuntimeService::new(
        Box::new(capability_store),
        Box::new(approved_store),
        None,
    );
    second.reload().unwrap();

    assert_eq!(second.approved_budget().unwrap(), Some(approved));
    assert!(second.proposal().unwrap().is_none());
}

#[test]
fn corrupt_approved_store_starts_degraded_with_zero_authority() {
    let capability_store = MemoryCapabilityStore::default();
    let approved_store = MemoryApprovedStore::default();
    *approved_store.load_error.lock().unwrap() = Some("corrupt approval".to_string());
    let mut service = HardwareCapabilityRuntimeService::new(
        Box::new(capability_store),
        Box::new(approved_store),
        None,
    );

    service.initialize().unwrap();

    assert_eq!(service.health(), HealthStatus::Degraded);
    assert!(service.approved_budget().unwrap().is_none());
    assert!(
        service
            .load_warning()
            .unwrap()
            .unwrap()
            .contains("executable authority is zero")
    );
}
