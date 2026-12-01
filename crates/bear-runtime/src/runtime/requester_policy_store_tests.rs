use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use crate::runtime::authorization::AuthorizationDecision;
use crate::runtime::capability::Capability;
use crate::runtime::capability_manager::{CapabilityManager, CapabilityRequest};
use crate::runtime::capability_store::{
    DurableRequesterPolicyState, DurableServiceRequesterPolicy, FileRequesterPolicyStore,
    MAX_CAPABILITY_RECORD_BYTES, REQUESTER_POLICY_STORE_SCHEMA_VERSION, RequesterPolicyStore,
};
use crate::runtime::grant_scope::{GrantLimits, ResourceScope};
use crate::runtime::operation_registry::OperationId;
use crate::runtime::permission::{Permission, PermissionSet};
use crate::runtime::requester_identity::RequesterIdentityError;
use crate::runtime::requester_policy::{RequesterPolicy, RiskTier};
use crate::runtime::resource_manager::ResourceManager;

fn isolated_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "workbenchos-requester-policy-store-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}

fn durable_state() -> DurableRequesterPolicyState {
    DurableRequesterPolicyState {
        schema_version: REQUESTER_POLICY_STORE_SCHEMA_VERSION,
        services: vec![DurableServiceRequesterPolicy {
            requester_uid: "bear-requester-7".to_string(),
            display_name: "AISystemService".to_string(),
            permissions: vec!["READ".to_string(), "NETWORK".to_string()],
            max_risk: "Elevated".to_string(),
            auto_authorize_low_risk: true,
            can_create_children: true,
            policy_version: 3,
        }],
    }
}

#[test]
fn requester_policy_store_round_trips_durable_service_identity_and_policy() {
    let root = isolated_root("round-trip");
    let store = FileRequesterPolicyStore::from_state_directory(&root);
    let expected = durable_state();

    store.save(&expected).unwrap();

    assert_eq!(store.load().unwrap(), Some(expected));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn requester_policy_store_missing_record_restores_no_authority() {
    let root = isolated_root("missing");
    let store = FileRequesterPolicyStore::from_state_directory(&root);

    assert_eq!(store.load().unwrap(), None);

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn requester_policy_store_uses_private_unix_permissions() {
    let root = isolated_root("permissions");
    let store = FileRequesterPolicyStore::from_state_directory(&root);

    store.save(&durable_state()).unwrap();

    let mode = fs::metadata(root.join("requester_policy_store.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0);

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn requester_policy_store_rejects_symlink_record() {
    let root = isolated_root("symlink");
    let target = root.join("target.json");
    let record = root.join("requester_policy_store.json");
    fs::write(&target, serde_json::to_vec(&durable_state()).unwrap()).unwrap();
    symlink(&target, &record).unwrap();

    let error = FileRequesterPolicyStore::from_state_directory(&root)
        .load()
        .unwrap_err();
    assert!(error.to_string().contains("symbolic link"));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn requester_policy_store_rejects_corrupt_and_oversized_records() {
    let root = isolated_root("corrupt-oversized");
    let path = root.join("requester_policy_store.json");
    let store = FileRequesterPolicyStore::from_state_directory(&root);

    fs::write(&path, "not-json").unwrap();
    assert!(store.load().unwrap_err().to_string().contains("invalid"));

    fs::write(&path, vec![b'x'; MAX_CAPABILITY_RECORD_BYTES + 1]).unwrap();
    assert!(store.load().unwrap_err().to_string().contains("exceeds"));

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn requester_policy_store_rejects_zero_policy_version_fail_closed() {
    let root = isolated_root("invalid-policy-version");
    let store = FileRequesterPolicyStore::from_state_directory(&root);
    let mut invalid = durable_state();
    invalid.services[0].policy_version = 0;

    assert!(store.save(&invalid).is_err());

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn requester_policy_store_restart_restores_service_policy_but_zero_temporary_authority() {
    let root = isolated_root("restart");
    let store = FileRequesterPolicyStore::from_state_directory(&root);
    let resources = ResourceManager::new();
    let mut before = CapabilityManager::new();

    let service = before
        .register_service_requester("AISystemService")
        .unwrap();
    before
        .register_requester_policy(RequesterPolicy {
            requester_uid: service.requester_uid.clone(),
            permissions: PermissionSet::from_slice(&[Permission::Read, Permission::Write]),
            max_risk: RiskTier::Elevated,
            auto_authorize_low_risk: true,
            can_create_children: true,
            policy_version: 3,
        })
        .unwrap();

    let worker = before
        .register_worker_requester(&service.requester_uid, "qwen-worker")
        .unwrap();
    let _task = before
        .register_task_requester(&worker.requester_uid, "task-001")
        .unwrap();

    before.register_capability(Capability::new(
        "workspace.read",
        "Workspace Read",
        "Read workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Read]),
        vec![],
    ));
    before.register_capability(Capability::new(
        "workspace.write",
        "Workspace Write",
        "Mutate workspace state",
        "WorkspaceService",
        PermissionSet::from_slice(&[Permission::Write]),
        vec![],
    ));

    let read_decision = before
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: service.requester_uid.clone(),
                requester_instance_uid: service.instance_uid.clone(),
                capability_id: "workspace.read".to_string(),
                operation_id: OperationId::CapabilityShow,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:bear".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &resources,
        )
        .unwrap();
    assert_eq!(read_decision, AuthorizationDecision::Allow);

    let write_decision = before
        .request_typed_capability(
            CapabilityRequest {
                requester_uid: service.requester_uid.clone(),
                requester_instance_uid: service.instance_uid.clone(),
                capability_id: "workspace.write".to_string(),
                operation_id: OperationId::ProjectSet,
                resource_scope: ResourceScope::exact(
                    "workspace".to_string(),
                    "project:bear".to_string(),
                )
                .unwrap(),
                limits: GrantLimits {
                    ttl_seconds: 60,
                    max_uses: 1,
                },
            },
            &resources,
        )
        .unwrap();
    assert!(matches!(
        write_decision,
        AuthorizationDecision::RequiresApproval(_)
    ));
    assert_eq!(before.active_grants_count(), 1);
    assert_eq!(before.pending_approvals_count(), 1);

    before.persist_service_requesters(&store).unwrap();

    let mut after = CapabilityManager::new();
    after.restore_service_requesters(&store).unwrap();

    assert_eq!(after.active_grants_count(), 0);
    assert_eq!(after.pending_approvals_count(), 0);

    let old_worker_result = after.register_task_requester(&worker.requester_uid, "must-not-exist");
    assert!(matches!(
        old_worker_result,
        Err(
            crate::runtime::capability_manager::RequesterRegistrationError::Identity(
                RequesterIdentityError::ParentNotFound
            )
        )
    ));

    let restored_worker = after
        .register_worker_requester(&service.requester_uid, "fresh-worker")
        .expect("durable service identity must survive restart");
    after
        .register_requester_policy(RequesterPolicy {
            requester_uid: restored_worker.requester_uid,
            permissions: PermissionSet::from_slice(&[Permission::Read]),
            max_risk: RiskTier::Low,
            auto_authorize_low_risk: false,
            can_create_children: false,
            policy_version: 1,
        })
        .expect("durable parent service policy must survive restart");

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn requester_policy_restore_is_atomic_and_fails_closed_on_semantic_corruption() {
    let root = isolated_root("atomic-corruption");
    let store = FileRequesterPolicyStore::from_state_directory(&root);
    let valid_requester_uid = "bear-requester-valid".to_string();
    let state = DurableRequesterPolicyState {
        schema_version: REQUESTER_POLICY_STORE_SCHEMA_VERSION,
        services: vec![
            DurableServiceRequesterPolicy {
                requester_uid: valid_requester_uid.clone(),
                display_name: "ValidService".to_string(),
                permissions: vec!["READ".to_string()],
                max_risk: "Low".to_string(),
                auto_authorize_low_risk: false,
                can_create_children: true,
                policy_version: 1,
            },
            DurableServiceRequesterPolicy {
                requester_uid: "bear-requester-corrupt".to_string(),
                display_name: "CorruptService".to_string(),
                permissions: vec!["NOT_A_PERMISSION".to_string()],
                max_risk: "Low".to_string(),
                auto_authorize_low_risk: false,
                can_create_children: true,
                policy_version: 1,
            },
        ],
    };
    store.save(&state).unwrap();

    let mut manager = CapabilityManager::new();
    assert!(manager.restore_service_requesters(&store).is_err());

    let restored_parent =
        crate::runtime::requester_identity::RequesterUid::from_raw(valid_requester_uid);
    let child = manager.register_worker_requester(&restored_parent, "must-not-exist");
    assert!(matches!(
        child,
        Err(
            crate::runtime::capability_manager::RequesterRegistrationError::Identity(
                RequesterIdentityError::ParentNotFound
            )
        )
    ));

    fs::remove_dir_all(root).unwrap();
}
