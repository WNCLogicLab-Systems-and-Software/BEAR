#[cfg(test)]
mod tests {
    use crate::runtime::authorization::AuthorizationDecision;
    use crate::runtime::capability::Capability;
    use crate::runtime::capability_manager::CapabilityManager;
    use crate::runtime::capability_registry::CapabilityRegistry;
    use crate::runtime::error::RuntimeError;
    use crate::runtime::events::{EventListener, RuntimeEvent};
    use crate::runtime::grant_scope::{GrantLimits, ResourceScope};
    use crate::runtime::health::HealthStatus;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::operation_registry::OperationId;
    use crate::runtime::permission::{Permission, PermissionSet};
    use crate::runtime::requester_policy::{RequesterPolicy, RiskTier};
    use crate::runtime::resource_manager::ResourceManager;
    use crate::runtime::resource_request::ResourceAllocation;
    use crate::runtime::resources::ResourceType;
    use crate::runtime::service::RuntimeService;
    use std::any::Any;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockEventListener {
        events: Arc<Mutex<Vec<RuntimeEvent>>>,
    }

    impl EventListener for MockEventListener {
        fn on_event(&self, event: &RuntimeEvent) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    struct CompatibilityService;

    impl RuntimeService for CompatibilityService {
        fn as_any(&self) -> &(dyn Any + 'static) {
            self
        }

        fn as_any_mut(&mut self) -> &mut (dyn Any + 'static) {
            self
        }

        fn initialize(&mut self) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn shutdown(&mut self) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn health(&self) -> HealthStatus {
            HealthStatus::Healthy
        }

        fn name(&self) -> &'static str {
            "CompatibilityService"
        }
    }

    #[test]
    fn runtime_registration_mints_one_bear_service_identity_in_owned_manager() {
        let mut runtime = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        runtime.register(Box::new(CompatibilityService));

        let first = runtime
            .capability_manager()
            .service_requester_identity("CompatibilityService")
            .expect("runtime registration must mint a BEAR-owned identity");
        runtime.register(Box::new(CompatibilityService));
        let second = runtime
            .capability_manager()
            .service_requester_identity("CompatibilityService")
            .expect("repeat registration must not create ambiguous identities");

        assert_eq!(first.requester_uid, second.requester_uid);
        assert_eq!(first.instance_uid, second.instance_uid);
    }

    #[test]
    fn capability_registration_test() {
        let mut registry = CapabilityRegistry::new();
        let cap = Capability::new(
            "filesystem.read",
            "Filesystem Read",
            "Read workspace files",
            "StorageService",
            PermissionSet::from_slice(&[Permission::Read]),
            vec![],
        );

        registry.register(cap);
        assert!(registry.contains("filesystem.read"));
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn capability_lookup_test() {
        let mut registry = CapabilityRegistry::new();
        let cap = Capability::new(
            "gpu.compute",
            "GPU Compute",
            "Accelerate matrix math",
            "HardwareService",
            PermissionSet::from_slice(&[Permission::Hardware]),
            vec![ResourceAllocation::new(ResourceType::GPU, 2048)],
        );

        registry.register(cap);

        let queried = registry.get("gpu.compute").unwrap();
        assert_eq!(queried.name(), "GPU Compute");
        assert_eq!(queried.owner_service(), "HardwareService");
        assert!(queried.permissions().has(Permission::Hardware));

        let by_owner = registry.list_by_owner("HardwareService");
        assert_eq!(by_owner.len(), 1);
        assert_eq!(by_owner[0].id(), "gpu.compute");
    }

    #[test]
    fn permission_validation_test() {
        let mut perms = PermissionSet::new();
        perms.add(Permission::Read);
        perms.add(Permission::Write);

        assert!(perms.has(Permission::Read));
        assert!(perms.has(Permission::Write));
        assert!(!perms.has(Permission::Execute));

        let required = PermissionSet::from_slice(&[Permission::Read]);
        assert!(perms.contains_all(&required));

        let ungranted = PermissionSet::from_slice(&[Permission::Execute]);
        assert!(!perms.contains_all(&ungranted));
    }

    #[test]
    fn legacy_effectful_capability_request_fails_closed_test() {
        let mut manager = CapabilityManager::new();
        let res_manager = ResourceManager::new();

        let requester = manager.register_service_requester("AIService").unwrap();
        manager
            .register_requester_policy(RequesterPolicy {
                requester_uid: requester.requester_uid,
                permissions: PermissionSet::from_slice(&[Permission::Write]),
                max_risk: RiskTier::Elevated,
                auto_authorize_low_risk: false,
                can_create_children: false,
                policy_version: 1,
            })
            .unwrap();

        manager.register_capability(Capability::new(
            "filesystem.write",
            "Filesystem Write",
            "Write results to workspace",
            "StorageService",
            PermissionSet::from_slice(&[Permission::Write]),
            vec![],
        ));

        let result = manager.request_capability(
            "AIService",
            "filesystem.write",
            "/research/results",
            &res_manager,
        );

        assert!(
            result.is_err(),
            "legacy free-form requests must not mint effectful authority"
        );
        assert_eq!(manager.active_grants_count(), 0);
        assert_eq!(manager.pending_approvals_count(), 1);
        assert!(!manager.has_active_grant("AIService", "filesystem.write"));
    }

    #[test]
    fn compatibility_crypto_legacy_bounded_read_uses_internal_bear_session() {
        let mut manager = CapabilityManager::new();
        let resources = ResourceManager::new();
        let requester = manager.register_service_requester("AIService").unwrap();
        manager
            .register_requester_policy(RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: PermissionSet::from_slice(&[Permission::Read]),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            })
            .unwrap();
        manager.register_capability(Capability::new(
            "filesystem.read",
            "Filesystem Read",
            "Read workspace files",
            "StorageService",
            PermissionSet::from_slice(&[Permission::Read]),
            vec![],
        ));

        let target = "workspace:file.txt";
        let delegation_uid = manager
            .request_capability("AIService", "filesystem.read", target, &resources)
            .expect("explicit low-risk policy should permit one bounded compatibility grant");
        let grant = manager
            .active_delegations_for_diagnostics()
            .into_iter()
            .find(|grant| grant.delegation_uid.as_str() == delegation_uid)
            .expect("returned compatibility delegation must be manager-owned");
        assert_eq!(grant.max_uses, 1);
        assert_eq!(grant.expires_at - grant.granted_at, 60);
        let first = manager.authorize_legacy_grant_use(&delegation_uid, "AIService", target);
        assert!(first.is_ok());
        let replay = manager.authorize_legacy_grant_use(&delegation_uid, "AIService", target);
        assert_eq!(
            replay.unwrap_err().reason,
            crate::runtime::authorization::AuthorizationDenialReason::GrantExhausted
        );
        let second_delegation_uid = manager
            .request_capability("AIService", "filesystem.read", target, &resources)
            .expect("a later request must receive its own exact delegation");
        assert_ne!(delegation_uid, second_delegation_uid);
    }

    #[test]
    fn legacy_wrapper_rejects_unregistered_or_unpolicyed_service_names() {
        let mut manager = CapabilityManager::new();
        let resources = ResourceManager::new();
        manager.register_capability(Capability::new(
            "filesystem.read",
            "Filesystem Read",
            "Read workspace files",
            "StorageService",
            PermissionSet::from_slice(&[Permission::Read]),
            vec![],
        ));

        assert!(
            manager
                .request_capability(
                    "model-supplied-service",
                    "filesystem.read",
                    "workspace:file.txt",
                    &resources,
                )
                .is_err()
        );
        manager
            .register_service_requester("registered-without-policy")
            .unwrap();
        assert!(
            manager
                .request_capability(
                    "registered-without-policy",
                    "filesystem.read",
                    "workspace:file.txt",
                    &resources,
                )
                .is_err()
        );
        assert_eq!(manager.active_grants_count(), 0);
    }

    #[test]
    fn deny_missing_capability_test() {
        // Scenario 2: AI requests unavailable capability -> Denied
        let mut manager = CapabilityManager::new();
        let res_manager = ResourceManager::new();

        let events = Arc::new(Mutex::new(Vec::new()));
        manager.add_event_listener(Box::new(MockEventListener {
            events: events.clone(),
        }));

        let res = manager.request_capability(
            "AIService",
            "nonexistent.capability",
            "execute",
            &res_manager,
        );
        assert!(res.is_err());

        let recorded = events.lock().unwrap();
        assert!(recorded.iter().any(|e| matches!(e, RuntimeEvent::CapabilityDenied { requester, capability_id, .. } if requester == "AIService" && capability_id == "nonexistent.capability")));
    }

    #[test]
    fn typed_capability_grant_can_be_revoked_test() {
        let mut manager = CapabilityManager::new();
        let res_manager = ResourceManager::new();

        let requester = manager
            .register_service_requester("revoke-test-service")
            .unwrap();

        manager
            .register_requester_policy(RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: PermissionSet::from_slice(&[Permission::Execute]),
                max_risk: RiskTier::High,
                auto_authorize_low_risk: false,
                can_create_children: false,
                policy_version: 1,
            })
            .unwrap();

        manager.register_capability(Capability::new(
            "terminal.execute",
            "Terminal Execute",
            "Run shell command",
            "ToolsService",
            PermissionSet::from_slice(&[Permission::Execute]),
            vec![],
        ));

        let request = crate::runtime::capability_manager::CapabilityRequest {
            requester_uid: requester.requester_uid.clone(),
            requester_instance_uid: requester.instance_uid.clone(),
            capability_id: "terminal.execute".to_string(),
            operation_id: OperationId::CapabilityShow,
            resource_scope: ResourceScope::exact("terminal".to_string(), "command:ls".to_string())
                .unwrap(),
            limits: GrantLimits {
                ttl_seconds: 60,
                max_uses: 1,
            },
        };

        let pending = match manager
            .request_typed_capability(request, &res_manager)
            .unwrap()
        {
            AuthorizationDecision::RequiresApproval(pending) => pending,
            other => panic!("expected approval requirement, got {other:?}"),
        };

        let grant = manager
            .approve_pending_capability(&pending, 1_800_000_000)
            .unwrap();

        assert!(manager.has_active_grant(requester.requester_uid.as_str(), "terminal.execute"));

        manager.revoke_grant(grant.delegation_uid.as_str()).unwrap();

        assert!(!manager.has_active_grant(requester.requester_uid.as_str(), "terminal.execute"));
        assert_eq!(manager.active_grants_count(), 0);
    }

    #[test]
    fn requester_shutdown_revokes_all_typed_grants_test() {
        let mut manager = CapabilityManager::new();
        let res_manager = ResourceManager::new();

        let requester = manager
            .register_service_requester("shutdown-revoke-service")
            .unwrap();

        manager
            .register_requester_policy(RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: PermissionSet::from_slice(&[Permission::Read]),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            })
            .unwrap();

        manager.register_capability(Capability::new(
            "filesystem.read",
            "Filesystem Read",
            "Read files",
            "StorageService",
            PermissionSet::from_slice(&[Permission::Read]),
            vec![],
        ));

        let request = crate::runtime::capability_manager::CapabilityRequest {
            requester_uid: requester.requester_uid.clone(),
            requester_instance_uid: requester.instance_uid,
            capability_id: "filesystem.read".to_string(),
            operation_id: OperationId::CapabilityShow,
            resource_scope: ResourceScope::exact("workspace".to_string(), "file.txt".to_string())
                .unwrap(),
            limits: GrantLimits {
                ttl_seconds: 60,
                max_uses: 1,
            },
        };

        let decision = manager
            .request_typed_capability(request, &res_manager)
            .unwrap();

        assert_eq!(decision, AuthorizationDecision::Allow);
        assert_eq!(manager.active_grants_count(), 1);

        manager.revoke_all_for_requester(&requester.requester_uid);

        assert_eq!(manager.active_grants_count(), 0);
    }

    #[test]
    fn typed_grant_dispatches_registration_and_grant_events_test() {
        let mut manager = CapabilityManager::new();
        let res_manager = ResourceManager::new();

        let events = Arc::new(Mutex::new(Vec::new()));
        manager.add_event_listener(Box::new(MockEventListener {
            events: events.clone(),
        }));

        let requester = manager
            .register_service_requester("event-dispatch-service")
            .unwrap();

        manager
            .register_requester_policy(RequesterPolicy {
                requester_uid: requester.requester_uid.clone(),
                permissions: PermissionSet::from_slice(&[Permission::Research]),
                max_risk: RiskTier::Low,
                auto_authorize_low_risk: true,
                can_create_children: false,
                policy_version: 1,
            })
            .unwrap();

        manager.register_capability(Capability::new(
            "research.search",
            "Research Search",
            "Search papers",
            "AIService",
            PermissionSet::from_slice(&[Permission::Research]),
            vec![],
        ));

        let request = crate::runtime::capability_manager::CapabilityRequest {
            requester_uid: requester.requester_uid,
            requester_instance_uid: requester.instance_uid,
            capability_id: "research.search".to_string(),
            operation_id: OperationId::CapabilityShow,
            resource_scope: ResourceScope::exact(
                "research".to_string(),
                "query:papers".to_string(),
            )
            .unwrap(),
            limits: GrantLimits {
                ttl_seconds: 60,
                max_uses: 1,
            },
        };

        let decision = manager
            .request_typed_capability(request, &res_manager)
            .unwrap();

        assert_eq!(decision, AuthorizationDecision::Allow);
        assert_eq!(manager.active_grants_count(), 1);

        let recorded = events.lock().unwrap();

        assert!(recorded.iter().any(|event| matches!(
            event,
            RuntimeEvent::CapabilityRegistered { capability_id, .. }
                if capability_id == "research.search"
        )));

        assert!(recorded.iter().any(|event| matches!(
            event,
            RuntimeEvent::CapabilityGranted { capability_id, .. }
                if capability_id == "research.search"
        )));
    }

    #[test]
    fn runtime_boot_capability_test() {
        let mut runtime = RuntimeManager::with_storage(Box::new(
            crate::runtime::database::TestStateStorage::default(),
        ));
        runtime.start_all();

        assert_eq!(runtime.system_status(), HealthStatus::Healthy);

        // Verify default system capabilities registered during boot
        let cap_reg = runtime.capability_manager().registry();
        assert!(cap_reg.contains("filesystem.read"));
        assert!(cap_reg.contains("filesystem.write"));
        assert!(cap_reg.contains("terminal.execute"));
        assert!(cap_reg.contains("python.execute"));
        assert!(cap_reg.contains("gpu.compute"));
        assert!(cap_reg.contains("model.load"));
        assert!(cap_reg.contains("research.search"));
        assert!(cap_reg.contains("network.access"));
        assert!(cap_reg.contains("storage.manage"));
        assert_eq!(cap_reg.len(), 9);
    }
}
