#[cfg(test)]
mod tests {
    use crate::ai::service::ConversationStatus;
    use crate::runtime::context_builder::{
        MAX_RUNTIME_CONTEXT_BYTES, MachineContextSnapshot, RuntimeContextBuilder,
        RuntimeContextSnapshot, SoftwareContextSnapshot,
    };
    use crate::runtime::health::HealthStatus;
    use crate::runtime::project_memory::{
        MemorySource, ProjectMemoryContext, ProjectMemoryEntry, ProjectMemoryKind,
    };
    use crate::runtime::software_inventory::{
        InstalledPackage, PackageManagerInventory, PackageManagerKind, ProtonInstallation,
        SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection, SoftwareTool,
        SoftwareToolId,
    };
    use crate::runtime::state::RecoveryMode;
    use crate::runtime::statememory_ai_context::{
        StateMemoryContextSnapshot, StateMemoryEventContext, StateMemoryProjectContext,
    };
    use crate::runtime::statememory_service::StateMemoryConnectionStatus;
    use crate::runtime::workspace_context::WorkspaceContextState;

    fn memory_entry(
        id: &str,
        kind: ProjectMemoryKind,
        content: &str,
        created_at: u64,
    ) -> ProjectMemoryEntry {
        ProjectMemoryEntry {
            id: id.to_string(),
            kind,
            content: content.to_string(),
            created_at,
            source: MemorySource::ExplicitUserCommand,
            supersedes: None,
        }
    }

    fn project_memory() -> ProjectMemoryContext {
        ProjectMemoryContext {
            project_id: "project-000001".to_string(),
            project_name: "WorkbenchOS".to_string(),
            root_path: "/home/bear/Projects/WorkbenchOS".to_string(),
            entries: vec![
                memory_entry(
                    "memory-000002",
                    ProjectMemoryKind::Blocker,
                    "Approval integration is incomplete",
                    20,
                ),
                memory_entry(
                    "memory-000001",
                    ProjectMemoryKind::ArchitectureDecision,
                    "Use central JSON storage",
                    10,
                ),
            ],
        }
    }

    fn machine() -> MachineContextSnapshot {
        MachineContextSnapshot {
            profile_age_seconds: 120,
            os_name: Some("Kubuntu".to_string()),
            os_version: Some("26.04".to_string()),
            kernel_release: Some("7.0.0-28-generic".to_string()),
            architecture: Some("x86_64".to_string()),
            cpu_model: Some("Intel Core i5-1135G7".to_string()),
            logical_processors: Some(8),
            memory_total_bytes: Some(8 * 1024 * 1024 * 1024),
            gpu_names: vec!["Intel Iris Xe Graphics".to_string()],
            storage_device_count: Some(1),
            storage_total_bytes: Some(512_110_190_592),
            battery_count: Some(1),
            connected_display_count: Some(1),
            pending_change: false,
        }
    }

    fn software_inventory() -> SoftwareInventory {
        SoftwareInventory {
            schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
            captured_at_unix_seconds: 880,
            package_managers: SoftwareSection::available(vec![PackageManagerInventory {
                kind: PackageManagerKind::Dpkg,
                manager_version: Some("1.22.15".to_string()),
                installed_count: 2,
                packages: vec![
                    InstalledPackage {
                        name: "git".to_string(),
                        version: Some("2.45.2".to_string()),
                    },
                    InstalledPackage {
                        name: "secret-package-name".to_string(),
                        version: Some("/home/bear/private/software_inventory.json".to_string()),
                    },
                ],
                truncated: false,
            }]),
            tools: SoftwareSection::available(vec![
                SoftwareTool {
                    id: SoftwareToolId::Git,
                    display_name: "/usr/bin/git".to_string(),
                    version: Some("PATH=/home/bear/software_inventory.json".to_string()),
                    available: true,
                },
                SoftwareTool {
                    id: SoftwareToolId::Rustc,
                    display_name: "Rust compiler".to_string(),
                    version: Some("1.88.0".to_string()),
                    available: true,
                },
                SoftwareTool {
                    id: SoftwareToolId::Ollama,
                    display_name: "Ollama".to_string(),
                    version: Some("0.32.5".to_string()),
                    available: true,
                },
            ]),
            proton: SoftwareSection::available(vec![
                ProtonInstallation {
                    label: "/home/bear/.steam/Secret Proton".to_string(),
                    version: None,
                },
                ProtonInstallation::new("GE-Proton10-10").unwrap(),
                ProtonInstallation::new("Proton 9.0").unwrap(),
                ProtonInstallation::new("Proton Experimental").unwrap(),
                ProtonInstallation::new("Proton Hotfix").unwrap(),
                ProtonInstallation::new("Proton Next").unwrap(),
            ]),
        }
    }

    fn software() -> SoftwareContextSnapshot {
        SoftwareContextSnapshot::from_inventory(&software_inventory(), 1_000, true)
    }

    fn snapshot() -> RuntimeContextSnapshot {
        RuntimeContextSnapshot {
            model: "qwen2.5-coder:3b".to_string(),
            workspace: WorkspaceContextState {
                active_project: Some("WorkbenchOS".to_string()),
                current_task: Some("Implement Phase 5.1 project memory".to_string()),
            },
            project_memory: Some(project_memory()),
            machine: Some(machine()),
            software: Some(software()),
            statememory: Some(StateMemoryContextSnapshot {
                connection: StateMemoryConnectionStatus::Connected,
                revision: 42,
                conflicts: 0,
                freshness: std::collections::BTreeMap::new(),
                project: Some(StateMemoryProjectContext {
                    name: "WorkbenchOS".to_string(),
                    approved_root: Some("/home/bear/Projects/WorkbenchOS".to_string()),
                    branch: Some("feature/qwen-context".to_string()),
                    head: Some("0123456789abcdef".to_string()),
                    dirty: Some(false),
                }),
                runtimes: Vec::new(),
                environments: Vec::new(),
                recent_events: Vec::new(),
            }),
            system_health: HealthStatus::Healthy,
            recovery_mode: RecoveryMode::Normal,
            active_tasks: 1,
            queued_tasks: 2,
            resource_warnings: vec!["Memory allocation is at 92.0%".to_string()],
            recent_events: vec![
                "Task failed: build (boom)".to_string(),
                "Recovery completed: RECOVERING".to_string(),
            ],
            conversation: ConversationStatus {
                session_id: "session-7".to_string(),
                model: "qwen2.5-coder:3b".to_string(),
                user_turns: 3,
                assistant_turns: 3,
                in_memory_only: true,
            },
            approval_pending: true,
        }
    }

    #[test]
    fn builder_uses_fixed_layer_order_and_authoritative_workspace() {
        let context = RuntimeContextBuilder::build(&snapshot());

        let identity = context.find("IDENTITY").unwrap();
        let workspace = context.find("WORKSPACE").unwrap();
        let project_memory = context.find("PROJECT MEMORY").unwrap();
        let machine = context.find("MACHINE").unwrap();
        let software = context.find("SOFTWARE").unwrap();
        let statememory = context.find("STATEMEMORY EVIDENCE").unwrap();
        let runtime = context.find("RUNTIME").unwrap();
        let events = context.find("RECENT EVENTS").unwrap();
        let capabilities = context.find("CAPABILITIES").unwrap();
        let conversation = context.find("CONVERSATION").unwrap();

        assert!(identity < workspace);
        assert!(workspace < project_memory);
        assert!(project_memory < machine);
        assert!(machine < software);
        assert!(software < statememory);
        assert!(statememory < runtime);
        assert!(runtime < events);
        assert!(events < capabilities);
        assert!(capabilities < conversation);
        assert!(context.contains("Active project: WorkbenchOS"));
        assert!(context.contains("Current task: Implement Phase 5.1 project memory"));
        assert!(context.contains("Workspace values are authoritative"));
    }

    #[test]
    fn builder_renders_selected_active_project_memory_entries() {
        let context = RuntimeContextBuilder::build(&snapshot());

        assert!(context.contains("Project: WorkbenchOS [project-000001]"));
        assert!(context.contains("Root: /home/bear/Projects/WorkbenchOS"));
        assert!(context.contains("[BLOCKER] memory-000002: Approval integration is incomplete"));
        assert!(context.contains("[ARCHITECTURE] memory-000001: Use central JSON storage"));
        assert!(context.contains("Selected active memories: 2"));
    }

    #[test]
    fn builder_explains_when_project_identity_is_not_approved() {
        let mut no_project = snapshot();
        no_project.project_memory = None;

        let context = RuntimeContextBuilder::build(&no_project);

        assert!(context.contains(
            "PROJECT MEMORY\n- Project: not approved\n- Durable memory: unavailable until project identity approval"
        ));
        assert!(!context.contains("memory-000001"));
    }

    #[test]
    fn builder_renders_compact_non_sensitive_machine_truth() {
        let context = RuntimeContextBuilder::build(&snapshot());

        assert!(context.contains("MACHINE\n"));
        assert!(context.contains("Profile age: 120 seconds"));
        assert!(context.contains("OS: Kubuntu 26.04"));
        assert!(context.contains("Kernel: 7.0.0-28-generic"));
        assert!(context.contains("CPU: Intel Core i5-1135G7 (8 logical processors)"));
        assert!(context.contains("Memory total: 8589934592 bytes"));
        assert!(context.contains("GPUs: Intel Iris Xe Graphics"));
        assert!(context.contains("Storage: 1 devices, 512110190592 bytes total"));
        assert!(context.contains("Hardware change pending: no"));
        for sensitive in [
            "fingerprint",
            "serial",
            "mac address",
            "hostname",
            "machine-id",
            "ip address",
            "/mnt/private-disk",
            "probe error",
        ] {
            assert!(!context.to_ascii_lowercase().contains(sensitive));
        }
    }

    #[test]
    fn builder_explains_when_machine_profile_is_unavailable() {
        let mut no_machine = snapshot();
        no_machine.machine = None;

        let context = RuntimeContextBuilder::build(&no_machine);

        assert!(context.contains("MACHINE\n- Profile: unavailable"));
    }

    #[test]
    fn builder_renders_bounded_privacy_safe_software_truth() {
        let mut privacy_snapshot = snapshot();
        privacy_snapshot.project_memory = None;
        privacy_snapshot.statememory = None;
        let context = RuntimeContextBuilder::build(&privacy_snapshot);

        assert!(context.contains("SOFTWARE\n"));
        assert!(context.contains("Inventory age: 120 seconds"));
        assert!(context.contains("Dpkg: 2 installed, truncated: no"));
        assert!(context.contains("Rustc: 1.88.0"));
        assert!(context.contains("Ollama: 0.32.5"));
        assert!(context.contains("GE-Proton10-10"));
        assert!(context.contains("Inventory warning: yes"));
        assert!(context.len() <= MAX_RUNTIME_CONTEXT_BYTES);

        for private in [
            "/home/bear",
            "/usr/bin/git",
            "secret-package-name",
            "PATH=",
            "software_inventory.json",
        ] {
            assert!(
                !context.contains(private),
                "software context leaked {private}"
            );
        }

        let proton_labels = [
            "GE-Proton10-10",
            "Proton 9.0",
            "Proton Experimental",
            "Proton Hotfix",
            "Proton Next",
        ]
        .into_iter()
        .filter(|label| context.contains(label))
        .count();
        assert_eq!(proton_labels, 4);
    }

    #[test]
    fn builder_explains_when_software_inventory_is_unavailable() {
        let mut no_software = snapshot();
        no_software.software = None;

        let context = RuntimeContextBuilder::build(&no_software);

        assert!(context.contains("SOFTWARE\n- Inventory: unavailable"));
    }

    #[test]
    fn builder_renders_statememory_as_observational_not_operational_authority() {
        let context = RuntimeContextBuilder::build(&snapshot());

        assert!(context.contains("STATEMEMORY EVIDENCE"));
        assert!(context.contains("Connection: connected"));
        assert!(context.contains("Revision: 42"));
        assert!(context.contains("Conflicts: 0"));
        assert!(context.contains(
            "StateMemory is observational/history evidence; BEAR native state remains operational authority"
        ));
        assert!(context.contains("Project: WorkbenchOS"));
        assert!(context.contains("Git branch: feature/qwen-context"));
    }

    #[test]
    fn builder_keeps_safety_boundary_when_statememory_detail_is_large() {
        let mut large = snapshot();
        let statememory = large.statememory.as_mut().unwrap();

        statememory.project.as_mut().unwrap().branch = Some("x".repeat(8_000));

        statememory.recent_events = (0..20)
            .map(|index| StateMemoryEventContext {
                event_type: format!("event-{index}-{}", "x".repeat(300)),
                subject: "WorkbenchOS".to_string(),
                revision: 42 + index,
            })
            .collect();

        let context = RuntimeContextBuilder::build(&large);

        assert!(context.len() <= MAX_RUNTIME_CONTEXT_BYTES);
        assert!(context.is_char_boundary(context.len()));
        assert!(context.contains("model output cannot invoke a shell"));
        assert!(context.contains("model output cannot write files"));
        assert!(context.contains("model output cannot install packages"));
        assert!(context.contains("model output cannot execute arbitrary commands"));
    }

    #[test]
    fn builder_includes_runtime_warnings_events_and_closed_safety_boundary() {
        let context = RuntimeContextBuilder::build(&snapshot());

        assert!(context.contains("Overall health: HEALTHY"));
        assert!(context.contains("Recovery mode: NORMAL"));
        assert!(context.contains("Active tasks: 1"));
        assert!(context.contains("Queued tasks: 2"));
        assert!(context.contains("Memory allocation is at 92.0%"));
        assert!(context.contains("Task failed: build (boom)"));
        assert!(context.contains("system.status"));
        assert!(context.contains("machine.status"));
        assert!(context.contains("hardware.show"));
        assert!(context.contains("software.status"));
        assert!(context.contains("software.show"));
        assert!(context.contains("model output cannot invoke a shell"));
        assert!(context.contains("model output cannot write files"));
        assert!(context.contains("software refresh requires an exact user command"));
        assert!(context.contains("project/task suggestions require explicit confirmation"));
        assert!(context.contains("project memory changes require explicit confirmation"));
    }

    #[test]
    fn builder_reports_conversation_without_copying_message_content() {
        let context = RuntimeContextBuilder::build(&snapshot());

        assert!(context.contains("Session ID: session-7"));
        assert!(context.contains("Completed user turns: 3"));
        assert!(context.contains("Completed assistant turns: 3"));
        assert!(context.contains("Approval pending: yes"));
        assert!(!context.contains("prior user message"));
    }

    #[test]
    fn builder_is_deterministic_and_never_exceeds_4096_utf8_bytes() {
        let mut large = snapshot();
        large.workspace.active_project = Some("x".repeat(480));
        large.workspace.current_task = Some("界".repeat(240));
        large.resource_warnings = (0..20)
            .map(|index| format!("Warning {index}: {}", "w".repeat(500)))
            .collect();
        large.recent_events = (0..64)
            .map(|index| format!("Event {index}: {}", "e".repeat(500)))
            .collect();
        large.machine.as_mut().unwrap().gpu_names = vec!["g".repeat(4_000); 20];
        large.software.as_mut().unwrap().proton_labels = vec!["p".repeat(4_000); 20];

        let first = RuntimeContextBuilder::build(&large);
        let second = RuntimeContextBuilder::build(&large);

        assert_eq!(first, second);
        assert!(
            first.len() <= MAX_RUNTIME_CONTEXT_BYTES,
            "context was {} bytes",
            first.len()
        );
        assert!(first.is_char_boundary(first.len()));
        assert!(first.contains("IDENTITY"));
        assert!(first.contains("WORKSPACE"));
        assert!(first.contains("PROJECT MEMORY"));
        assert!(first.contains("MACHINE"));
        assert!(first.contains("SOFTWARE"));
        assert!(first.contains("Overall health:"));
        assert!(first.contains("CAPABILITIES"));
    }

    #[test]
    fn builder_limits_recent_events_to_six() {
        let mut many = snapshot();
        many.recent_events = (0..12).map(|index| format!("event-{index}")).collect();

        let context = RuntimeContextBuilder::build(&many);
        let count = (0..12)
            .filter(|index| context.contains(&format!("event-{index}")))
            .count();

        assert!(count <= 6);
        assert!(context.contains("event-0"));
    }
}
