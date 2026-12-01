#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::cli::commands::{process_pending_approval_input, process_project_memory_cli_input};
    use crate::cli::input::CliInput;
    use crate::runtime::database::FileStateStorage;
    use crate::runtime::manager::RuntimeManager;
    use crate::runtime::pending_approval::PendingApproval;
    use crate::runtime::project_memory::{ProjectMemoryKind, ProjectMemoryMutation};

    fn test_runtime(label: &str) -> (RuntimeManager, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "workbenchos-project-memory-cli-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let runtime = RuntimeManager::with_storage(Box::new(FileStateStorage::new(&root)));
        (runtime, root)
    }

    #[test]
    fn explicit_remember_requires_root_then_memory_approval_before_writing() {
        let (mut runtime, storage_root) = test_runtime("two-step");
        let content = "Project memory uses central storage";

        let prompt = process_project_memory_cli_input(
            CliInput::MemoryProjectRemember {
                kind: ProjectMemoryKind::ArchitectureDecision,
                content: content.to_string(),
            },
            &mut runtime,
        )
        .unwrap();

        assert!(prompt.starts_with("Project memory location:\n"));
        assert!(matches!(
            runtime.pending_approval(),
            Some(PendingApproval::ProjectRoot(_))
        ));
        assert!(!storage_root.join("project_memory").exists());

        let root_result = process_pending_approval_input("yes", &mut runtime).unwrap();
        assert!(root_result.contains("Approved project identity:"));
        assert!(root_result.contains("Suggested project memory:"));
        assert!(root_result.contains(content));
        assert!(matches!(
            runtime.pending_approval(),
            Some(PendingApproval::ProjectMemory(_))
        ));

        let memory_result = process_pending_approval_input("yes", &mut runtime).unwrap();
        assert!(memory_result.contains("Saved project memory: memory-000001"));
        assert!(runtime.pending_approval().is_none());
        assert!(storage_root.join("project_memory/index.json").is_file());
        assert!(
            storage_root
                .join("project_memory/project-000001.json")
                .is_file()
        );

        let shown =
            process_project_memory_cli_input(CliInput::MemoryProjectShow, &mut runtime).unwrap();
        assert!(shown.contains("PROJECT MEMORY"));
        assert!(shown.contains("memory-000001"));
        assert!(shown.contains(content));

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn rejection_clears_the_pending_root_without_persisting_project_memory() {
        let (mut runtime, storage_root) = test_runtime("reject");

        process_project_memory_cli_input(
            CliInput::MemoryProjectForget {
                memory_id: "memory-000001".to_string(),
            },
            &mut runtime,
        )
        .unwrap();

        let rejected = process_pending_approval_input("no", &mut runtime).unwrap();
        assert!(rejected.starts_with("Rejected project identity:"));
        assert!(runtime.pending_approval().is_none());
        assert!(!storage_root.join("project_memory").exists());

        fs::remove_dir_all(storage_root).unwrap();
    }

    #[test]
    fn read_commands_are_routed_without_creating_or_replacing_approvals() {
        let (mut runtime, storage_root) = test_runtime("reads");

        let status =
            process_project_memory_cli_input(CliInput::MemoryProjectStatus, &mut runtime).unwrap();
        let root =
            process_project_memory_cli_input(CliInput::MemoryProjectRoot, &mut runtime).unwrap();
        let active =
            process_project_memory_cli_input(CliInput::MemoryProjectShow, &mut runtime).unwrap();
        let archive =
            process_project_memory_cli_input(CliInput::MemoryProjectArchive, &mut runtime).unwrap();

        assert!(status.contains("Project memory"));
        assert!(root.contains("Project root"));
        assert!(active.contains("No approved project memory"));
        assert!(archive.contains("No approved project memory"));
        assert!(runtime.pending_approval().is_none());

        let unknown = process_project_memory_cli_input(
            CliInput::MemoryProjectSupersede {
                memory_id: "memory-000001".to_string(),
                kind: ProjectMemoryKind::NextTask,
                content: "Run the full verification suite".to_string(),
            },
            &mut runtime,
        )
        .unwrap();
        assert!(unknown.starts_with("Project memory location:\n"));
        match runtime.pending_approval() {
            Some(PendingApproval::ProjectRoot(root)) => match &root.follow_up_memory {
                Some(proposal) => assert!(matches!(
                    proposal.mutation,
                    ProjectMemoryMutation::Supersede { .. }
                )),
                None => panic!("expected follow-up proposal"),
            },
            other => panic!("expected project-root approval, got {other:?}"),
        }

        fs::remove_dir_all(storage_root).unwrap();
    }
}
