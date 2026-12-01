#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::runtime::database::{FileStateStorage, StateStorage};
    use crate::runtime::project_memory::{
        MemorySource, ProjectIdentity, ProjectMemory, ProjectMemoryEntry, ProjectMemoryIndex,
        ProjectMemoryKind,
    };

    struct TempStorage {
        path: PathBuf,
    }

    impl TempStorage {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "workbenchos-project-memory-storage-{label}-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn storage(&self) -> FileStateStorage {
            FileStateStorage::new(&self.path)
        }
    }

    impl Drop for TempStorage {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn index() -> ProjectMemoryIndex {
        let mut projects = BTreeMap::new();
        projects.insert(
            "/home/bear/Projects/WorkbenchOS".to_string(),
            "project-000001".to_string(),
        );
        ProjectMemoryIndex {
            schema_version: 1,
            next_project_sequence: 2,
            projects,
        }
    }

    fn memory(project_id: &str, content: &str) -> ProjectMemory {
        ProjectMemory {
            schema_version: 1,
            project: ProjectIdentity {
                id: project_id.to_string(),
                name: "WorkbenchOS".to_string(),
                root_path: "/home/bear/Projects/WorkbenchOS".to_string(),
                approved_at: 100,
            },
            next_memory_sequence: 2,
            active: vec![ProjectMemoryEntry {
                id: "memory-000001".to_string(),
                kind: ProjectMemoryKind::ArchitectureDecision,
                content: content.to_string(),
                created_at: 101,
                source: MemorySource::ExplicitUserCommand,
                supersedes: None,
            }],
            archived: vec![],
        }
    }

    #[test]
    fn round_trips_index_and_project_files_without_leaving_temporary_files() {
        let temp = TempStorage::new("round-trip");
        let storage = temp.storage();
        let expected_index = index();
        let expected_memory = memory("project-000001", "Use central JSON storage");

        storage.save_project_memory_index(&expected_index).unwrap();
        storage.save_project_memory(&expected_memory).unwrap();

        assert_eq!(
            storage.load_project_memory_index().unwrap(),
            Some(expected_index)
        );
        assert_eq!(
            storage.load_project_memory("project-000001").unwrap(),
            Some(expected_memory)
        );
        assert!(temp.path().join("project_memory/index.json").is_file());
        assert!(
            temp.path()
                .join("project_memory/project-000001.json")
                .is_file()
        );
        assert!(!temp.path().join("project_memory/index.json.tmp").exists());
        assert!(
            !temp
                .path()
                .join("project_memory/project-000001.json.tmp")
                .exists()
        );
    }

    #[test]
    fn missing_project_memory_files_load_as_none() {
        let temp = TempStorage::new("missing");
        let storage = temp.storage();

        assert_eq!(storage.load_project_memory_index().unwrap(), None);
        assert_eq!(storage.load_project_memory("project-000001").unwrap(), None);
    }

    #[test]
    fn malformed_json_returns_error_and_preserves_original_bytes() {
        let temp = TempStorage::new("malformed");
        let storage = temp.storage();
        let directory = temp.path().join("project_memory");
        std::fs::create_dir_all(&directory).unwrap();

        let index_path = directory.join("index.json");
        let project_path = directory.join("project-000001.json");
        let malformed_index = b"{ definitely not valid index json\n";
        let malformed_project = b"[ definitely not valid project json\n";
        std::fs::write(&index_path, malformed_index).unwrap();
        std::fs::write(&project_path, malformed_project).unwrap();

        assert!(storage.load_project_memory_index().is_err());
        assert!(storage.load_project_memory("project-000001").is_err());
        assert_eq!(std::fs::read(index_path).unwrap(), malformed_index);
        assert_eq!(std::fs::read(project_path).unwrap(), malformed_project);
    }

    #[test]
    fn invalid_project_ids_are_rejected_without_path_traversal() {
        let temp = TempStorage::new("invalid-id");
        let storage = temp.storage();

        for project_id in [
            "../project-000001",
            "project-000001/escape",
            "project-000001\\escape",
            "not-project-000001",
            "project-000001.json",
        ] {
            assert!(
                storage.load_project_memory(project_id).is_err(),
                "expected invalid ID rejection for {project_id}"
            );
        }

        let invalid_memory = memory("../project-000001", "Must not escape storage");
        assert!(storage.save_project_memory(&invalid_memory).is_err());
        assert!(!temp.path().join("project-000001.json").exists());
    }

    #[test]
    fn obsolete_fixed_temporary_path_is_not_used() {
        let temp = TempStorage::new("atomic-failure");
        let storage = temp.storage();
        let original = index();
        storage.save_project_memory_index(&original).unwrap();

        let temporary_path = temp.path().join("project_memory/index.json.tmp");
        std::fs::create_dir_all(&temporary_path).unwrap();

        let mut changed = original.clone();
        changed.next_project_sequence = 99;
        storage.save_project_memory_index(&changed).unwrap();
        assert_eq!(storage.load_project_memory_index().unwrap(), Some(changed));
        assert!(temporary_path.is_dir());
    }

    #[test]
    fn oversized_project_write_preserves_previous_complete_file() {
        let temp = TempStorage::new("oversized");
        let storage = temp.storage();
        let original = memory("project-000001", "Keep this");
        storage.save_project_memory(&original).unwrap();
        let mut changed = original.clone();
        changed.active[0].content = "x".repeat(4 * 1024 * 1024);
        assert!(storage.save_project_memory(&changed).is_err());
        assert_eq!(
            storage.load_project_memory("project-000001").unwrap(),
            Some(original)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linked_project_directory_is_rejected_without_touching_target() {
        let temp = TempStorage::new("linked-directory");
        let outside = TempStorage::new("outside");
        let target = outside.path().join("index.json");
        std::fs::write(&target, b"original").unwrap();
        std::os::unix::fs::symlink(outside.path(), temp.path().join("project_memory")).unwrap();
        let storage = temp.storage();
        assert!(storage.load_project_memory_index().is_err());
        assert!(storage.save_project_memory_index(&index()).is_err());
        assert_eq!(std::fs::read(target).unwrap(), b"original");
    }

    #[test]
    fn clear_state_does_not_delete_durable_project_memory() {
        let temp = TempStorage::new("clear-state");
        let storage = temp.storage();
        let expected_index = index();
        let expected_memory = memory("project-000001", "Keep durable project memory");
        storage.save_project_memory_index(&expected_index).unwrap();
        storage.save_project_memory(&expected_memory).unwrap();

        storage.clear_state().unwrap();

        assert_eq!(
            storage.load_project_memory_index().unwrap(),
            Some(expected_index)
        );
        assert_eq!(
            storage.load_project_memory("project-000001").unwrap(),
            Some(expected_memory)
        );
    }
}
