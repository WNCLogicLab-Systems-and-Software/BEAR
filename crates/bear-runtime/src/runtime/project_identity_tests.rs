#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::runtime::project_identity::detect_project_root;

    struct TempProject {
        path: PathBuf,
    }

    impl TempProject {
        fn new(label: &str) -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "workbenchos-project-identity-{label}-{}-{nonce}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempProject {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn normalized(path: &Path) -> String {
        path.canonicalize().unwrap().to_string_lossy().into_owned()
    }

    #[test]
    fn finds_nearest_git_root_from_a_nested_directory() {
        let project = TempProject::new("git-root");
        std::fs::create_dir_all(project.path().join(".git")).unwrap();
        std::fs::write(project.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let nested = project.path().join("crates/bear-runtime/src");
        std::fs::create_dir_all(&nested).unwrap();

        let candidate = detect_project_root(&nested).unwrap();

        assert_eq!(candidate.root_path, normalized(project.path()));
        assert_eq!(
            candidate.name,
            project.path().file_name().unwrap().to_string_lossy()
        );
        assert!(candidate.is_git_repository);
    }

    #[test]
    fn accepts_a_git_file_used_by_linked_worktrees() {
        let project = TempProject::new("git-file");
        let git_dir = project.path().join("linked-worktree-gitdir");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            project.path().join(".git"),
            format!("gitdir: {}\n", git_dir.display()),
        )
        .unwrap();
        let nested = project.path().join("src/runtime");
        std::fs::create_dir_all(&nested).unwrap();

        let candidate = detect_project_root(&nested).unwrap();

        assert_eq!(candidate.root_path, normalized(project.path()));
        assert!(candidate.is_git_repository);
    }

    #[test]
    fn uses_the_start_directory_when_no_git_root_exists() {
        let project = TempProject::new("standalone");
        let standalone = project.path().join("notes");
        std::fs::create_dir_all(&standalone).unwrap();

        let candidate = detect_project_root(&standalone).unwrap();

        assert_eq!(candidate.root_path, normalized(&standalone));
        assert_eq!(candidate.name, "notes");
        assert!(!candidate.is_git_repository);
    }

    #[test]
    fn ignores_empty_dot_git_directory_in_non_repository_ancestor() {
        let project = TempProject::new("false-git-ancestor");
        let false_root = project.path().join("container");
        let standalone = false_root.join("notes");

        std::fs::create_dir_all(false_root.join(".git")).unwrap();
        std::fs::create_dir_all(&standalone).unwrap();

        let candidate = detect_project_root(&standalone).unwrap();

        assert_eq!(candidate.root_path, normalized(&standalone));
        assert_eq!(candidate.name, "notes");
        assert!(!candidate.is_git_repository);
    }
}
