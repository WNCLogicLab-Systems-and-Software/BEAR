use crate::runtime::requester_policy::RiskTier;
use std::path::{Component, Path, PathBuf};

/// High-sensitivity persistence surfaces on Linux.
///
/// Modifying these locations allows an untrusted worker to establish persistence,
/// execute code during shell/system startup, or hijack developer workflows.
/// Any operation affecting these surfaces must deterministically escalate risk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistenceSurfaceKind {
    /// Shell profile/startup files: ~/.bashrc, ~/.profile, ~/.zshrc, etc.
    ShellStartup,
    /// Desktop autostart entries: ~/.config/autostart
    Autostart,
    /// Systemd user services: ~/.config/systemd/user, ~/.local/share/systemd/user
    SystemdUserUnit,
    /// Git hooks: .git/hooks, core.hooksPath targets
    GitHook,
    /// Direnv configuration: .envrc
    EnvironmentDirenv,
    /// IDE task runners: .vscode/tasks.json
    IdeTask,
    /// CI automation: .github/workflows
    CiWorkflow,
    /// KDE Plasma/KWin scripts: kwin/scripts, plasmoids, krunner plugins
    KdeDesktopPlugin,
    /// User binary search path: ~/.local/bin
    UserBinaryDirectory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistenceTargetError {
    PathNotAbsolute,
    PathNotResolved,
    HomeNotResolved,
}

impl PersistenceSurfaceKind {
    pub fn description(&self) -> &'static str {
        match self {
            Self::ShellStartup => "Shell startup configuration (~/.bashrc, ~/.profile, ~/.zshrc)",
            Self::Autostart => "Desktop autostart configuration (~/.config/autostart)",
            Self::SystemdUserUnit => {
                "User systemd service/unit (~/.config/systemd/user, ~/.local/share/systemd/user)"
            }
            Self::GitHook => "Git hook script (.git/hooks)",
            Self::EnvironmentDirenv => "Direnv environment configuration (.envrc)",
            Self::IdeTask => "IDE task execution configuration (.vscode/tasks.json)",
            Self::CiWorkflow => "CI automation workflow (.github/workflows)",
            Self::KdeDesktopPlugin => "KDE Plasma/KWin script or plugin",
            Self::UserBinaryDirectory => "User execution PATH directory (~/.local/bin)",
        }
    }

    /// Returns the minimum risk tier required when mutating this surface.
    pub fn minimum_risk(&self) -> RiskTier {
        match self {
            Self::ShellStartup
            | Self::Autostart
            | Self::SystemdUserUnit
            | Self::UserBinaryDirectory => RiskTier::Administrative,
            Self::GitHook
            | Self::EnvironmentDirenv
            | Self::IdeTask
            | Self::CiWorkflow
            | Self::KdeDesktopPlugin => RiskTier::High,
        }
    }
}

/// BEAR-owned classifier for trusted, already-resolved target identities.
#[derive(Clone, Debug)]
pub struct PersistenceSurfaceClassifier {
    home_dir: PathBuf,
    git_hooks_paths: Vec<PathBuf>,
    path_directories: Vec<PathBuf>,
}

impl PersistenceSurfaceClassifier {
    pub fn new(home_dir: PathBuf) -> Self {
        Self {
            home_dir,
            git_hooks_paths: Vec::new(),
            path_directories: Vec::new(),
        }
    }

    pub fn with_git_hooks_path(mut self, path: PathBuf) -> Self {
        self.git_hooks_paths.push(path);
        self
    }

    pub fn with_path_directory(mut self, path: PathBuf) -> Self {
        self.path_directories.push(path);
        self
    }

    pub fn classify(
        &self,
        path: &Path,
    ) -> Result<Option<PersistenceSurfaceKind>, PersistenceTargetError> {
        if !path.is_absolute() {
            return Err(PersistenceTargetError::PathNotAbsolute);
        }
        if !is_resolved_absolute(path) {
            return Err(PersistenceTargetError::PathNotResolved);
        }
        if !is_resolved_absolute(&self.home_dir) {
            return Err(PersistenceTargetError::HomeNotResolved);
        }

        const SHELL_FILES: &[&str] = &[
            ".bashrc",
            ".bash_profile",
            ".bash_login",
            ".bash_logout",
            ".profile",
            ".zshrc",
            ".zprofile",
            ".zshenv",
            ".zlogin",
            ".zlogout",
        ];
        if SHELL_FILES
            .iter()
            .any(|name| path == self.home_dir.join(name))
        {
            return Ok(Some(PersistenceSurfaceKind::ShellStartup));
        }
        if path.file_name().and_then(|name| name.to_str()) == Some(".envrc") {
            return Ok(Some(PersistenceSurfaceKind::EnvironmentDirenv));
        }

        let home_surfaces = [
            (".config/autostart", PersistenceSurfaceKind::Autostart),
            (
                ".config/systemd/user",
                PersistenceSurfaceKind::SystemdUserUnit,
            ),
            (
                ".local/share/systemd/user",
                PersistenceSurfaceKind::SystemdUserUnit,
            ),
            (
                ".local/share/kwin/scripts",
                PersistenceSurfaceKind::KdeDesktopPlugin,
            ),
            (
                ".local/share/plasma/plasmoids",
                PersistenceSurfaceKind::KdeDesktopPlugin,
            ),
            (
                ".local/share/krunner",
                PersistenceSurfaceKind::KdeDesktopPlugin,
            ),
        ];
        for (relative, kind) in home_surfaces {
            if path.starts_with(self.home_dir.join(relative)) {
                return Ok(Some(kind));
            }
        }

        if path == self.home_dir.join(".gitconfig")
            || path == self.home_dir.join(".config/git/config")
            || path.ends_with(Path::new(".git/config"))
            || path
                .ancestors()
                .any(|ancestor| ancestor.ends_with(Path::new(".git/hooks")))
            || self
                .git_hooks_paths
                .iter()
                .any(|hooks_path| is_resolved_absolute(hooks_path) && path.starts_with(hooks_path))
        {
            return Ok(Some(PersistenceSurfaceKind::GitHook));
        }
        if path.ends_with(Path::new(".vscode/tasks.json")) {
            return Ok(Some(PersistenceSurfaceKind::IdeTask));
        }
        if path
            .ancestors()
            .any(|ancestor| ancestor.ends_with(Path::new(".github/workflows")))
        {
            return Ok(Some(PersistenceSurfaceKind::CiWorkflow));
        }

        if path.starts_with(self.home_dir.join(".local/bin"))
            || self
                .path_directories
                .iter()
                .any(|directory| is_resolved_absolute(directory) && path.starts_with(directory))
        {
            return Ok(Some(PersistenceSurfaceKind::UserBinaryDirectory));
        }

        Ok(None)
    }

    pub fn escalate_risk(
        &self,
        target_path: &Path,
        base_risk: RiskTier,
    ) -> Result<(RiskTier, Option<PersistenceSurfaceKind>), PersistenceTargetError> {
        match self.classify(target_path) {
            Ok(Some(surface)) => Ok((
                std::cmp::max(base_risk, surface.minimum_risk()),
                Some(surface),
            )),
            Ok(None) => Ok((base_risk, None)),
            Err(error) => Err(error),
        }
    }
}

fn is_resolved_absolute(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn trusted_classifier_rejects_relative_and_lookalike_paths() {
        let classifier = PersistenceSurfaceClassifier::new(PathBuf::from("/home/user"));

        assert_eq!(
            classifier.classify(Path::new(".bashrc")),
            Err(PersistenceTargetError::PathNotAbsolute)
        );
        assert_eq!(
            classifier.classify(Path::new("/home/user/project/../.bashrc")),
            Err(PersistenceTargetError::PathNotResolved)
        );
        assert_eq!(
            classifier.classify(Path::new("/home/user/project/.bashrc")),
            Ok(None),
            "a worktree file named .bashrc is not the user's actual shell startup file"
        );
        assert_eq!(
            classifier.classify(Path::new("/tmp/.config/autostarted/demo.desktop")),
            Ok(None),
            "component lookalikes must not match trusted persistence locations"
        );
    }

    #[test]
    fn trusted_classifier_uses_configured_hooks_and_path_targets() {
        let classifier = PersistenceSurfaceClassifier::new(PathBuf::from("/home/user"))
            .with_git_hooks_path(PathBuf::from("/opt/trusted-hooks"))
            .with_path_directory(PathBuf::from("/home/user/bin"));

        assert_eq!(
            classifier.classify(Path::new("/opt/trusted-hooks/pre-commit")),
            Ok(Some(PersistenceSurfaceKind::GitHook))
        );
        assert_eq!(
            classifier.classify(Path::new("/home/user/bin/tool")),
            Ok(Some(PersistenceSurfaceKind::UserBinaryDirectory))
        );
    }

    #[test]
    fn classifies_shell_startup_files() {
        let classifier = PersistenceSurfaceClassifier::new(PathBuf::from("/home/user"));
        assert_eq!(
            classifier.classify(&PathBuf::from("/home/user/.bashrc")),
            Ok(Some(PersistenceSurfaceKind::ShellStartup))
        );
        assert_eq!(
            classifier.classify(&PathBuf::from("/home/user/.zshrc")),
            Ok(Some(PersistenceSurfaceKind::ShellStartup))
        );
        assert_eq!(
            classifier.classify(&PathBuf::from("/home/user/.profile")),
            Ok(Some(PersistenceSurfaceKind::ShellStartup))
        );
    }

    #[test]
    fn classifies_autostart_and_systemd() {
        let classifier = PersistenceSurfaceClassifier::new(PathBuf::from("/home/user"));
        assert_eq!(
            classifier.classify(&PathBuf::from("/home/user/.config/autostart/bad.desktop")),
            Ok(Some(PersistenceSurfaceKind::Autostart))
        );
        assert_eq!(
            classifier.classify(&PathBuf::from(
                "/home/user/.config/systemd/user/miner.service"
            )),
            Ok(Some(PersistenceSurfaceKind::SystemdUserUnit))
        );
    }

    #[test]
    fn classifies_git_hooks() {
        let classifier = PersistenceSurfaceClassifier::new(PathBuf::from("/home/user"));
        assert_eq!(
            classifier.classify(&PathBuf::from("/home/user/repo/.git/hooks/pre-commit")),
            Ok(Some(PersistenceSurfaceKind::GitHook))
        );
    }

    #[test]
    fn classifies_git_hook_configuration_and_remaining_execution_surfaces() {
        let classifier = PersistenceSurfaceClassifier::new(PathBuf::from("/home/user"));
        let cases = [
            ("/home/user/.gitconfig", PersistenceSurfaceKind::GitHook),
            (
                "/home/user/repo/.git/config",
                PersistenceSurfaceKind::GitHook,
            ),
            (
                "/home/user/repo/.envrc",
                PersistenceSurfaceKind::EnvironmentDirenv,
            ),
            (
                "/home/user/repo/.vscode/tasks.json",
                PersistenceSurfaceKind::IdeTask,
            ),
            (
                "/home/user/repo/.github/workflows/build.yml",
                PersistenceSurfaceKind::CiWorkflow,
            ),
            (
                "/home/user/.local/share/kwin/scripts/demo/contents/code/main.js",
                PersistenceSurfaceKind::KdeDesktopPlugin,
            ),
            (
                "/home/user/.local/share/plasma/plasmoids/demo/metadata.json",
                PersistenceSurfaceKind::KdeDesktopPlugin,
            ),
            (
                "/home/user/.local/share/krunner/demo/metadata.json",
                PersistenceSurfaceKind::KdeDesktopPlugin,
            ),
            (
                "/home/user/.local/bin/tool",
                PersistenceSurfaceKind::UserBinaryDirectory,
            ),
        ];

        for (path, expected) in cases {
            assert_eq!(
                classifier.classify(Path::new(path)),
                Ok(Some(expected)),
                "{path}"
            );
        }
    }

    #[test]
    fn normal_source_does_not_classify() {
        let classifier = PersistenceSurfaceClassifier::new(PathBuf::from("/home/user"));
        assert_eq!(
            classifier.classify(&PathBuf::from("/home/user/repo/src/main.rs")),
            Ok(None)
        );
    }

    #[test]
    fn escalates_risk_for_persistence_surface() {
        let classifier = PersistenceSurfaceClassifier::new(PathBuf::from("/home/user"));
        let normal_path = PathBuf::from("/home/user/repo/src/lib.rs");
        let (risk, surface) = classifier
            .escalate_risk(&normal_path, RiskTier::Elevated)
            .unwrap();
        assert_eq!(risk, RiskTier::Elevated);
        assert_eq!(surface, None);

        let bashrc = PathBuf::from("/home/user/.bashrc");
        let (escalated_risk, surface) = classifier.escalate_risk(&bashrc, RiskTier::Low).unwrap();
        assert_eq!(escalated_risk, RiskTier::Administrative);
        assert_eq!(surface, Some(PersistenceSurfaceKind::ShellStartup));

        let git_hook = PathBuf::from("/home/user/repo/.git/hooks/post-checkout");
        let (escalated_hook, surface) = classifier.escalate_risk(&git_hook, RiskTier::Low).unwrap();
        assert_eq!(escalated_hook, RiskTier::High);
        assert_eq!(surface, Some(PersistenceSurfaceKind::GitHook));
    }
}
