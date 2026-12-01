/// Operational state of the Runtime Supervisor lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleState {
    /// System is stopped.
    Stopped,
    /// System boot in progress.
    Starting,
    /// System online and services running.
    Running,
    /// System graceful shutdown in progress.
    Stopping,
    /// System encountered critical boot or operational failure.
    Failed,
}

impl std::fmt::Display for LifecycleState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LifecycleState::Stopped => write!(f, "STOPPED"),
            LifecycleState::Starting => write!(f, "STARTING"),
            LifecycleState::Running => write!(f, "RUNNING"),
            LifecycleState::Stopping => write!(f, "STOPPING"),
            LifecycleState::Failed => write!(f, "FAILED"),
        }
    }
}

/// Lifecycle Manager managing system state transitions and startup/shutdown ordering.
pub struct LifecycleManager {
    state: LifecycleState,
}

impl Default for LifecycleManager {
    fn default() -> Self {
        Self::new()
    }
}

impl LifecycleManager {
    /// Create a new LifecycleManager initialized in Stopped state.
    pub fn new() -> Self {
        Self {
            state: LifecycleState::Stopped,
        }
    }

    /// Get current lifecycle state.
    pub fn state(&self) -> LifecycleState {
        self.state
    }

    /// Update lifecycle state.
    pub fn set_state(&mut self, state: LifecycleState) {
        self.state = state;
    }
}
