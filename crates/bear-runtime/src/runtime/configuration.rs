/// Configuration settings governing runtime supervisor behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConfigGroup {
    pub auto_restart: bool,
    pub safe_mode: bool,
    pub logging_level: String,
}

impl Default for RuntimeConfigGroup {
    fn default() -> Self {
        Self {
            auto_restart: true,
            safe_mode: false,
            logging_level: "INFO".to_string(),
        }
    }
}

/// Resource limit settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceConfigGroup {
    pub cpu_limit: u64,
    pub memory_limit: u64,
    pub gpu_limit: u64,
}

impl Default for ResourceConfigGroup {
    fn default() -> Self {
        Self {
            cpu_limit: 100,
            memory_limit: 100,
            gpu_limit: 90,
        }
    }
}

/// Scheduler execution settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerConfigGroup {
    pub max_parallel_tasks: usize,
    pub allow_background_tasks: bool,
}

impl Default for SchedulerConfigGroup {
    fn default() -> Self {
        Self {
            max_parallel_tasks: 8,
            allow_background_tasks: true,
        }
    }
}

/// Security & capability authorization settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityConfigGroup {
    pub capability_policy: String,
    pub require_confirmation: bool,
}

impl Default for SecurityConfigGroup {
    fn default() -> Self {
        Self {
            capability_policy: "strict".to_string(),
            require_confirmation: false,
        }
    }
}

/// Master runtime configuration model for WorkbenchOS.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuntimeConfiguration {
    pub runtime: RuntimeConfigGroup,
    pub resources: ResourceConfigGroup,
    pub scheduler: SchedulerConfigGroup,
    pub security: SecurityConfigGroup,
}

impl std::fmt::Display for RuntimeConfiguration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RuntimeConfiguration(AutoRestart: {}, SafeMode: {}, MaxTasks: {}, GPULimit: {}%)",
            self.runtime.auto_restart,
            self.runtime.safe_mode,
            self.scheduler.max_parallel_tasks,
            self.resources.gpu_limit
        )
    }
}
