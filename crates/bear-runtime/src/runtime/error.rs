/// Unified error type for Core Runtime Services.
///
/// Provides a standardized error vocabulary across all WorkbenchOS subsystems
/// (Logger, Memory, EventBus, AI, Tools).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    /// Subsystem failed during startup or initialization.
    InitializationFailed(String),

    /// Operation rejected due to insufficient privileges or policy violation.
    PermissionDenied(String),

    /// Invalid configuration supplied to subsystem.
    InvalidConfiguration(String),

    /// Required subsystem or hardware resource is unavailable.
    ResourceUnavailable(String),

    /// Provider completed normally but produced no user-visible assistant content.
    ProviderCompletedWithoutContent(String),

    /// Low-level IO failure encountered during operation.
    IOError(String),
}

impl std::fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuntimeError::InitializationFailed(msg) => write!(f, "InitializationFailed: {}", msg),
            RuntimeError::PermissionDenied(msg) => write!(f, "PermissionDenied: {}", msg),
            RuntimeError::InvalidConfiguration(msg) => write!(f, "InvalidConfiguration: {}", msg),
            RuntimeError::ResourceUnavailable(msg) => write!(f, "ResourceUnavailable: {}", msg),
            RuntimeError::ProviderCompletedWithoutContent(msg) => {
                write!(f, "ProviderCompletedWithoutContent: {}", msg)
            }
            RuntimeError::IOError(msg) => write!(f, "IOError: {}", msg),
        }
    }
}

impl std::error::Error for RuntimeError {}
