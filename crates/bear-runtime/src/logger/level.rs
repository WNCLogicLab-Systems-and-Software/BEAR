/// Log severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// Detailed diagnostic information for debugging.
    Trace,
    /// Useful information for operational tracking.
    Debug,
    /// General operational messages highlighting normal system behavior.
    Info,
    /// Warning conditions that do not prevent system operation.
    Warn,
    /// Error conditions that disrupt normal operation of a subsystem.
    Error,
    /// Critical failures that cause subsystem or system shutdown.
    Fatal,
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogLevel::Trace => write!(f, "TRACE"),
            LogLevel::Debug => write!(f, "DEBUG"),
            LogLevel::Info => write!(f, "INFO"),
            LogLevel::Warn => write!(f, "WARN"),
            LogLevel::Error => write!(f, "ERROR"),
            LogLevel::Fatal => write!(f, "FATAL"),
        }
    }
}
