use crate::logger::level::LogLevel;
use crate::logger::subsystem::Subsystem;

/// Immutable log record emitted by the logger service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    sequence: u64,
    timestamp: u64,
    level: LogLevel,
    subsystem: Subsystem,
    message: String,
}

impl LogRecord {
    /// Construct a new LogRecord.
    pub fn new(
        sequence: u64,
        timestamp: u64,
        level: LogLevel,
        subsystem: Subsystem,
        message: String,
    ) -> Self {
        Self {
            sequence,
            timestamp,
            level,
            subsystem,
            message,
        }
    }

    /// Monotonically increasing sequence number assigned by Logger.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Unix epoch timestamp in seconds (or millis).
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Severity level of the log entry.
    pub fn level(&self) -> LogLevel {
        self.level
    }

    /// Target subsystem emitting the log entry.
    pub fn subsystem(&self) -> Subsystem {
        self.subsystem
    }

    /// Log message content string.
    pub fn message(&self) -> &str {
        &self.message
    }
}
