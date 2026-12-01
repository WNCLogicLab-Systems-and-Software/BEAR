use std::time::{SystemTime, UNIX_EPOCH};

use crate::logger::level::LogLevel;
use crate::logger::record::LogRecord;
use crate::logger::sink::LogSink;
use crate::logger::subsystem::Subsystem;
use crate::runtime::error::RuntimeError;
use crate::runtime::health::HealthStatus;
use crate::runtime::service::RuntimeService;

/// Core Logger Service for WorkbenchOS.
///
/// Centralized logging infrastructure that receives log events from all OS subsystems,
/// formats them into immutable `LogRecord` instances with monotonically increasing
/// sequence numbers, and routes them to configured `LogSink` destinations.
pub struct Logger {
    sequence: u64,
    sinks: Vec<Box<dyn LogSink>>,
    health: HealthStatus,
}

impl Logger {
    /// Construct a new Logger with given set of output sinks.
    pub fn new(sinks: Vec<Box<dyn LogSink>>) -> Self {
        Self {
            sequence: 0,
            sinks,
            health: HealthStatus::Initializing,
        }
    }

    /// Primary logging method. Accepts severity, target subsystem, and message string.
    pub fn log(&mut self, level: LogLevel, subsystem: Subsystem, message: impl Into<String>) {
        if self.health == HealthStatus::Failed || self.health == HealthStatus::ShuttingDown {
            return;
        }

        self.sequence += 1;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let record = LogRecord::new(self.sequence, now, level, subsystem, message.into());

        for sink in &self.sinks {
            sink.log(&record);
        }
    }

    /// Shortcut for TRACE level log entry.
    pub fn trace(&mut self, subsystem: Subsystem, message: impl Into<String>) {
        self.log(LogLevel::Trace, subsystem, message);
    }

    /// Shortcut for DEBUG level log entry.
    pub fn debug(&mut self, subsystem: Subsystem, message: impl Into<String>) {
        self.log(LogLevel::Debug, subsystem, message);
    }

    /// Shortcut for INFO level log entry.
    pub fn info(&mut self, subsystem: Subsystem, message: impl Into<String>) {
        self.log(LogLevel::Info, subsystem, message);
    }

    /// Shortcut for WARN level log entry.
    pub fn warn(&mut self, subsystem: Subsystem, message: impl Into<String>) {
        self.log(LogLevel::Warn, subsystem, message);
    }

    /// Shortcut for ERROR level log entry.
    pub fn error(&mut self, subsystem: Subsystem, message: impl Into<String>) {
        self.log(LogLevel::Error, subsystem, message);
    }

    /// Shortcut for FATAL level log entry.
    pub fn fatal(&mut self, subsystem: Subsystem, message: impl Into<String>) {
        self.log(LogLevel::Fatal, subsystem, message);
    }

    /// Current monotonic sequence count.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}

impl RuntimeService for Logger {
    fn as_any(&self) -> &(dyn std::any::Any + 'static) {
        self
    }

    fn as_any_mut(&mut self) -> &mut (dyn std::any::Any + 'static) {
        self
    }

    fn initialize(&mut self) -> Result<(), RuntimeError> {
        self.health = HealthStatus::Healthy;
        self.info(
            Subsystem::Runtime,
            format!(
                "Core Logger Service online with {} sink(s)",
                self.sinks.len()
            ),
        );
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), RuntimeError> {
        self.info(Subsystem::Runtime, "Core Logger Service shutting down");
        self.health = HealthStatus::ShuttingDown;
        Ok(())
    }

    fn health(&self) -> HealthStatus {
        self.health
    }

    fn name(&self) -> &'static str {
        "CoreLoggerService"
    }
}
