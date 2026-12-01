use crate::logger::record::LogRecord;
use crate::logger::sink::LogSink;

/// Standard Output (Console) Log Sink for WorkbenchOS.
#[derive(Debug, Default)]
pub struct StdoutSink;

impl StdoutSink {
    /// Create a new StdoutSink instance.
    pub fn new() -> Self {
        Self
    }
}

impl LogSink for StdoutSink {
    fn log(&self, record: &LogRecord) {
        println!(
            "[{:06}] [{}] [{}] {}",
            record.sequence(),
            record.level(),
            record.subsystem(),
            record.message()
        );
    }

    fn name(&self) -> &'static str {
        "StdoutSink"
    }
}
