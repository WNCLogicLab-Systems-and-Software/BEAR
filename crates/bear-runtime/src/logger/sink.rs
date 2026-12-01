use crate::logger::record::LogRecord;

/// Trait implemented by output destinations (Console, File, Remote, etc.).
///
/// Log sinks process formatted log records emitted by the Logger service.
pub trait LogSink: Send + Sync {
    /// Emit or write the given log record to the destination sink.
    fn log(&self, record: &LogRecord);

    /// Get the diagnostic identifier of the sink.
    fn name(&self) -> &'static str;
}
