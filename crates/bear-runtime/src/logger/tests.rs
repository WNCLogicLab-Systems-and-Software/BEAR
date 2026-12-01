#[cfg(test)]
mod tests {
    use crate::logger::level::LogLevel;
    use crate::logger::logger::Logger;
    use crate::logger::record::LogRecord;
    use crate::logger::sink::LogSink;
    use crate::logger::stdout_sink::StdoutSink;
    use crate::logger::subsystem::Subsystem;
    use crate::runtime::health::HealthStatus;
    use crate::runtime::service::RuntimeService;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockSink {
        records: Arc<Mutex<Vec<LogRecord>>>,
    }

    impl LogSink for MockSink {
        fn log(&self, record: &LogRecord) {
            self.records.lock().unwrap().push(record.clone());
        }

        fn name(&self) -> &'static str {
            "MockSink"
        }
    }

    #[test]
    fn test_log_level_display() {
        assert_eq!(LogLevel::Info.to_string(), "INFO");
        assert_eq!(LogLevel::Error.to_string(), "ERROR");
    }

    #[test]
    fn test_subsystem_display() {
        assert_eq!(Subsystem::Core.to_string(), "CORE");
        assert_eq!(Subsystem::AI.to_string(), "AI");
    }

    #[test]
    fn test_logger_lifecycle_and_dispatch() {
        let mock_sink = Arc::new(MockSink::default());
        let sink_clone = mock_sink.records.clone();

        struct MockSinkWrapper(Arc<MockSink>);
        impl LogSink for MockSinkWrapper {
            fn log(&self, record: &LogRecord) {
                self.0.log(record);
            }
            fn name(&self) -> &'static str {
                "MockSinkWrapper"
            }
        }

        let mut logger = Logger::new(vec![
            Box::new(StdoutSink::new()),
            Box::new(MockSinkWrapper(mock_sink.clone())),
        ]);

        assert_eq!(logger.health(), HealthStatus::Initializing);
        assert_eq!(logger.name(), "CoreLoggerService");

        assert!(logger.initialize().is_ok());
        assert_eq!(logger.health(), HealthStatus::Healthy);

        logger.info(Subsystem::AI, "AI module initialized");
        logger.warn(Subsystem::Memory, "High memory pressure");

        let records = sink_clone.lock().unwrap();
        // Record 1: Startup message from initialize()
        // Record 2: AI info message
        // Record 3: Memory warn message
        assert_eq!(records.len(), 3);
        assert_eq!(records[1].sequence(), 2);
        assert_eq!(records[1].subsystem(), Subsystem::AI);
        assert_eq!(records[1].message(), "AI module initialized");
        assert_eq!(records[2].level(), LogLevel::Warn);
        assert_eq!(records[2].subsystem(), Subsystem::Memory);
    }
}
