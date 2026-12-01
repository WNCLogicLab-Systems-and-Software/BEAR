/// Core Logger Service for WorkbenchOS.
///
/// The logger provides centralized logging infrastructure for all OS subsystems.
/// It separates log record data from output handling, enabling multiple sinks
/// (console, file, network, etc.) without coupling to any specific output mechanism.
///
/// # Architecture
///
/// ```text
///                ┌──────────────────────────┐
///                │      Runtime             │
///                │  (owns all subsystems)   │
///                └────────────┬─────────────┘
///                             │
///                ┌────────────▼─────────────┐
///                │    CoreLoggerService     │
///                │  ┌────────────────────┐  │
///                │  │ sequence: u64      │  │
///                │  │ sinks: Vec<_>      │  │
///                │  └────────────────────┘  │
///                └────────────┬─────────────┘
///                             │
///         ┌───────────────────┼───────────────────┐
///         │                   │                   │
///    ┌────▼────┐         ┌────▼────┐        ┌────▼────┐
///    │ Stdout  │         │   File  │        │ Remote  │
///    │  Sink   │         │  Sink   │        │  Sink   │
///    └─────────┘         └─────────┘        └─────────┘
/// ```
///
/// # Design Principles
///
/// - **OS-oriented**: Subsystems are owned by Runtime, not self-managed.
/// - **Separation of concerns**: Logger creates records; sinks handle output.
/// - **Immutability**: Log records cannot be modified after construction.
/// - **Extensibility**: New sinks can be added without modifying Logger.
/// - **Type safety**: Subsystems are represented by strongly typed enums.
/// - **No external dependencies**: Uses only standard library.
/// - **Encapsulation**: Minimal public surface; all internal fields are private.
/// - **Testability**: Clear separation allows mocking and verification.
/// - **Kernel semantics**: Design favors OS architecture over library reusability.
///
/// # Module Structure
///
/// - `mod.rs` - Public API and subsystem documentation
/// - `level.rs` - LogLevel enum and Display implementation
/// - `subsystem.rs` - Subsystem enum and Display implementation
/// - `record.rs` - LogRecord struct and accessors
/// - `sink.rs` - LogSink trait definition
/// - `stdout_sink.rs` - Stdout/console sink implementation
/// - `logger.rs` - Logger struct and core logging logic
/// - `tests.rs` - Comprehensive test suite
pub mod level;
pub mod logger;
pub mod record;
pub mod sink;
pub mod stdout_sink;
pub mod subsystem;

#[cfg(test)]
mod tests;

pub use level::LogLevel;
pub use logger::Logger;
pub use record::LogRecord;
pub use sink::LogSink;
pub use stdout_sink::StdoutSink;
pub use subsystem::Subsystem;
