/// Strongly typed OS Subsystem identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subsystem {
    /// Core system boot and runtime orchestration.
    Core,
    /// System runtime lifecycle management.
    Runtime,
    /// Memory management subsystem.
    Memory,
    /// Artificial Intelligence / LLM reasoning core.
    AI,
    /// System event bus for pub/sub messaging.
    EventBus,
    /// Tool management and execution subsystem.
    Tools,
    /// Storage and file system management.
    Storage,
    /// Network and RPC communication.
    Network,
    /// Security and access control manager.
    Security,
}

impl std::fmt::Display for Subsystem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Subsystem::Core => write!(f, "CORE"),
            Subsystem::Runtime => write!(f, "RUNTIME"),
            Subsystem::Memory => write!(f, "MEMORY"),
            Subsystem::AI => write!(f, "AI"),
            Subsystem::EventBus => write!(f, "EVENTBUS"),
            Subsystem::Tools => write!(f, "TOOLS"),
            Subsystem::Storage => write!(f, "STORAGE"),
            Subsystem::Network => write!(f, "NETWORK"),
            Subsystem::Security => write!(f, "SECURITY"),
        }
    }
}
