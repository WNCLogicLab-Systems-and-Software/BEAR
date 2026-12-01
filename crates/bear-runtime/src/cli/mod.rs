/// CLI layer for the WorkbenchOS intelligence runtime.
///
/// The CLI provides the human interface into the runtime. Commands are
/// submitted through `RuntimeManager`, and the AI service publishes request
/// and response events on the shared runtime event bus.
pub mod ai_command;
pub mod commands;
pub mod doctor;
pub mod help;
pub mod input;
pub mod intent_dispatch;
pub mod intent_router;

#[cfg(test)]
mod capability_input_tests;
#[cfg(test)]
mod consumer_input_tests;
#[cfg(test)]
mod consumer_intent_tests;
#[cfg(test)]
mod input_tests;
#[cfg(test)]
mod intent_dispatch_tests;
#[cfg(test)]
mod intent_router_tests;
#[cfg(test)]
mod project_memory_command_tests;
#[cfg(test)]
mod statememory_input_tests;
#[cfg(test)]
mod streaming_tests;
#[cfg(test)]
mod streaming_transaction_tests;
#[cfg(test)]
mod surface_intent_tests;

pub use ai_command::{AICommand, AICommandError};
pub use commands::{
    parse_ai_command, process_command, process_pending_approval_input,
    process_project_memory_cli_input, process_streaming_ai_turn,
};
pub use help::render_help;
pub use input::{CliInput, parse_cli_input};
pub(crate) use intent_dispatch::execute_read;
pub use intent_dispatch::{dispatch_intent_decision, dispatch_intent_decision_for_turn};
pub use intent_router::{HybridRoute, SurfaceRoute, route_ai_input, route_surface_ai_input};
