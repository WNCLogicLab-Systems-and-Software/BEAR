pub mod chat;
pub mod context;
pub mod intent_classifier;
pub mod operator_prompt;
pub mod provider;
pub mod request;
pub mod response;
pub mod service;
pub mod session;

#[cfg(test)]
mod chat_tests;
#[cfg(test)]
mod conversation_tests;
#[cfg(test)]
mod event_contract_tests;
#[cfg(test)]
mod intent_classifier_http_tests;
#[cfg(test)]
mod intent_classifier_tests;
#[cfg(test)]
mod ollama_chat_tests;
#[cfg(test)]
mod ollama_reliability_tests;
#[cfg(test)]
mod operator_prompt_tests;
#[cfg(test)]
mod preflight_http_tests;
#[cfg(test)]
mod preflight_tests;
#[cfg(test)]
pub mod tests;

pub use chat::{ChatMessage, ChatRole};
pub use context::AIContext;
pub use intent_classifier::classify_registered_intent;
pub use provider::{
    AIProvider, AIProviderConfig, AITurnPreflight, MockAIProvider, OllamaProvider, build_provider,
    provider_from_env,
};
pub use request::AIRequest;
pub use response::AIResponse;
pub use service::{AIService, ConversationStatus};
pub use session::{AIMessage, AISession, AssistantMessage, SystemMessage, UserMessage};
