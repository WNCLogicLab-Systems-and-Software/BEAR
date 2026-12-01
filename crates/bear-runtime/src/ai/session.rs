use crate::ai::chat::ChatMessage;
use crate::ai::context::AIContext;
use crate::ai::provider::SharedAIProvider;
use crate::runtime::capability::Capability;
use crate::runtime::permission::Permission;
use crate::runtime::permission::PermissionSet;

/// Initial conservative limits for the provider-visible conversation suffix.
/// These tune the Qwen/Ollama prototype and are not persistence limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderHistoryLimits {
    pub max_bytes: usize,
    pub max_messages: usize,
    pub max_turns: usize,
}

impl Default for ProviderHistoryLimits {
    fn default() -> Self {
        Self {
            max_bytes: 6_144,
            max_messages: 12,
            max_turns: 6,
        }
    }
}

/// Identifies a conversational AI session.
pub type SessionId = String;

/// A message recorded in an AI conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AIMessage {
    User(UserMessage),
    Assistant(AssistantMessage),
    System(SystemMessage),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserMessage {
    pub content: String,
}

impl UserMessage {
    pub fn new(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantMessage {
    pub content: String,
}

impl AssistantMessage {
    pub fn new(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemMessage {
    pub content: String,
}

impl SystemMessage {
    pub fn new(content: impl Into<String>) -> Self {
        Self {
            content: content.into(),
        }
    }
}

#[derive(Clone)]
pub struct AISession {
    pub id: SessionId,
    pub context: AIContext,
    pub history: Vec<AIMessage>,
    pub capabilities: Vec<Capability>,
    pub provider: Option<SharedAIProvider>,
}

impl AISession {
    pub fn new(id: impl Into<SessionId>, context: AIContext) -> Self {
        let session_id = id.into();
        let capability = Capability::new(
            format!("ai.session.{}", session_id),
            "AI Session Capability",
            "Runtime-managed AI interaction capability",
            "AISystemService",
            PermissionSet::from_slice(&[Permission::ModelAccess]),
            vec![],
        );

        Self {
            id: session_id,
            context,
            history: Vec::new(),
            capabilities: vec![capability],
            provider: None,
        }
    }

    pub fn with_provider(mut self, provider: SharedAIProvider) -> Self {
        self.provider = Some(provider);
        self
    }

    pub fn add_message(&mut self, message: AIMessage) {
        self.history.push(message);
    }

    /// Complete transactional history. This remains unbounded by provider context limits.
    pub fn chat_history(&self) -> Vec<ChatMessage> {
        self.history
            .iter()
            .map(|message| match message {
                AIMessage::User(message) => ChatMessage::user(message.content.clone()),
                AIMessage::Assistant(message) => ChatMessage::assistant(message.content.clone()),
                AIMessage::System(message) => ChatMessage::system(message.content.clone()),
            })
            .collect()
    }

    /// Bounded provider view containing only the newest complete user/assistant pairs.
    pub fn provider_chat_history(&self) -> Vec<ChatMessage> {
        self.provider_chat_history_with_limits(ProviderHistoryLimits::default())
    }

    pub fn provider_chat_history_with_limits(
        &self,
        limits: ProviderHistoryLimits,
    ) -> Vec<ChatMessage> {
        if limits.max_bytes == 0 || limits.max_messages < 2 || limits.max_turns == 0 {
            return Vec::new();
        }

        let mut newest_pairs: Vec<(ChatMessage, ChatMessage)> = Vec::new();
        let mut index = self.history.len();

        while index >= 2 {
            match (&self.history[index - 2], &self.history[index - 1]) {
                (AIMessage::User(user), AIMessage::Assistant(assistant)) => {
                    newest_pairs.push((
                        ChatMessage::user(user.content.clone()),
                        ChatMessage::assistant(assistant.content.clone()),
                    ));
                    index -= 2;
                }
                _ => {
                    index -= 1;
                }
            }
        }

        let mut selected = Vec::new();
        let mut selected_bytes = 0_usize;
        let mut selected_messages = 0_usize;

        for pair in newest_pairs {
            if selected.len() >= limits.max_turns || selected_messages + 2 > limits.max_messages {
                break;
            }

            let pair_bytes = pair.0.content.len().saturating_add(pair.1.content.len());
            if selected_bytes.saturating_add(pair_bytes) > limits.max_bytes {
                break;
            }

            selected_bytes = selected_bytes.saturating_add(pair_bytes);
            selected_messages += 2;
            selected.push(pair);
        }

        selected.reverse();
        selected
            .into_iter()
            .flat_map(|(user, assistant)| [user, assistant])
            .collect()
    }

    pub fn completed_turn_counts(&self) -> (usize, usize) {
        let user_turns = self
            .history
            .iter()
            .filter(|message| matches!(message, AIMessage::User(_)))
            .count();
        let assistant_turns = self
            .history
            .iter()
            .filter(|message| matches!(message, AIMessage::Assistant(_)))
            .count();
        (user_turns, assistant_turns)
    }

    pub fn clear_history(&mut self) {
        self.history.clear();
    }
}
