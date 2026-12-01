use std::any::Any;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::ai::chat::ChatMessage;
use crate::ai::context::AIContext;
use crate::ai::provider::{AITurnPreflight, SharedAIProvider};
use crate::ai::request::AIRequest;
use crate::ai::response::AIResponse;
use crate::ai::session::{AIMessage, AISession, AssistantMessage, UserMessage};
use crate::runtime::error::RuntimeError;
use crate::runtime::event_bus::EventBus;
use crate::runtime::events::RuntimeEvent;
use crate::runtime::health::HealthStatus;
use crate::runtime::plan::PlanCandidate;
use crate::runtime::project_memory::{
    ProjectMemoryKind, ProjectMemoryMutation, ProjectMemoryProposal, validate_memory_content,
};
use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
use crate::runtime::resource_request::ResourceAllocation;
use crate::runtime::service::{RestartPolicy, RuntimeService};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationStatus {
    pub session_id: String,
    pub model: String,
    pub user_turns: usize,
    pub assistant_turns: usize,
    pub in_memory_only: bool,
}

/// First-class AI runtime service.
pub struct AIService {
    provider: SharedAIProvider,
    context: AIContext,
    health: HealthStatus,
    event_bus: Arc<EventBus>,
    requests: Arc<Mutex<Vec<AIRequest>>>,
    sessions: Arc<Mutex<Vec<AISession>>>,
    active_session: AISession,
    next_session_id: u64,
}

impl AIService {
    pub fn new(provider: SharedAIProvider) -> Self {
        let context = AIContext::new();
        let active_session =
            AISession::new("session-1", context.clone()).with_provider(provider.clone());
        Self {
            provider,
            context,
            health: HealthStatus::Initializing,
            event_bus: Arc::new(EventBus::new()),
            requests: Arc::new(Mutex::new(Vec::new())),
            sessions: Arc::new(Mutex::new(Vec::new())),
            active_session,
            next_session_id: 1,
        }
    }

    pub fn with_event_bus(event_bus: Arc<EventBus>) -> Self {
        let provider: SharedAIProvider = Arc::new(crate::ai::provider::MockAIProvider::new("mock"));
        let context = AIContext::new();
        let active_session =
            AISession::new("session-1", context.clone()).with_provider(provider.clone());
        Self {
            provider,
            context,
            health: HealthStatus::Initializing,
            event_bus,
            requests: Arc::new(Mutex::new(Vec::new())),
            sessions: Arc::new(Mutex::new(Vec::new())),
            active_session,
            next_session_id: 1,
        }
    }

    pub fn set_context(&mut self, context: AIContext) {
        self.context = context.clone();
        self.active_session.context = context;
    }

    pub fn set_provider(&mut self, provider: SharedAIProvider) {
        self.provider = provider.clone();
        self.active_session.provider = Some(provider);
    }

    pub fn context(&self) -> &AIContext {
        &self.context
    }

    pub fn provider(&self) -> &SharedAIProvider {
        &self.provider
    }

    pub fn model_name(&self) -> &str {
        self.provider.model_name()
    }

    /// Legacy explicit-session constructor retained for existing integrations and tests.
    pub fn create_session(&mut self, context: AIContext) -> AISession {
        let id = format!("session-{}", self.session_count() + 1);
        let session = AISession::new(id, context).with_provider(self.provider.clone());
        self.sessions.lock().unwrap().push(session.clone());
        session
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    pub fn session_history(&self, session_id: &str) -> Vec<AIMessage> {
        if let Some(history) = self
            .sessions
            .lock()
            .unwrap()
            .iter()
            .find(|session| session.id == session_id)
            .map(|session| session.history.clone())
        {
            return history;
        }
        if self.active_session.id == session_id {
            return self.active_session.history.clone();
        }
        Vec::new()
    }

    pub fn requested_capabilities(&self) -> Vec<&'static str> {
        vec![
            "ReadWorkspace",
            "ExecuteTools",
            "AccessMemory",
            "NetworkAccess",
            "ModelAccess",
        ]
    }

    pub fn start(&mut self) -> Result<(), RuntimeError> {
        self.initialize()
    }

    pub fn stop(&mut self) -> Result<(), RuntimeError> {
        self.shutdown()
    }

    pub fn classify_runtime_query(
        &self,
        prompt: &str,
    ) -> Result<Option<ReadOnlyRuntimeQuery>, RuntimeError> {
        self.provider.readiness()?;
        self.provider.select_runtime_query(prompt)
    }

    pub fn preflight(&self, prompt: &str) -> Result<AITurnPreflight, RuntimeError> {
        self.preflight_with_context(prompt, None)
    }

    pub fn preflight_with_context(
        &self,
        prompt: &str,
        approved_runtime_context: Option<&str>,
    ) -> Result<AITurnPreflight, RuntimeError> {
        self.provider.readiness()?;
        let mut preflight = self.provider.preflight(prompt)?;
        if preflight.suggestion.as_ref().is_some_and(|suggestion| {
            !prompt
                .to_lowercase()
                .contains(&suggestion.value.to_lowercase())
        }) {
            preflight.suggestion = None;
        }
        if preflight.plan_candidate.as_ref().is_some_and(|candidate| {
            !plan_candidate_is_grounded(prompt, approved_runtime_context, candidate)
        }) {
            preflight.plan_candidate = None;
        }

        preflight.memory_proposal = preflight.memory_proposal.take().and_then(|proposal| {
            validate_memory_proposal(prompt, approved_runtime_context, proposal)
        });

        // The runtime exposes one explicit proposal/approval lane. A grounded
        // workspace suggestion takes precedence over a memory proposal, while a
        // non-executable plan remains independently reviewable.
        if preflight.suggestion.is_some() {
            preflight.memory_proposal = None;
        }

        Ok(preflight)
    }

    pub fn conversation_status(&self) -> ConversationStatus {
        let (user_turns, assistant_turns) = self.active_session.completed_turn_counts();
        ConversationStatus {
            session_id: self.active_session.id.clone(),
            model: self.provider.model_name().to_string(),
            user_turns,
            assistant_turns,
            in_memory_only: true,
        }
    }

    pub fn new_conversation(&mut self) -> ConversationStatus {
        self.next_session_id += 1;
        self.active_session = AISession::new(
            format!("session-{}", self.next_session_id),
            self.context.clone(),
        )
        .with_provider(self.provider.clone());
        self.conversation_status()
    }

    pub fn conversation_checkpoint(&self) -> AISession {
        self.active_session.clone()
    }

    pub fn restore_conversation(&mut self, checkpoint: AISession) {
        self.active_session = checkpoint;
    }

    pub fn process_request(&mut self, request: AIRequest) -> Result<AIResponse, RuntimeError> {
        self.stream_conversation_turn(request, None, &mut |_| {})
    }

    pub fn stream_conversation_turn(
        &mut self,
        request: AIRequest,
        observation: Option<String>,
        on_chunk: &mut dyn FnMut(&str),
    ) -> Result<AIResponse, RuntimeError> {
        self.stream_conversation_turn_with_context(request, None, observation, on_chunk)
    }

    pub fn stream_conversation_turn_with_context(
        &mut self,
        request: AIRequest,
        runtime_context: Option<String>,
        observation: Option<String>,
        on_chunk: &mut dyn FnMut(&str),
    ) -> Result<AIResponse, RuntimeError> {
        let original = self.active_session.clone();
        let (response, updated) =
            self.execute_turn(&original, request, runtime_context, observation, on_chunk)?;
        self.active_session = updated;
        Ok(response)
    }

    pub fn process_request_with_session(
        &mut self,
        session: &mut AISession,
        request: AIRequest,
    ) -> Result<AIResponse, RuntimeError> {
        let original = session.clone();
        let (response, updated) = self.execute_turn(&original, request, None, None, &mut |_| {})?;
        *session = updated.clone();

        let mut sessions = self.sessions.lock().unwrap();
        if let Some(existing) = sessions.iter_mut().find(|entry| entry.id == updated.id) {
            *existing = updated;
        } else {
            sessions.push(updated);
        }
        Ok(response)
    }

    fn execute_turn(
        &self,
        session: &AISession,
        request: AIRequest,
        runtime_context: Option<String>,
        observation: Option<String>,
        on_chunk: &mut dyn FnMut(&str),
    ) -> Result<(AIResponse, AISession), RuntimeError> {
        self.requests.lock().unwrap().push(request.clone());
        self.publish_event(RuntimeEvent::AIRequestSubmitted {
            request_id: request.id.clone(),
            prompt: request.prompt.clone(),
        });

        if let Err(error) = self.provider.readiness() {
            self.publish_failure(&request.id, &error);
            return Err(error);
        }

        let mut messages = Vec::new();
        if let Some(runtime_context) = runtime_context {
            messages.push(ChatMessage::system(runtime_context));
        }
        messages.extend(session.provider_chat_history());
        if let Some(observation) = observation {
            messages.push(ChatMessage::system(observation));
        }
        messages.push(ChatMessage::user(request.prompt.clone()));

        let started = Instant::now();
        let content = match self.provider.stream_chat(&messages, on_chunk) {
            Ok(content) => content,
            Err(error) => {
                self.publish_failure(&request.id, &error);
                return Err(error);
            }
        };

        let mut updated = session.clone();
        updated.add_message(AIMessage::User(UserMessage::new(request.prompt.clone())));
        updated.add_message(AIMessage::Assistant(AssistantMessage::new(content.clone())));

        let response = AIResponse {
            request_id: request.id,
            content,
            model: self.provider.model_name().to_string(),
            tokens_used: 0,
            duration_ms: started.elapsed().as_millis() as u64,
        };
        self.publish_event(RuntimeEvent::AIResponseReceived {
            request_id: response.request_id.clone(),
            model: response.model.clone(),
            content: response.content.clone(),
        });
        Ok((response, updated))
    }

    fn publish_failure(&self, request_id: &str, error: &RuntimeError) {
        self.publish_event(RuntimeEvent::AIRequestFailed {
            request_id: request_id.to_string(),
            error: error.to_string(),
        });
    }

    pub fn publish_event(&self, event: RuntimeEvent) {
        self.event_bus.publish(&event);
    }

    pub fn set_event_bus(&mut self, event_bus: Arc<EventBus>) {
        self.event_bus = event_bus;
    }
}

fn plan_candidate_is_grounded(
    prompt: &str,
    approved_runtime_context: Option<&str>,
    candidate: &PlanCandidate,
) -> bool {
    text_is_grounded_in_sources(prompt, approved_runtime_context, candidate.goal())
        && candidate.steps().iter().all(|step| {
            text_is_grounded_in_sources(prompt, approved_runtime_context, step.description())
        })
}

fn validate_memory_proposal(
    prompt: &str,
    approved_runtime_context: Option<&str>,
    proposal: ProjectMemoryProposal,
) -> Option<ProjectMemoryProposal> {
    match proposal.mutation {
        ProjectMemoryMutation::Forget { .. } => None,
        ProjectMemoryMutation::Remember { kind, content } => {
            let content = validate_memory_content(&content).ok()?;
            let grounded_in_prompt = text_is_grounded(prompt, &content);
            let grounded_in_context =
                approved_runtime_context.is_some_and(|context| text_is_grounded(context, &content));
            if !grounded_in_prompt && !grounded_in_context {
                return None;
            }
            if grounded_in_prompt
                && approved_runtime_context.is_some_and(|context| {
                    context_contains_duplicate_memory(context, kind, &content)
                })
            {
                return None;
            }

            Some(ProjectMemoryProposal {
                mutation: ProjectMemoryMutation::Remember { kind, content },
                source: proposal.source,
            })
        }
        ProjectMemoryMutation::Supersede {
            memory_id,
            kind,
            content,
        } => {
            let content = validate_memory_content(&content).ok()?;
            if !text_is_grounded_in_sources(prompt, approved_runtime_context, &content) {
                return None;
            }
            if !approved_runtime_context
                .is_some_and(|context| context_contains_memory_id(context, &memory_id))
            {
                return None;
            }

            Some(ProjectMemoryProposal {
                mutation: ProjectMemoryMutation::Supersede {
                    memory_id,
                    kind,
                    content,
                },
                source: proposal.source,
            })
        }
    }
}

fn context_contains_duplicate_memory(
    context: &str,
    kind: ProjectMemoryKind,
    content: &str,
) -> bool {
    let kind_marker = format!("[{}]", kind.label()).to_ascii_lowercase();
    let expected = canonical_tokens(content);

    context.lines().any(|line| {
        let normalized_line = line.to_ascii_lowercase();
        if !normalized_line.contains(&kind_marker) {
            return false;
        }
        line.split_once(": ")
            .is_some_and(|(_, existing)| canonical_tokens(existing) == expected)
    })
}

fn context_contains_memory_id(context: &str, memory_id: &str) -> bool {
    context
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '-')
        .any(|token| token == memory_id)
}

fn text_is_grounded_in_sources(
    prompt: &str,
    approved_runtime_context: Option<&str>,
    candidate: &str,
) -> bool {
    text_is_grounded(prompt, candidate)
        || approved_runtime_context.is_some_and(|context| text_is_grounded(context, candidate))
}

fn text_is_grounded(source: &str, candidate: &str) -> bool {
    let source_tokens = canonical_tokens(source);
    let candidate_tokens = canonical_tokens(candidate);
    if candidate_tokens.is_empty() || candidate_tokens.len() > source_tokens.len() {
        return false;
    }

    source_tokens
        .windows(candidate_tokens.len())
        .any(|window| window == candidate_tokens.as_slice())
}

fn canonical_tokens(value: &str) -> Vec<String> {
    value
        .split(|character: char| !character.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(canonical_token)
        .collect()
}

fn canonical_token(value: &str) -> String {
    let mut token = value.to_lowercase();

    if token.len() > 4 && token.ends_with("ing") {
        token.truncate(token.len() - 3);
        let mut chars = token.chars().rev();
        let doubled = matches!(
            (chars.next(), chars.next()),
            (Some(last), Some(previous)) if last == previous
        );
        if doubled {
            token.pop();
        }
    } else if token.len() > 3 && token.ends_with("ed") {
        token.truncate(token.len() - 2);
    }

    if token.len() > 4 && token.ends_with('e') {
        token.pop();
    }

    token
}

impl RuntimeService for AIService {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn initialize(&mut self) -> Result<(), RuntimeError> {
        self.health = HealthStatus::Healthy;
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), RuntimeError> {
        self.health = HealthStatus::ShuttingDown;
        Ok(())
    }

    fn health(&self) -> HealthStatus {
        self.health
    }

    fn name(&self) -> &'static str {
        "AISystemService"
    }

    fn dependencies(&self) -> Vec<&'static str> {
        vec!["CoreLoggerService"]
    }

    fn resources_required(&self) -> Vec<ResourceAllocation> {
        vec![]
    }

    fn restart_policy(&self) -> RestartPolicy {
        RestartPolicy::OnFailure
    }
}
