use std::env;
use std::fmt;
use std::io::{BufRead, BufReader};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use serde::{Deserialize, Serialize};

use crate::ai::chat::{ChatMessage, ChatRole};
use crate::runtime::error::RuntimeError;
use crate::runtime::permission::Permission;
use crate::runtime::plan::{PermissionLevel, PlanCandidate, PlanPermission, PlanRisk, PlanStep};
use crate::runtime::project_memory::{
    MemorySource, ProjectMemoryMutation, ProjectMemoryProposal, parse_memory_kind,
    validate_memory_content,
};
use crate::runtime::read_only_query::ReadOnlyRuntimeQuery;
use crate::runtime::workspace_context::{
    WorkspaceField, WorkspaceSuggestion, validate_workspace_value,
};

const DEFAULT_OLLAMA_BASE_URL: &str = "http://localhost:11434";
const DEFAULT_OLLAMA_MODEL: &str = "qwen3.5:9b-q4_K_M";
const DEFAULT_OLLAMA_TIMEOUT_SECONDS: u64 = 120;
const QWEN_35_PROTOTYPE_MODEL: &str = DEFAULT_OLLAMA_MODEL;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AITurnPreflight {
    pub query: Option<ReadOnlyRuntimeQuery>,
    pub suggestion: Option<WorkspaceSuggestion>,
    pub plan_candidate: Option<PlanCandidate>,
    pub memory_proposal: Option<ProjectMemoryProposal>,
}

/// Safe provider completion metadata. Hidden reasoning text is never retained here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OllamaCompletionDiagnostics {
    pub done_reason: Option<String>,
    pub prompt_eval_count: Option<u64>,
    pub eval_count: Option<u64>,
    pub thinking_bytes: usize,
}

/// Provider abstraction for AI generation backends.
pub trait AIProvider: Send + Sync {
    fn generate(&self, prompt: &str) -> Result<String, RuntimeError>;
    fn model_name(&self) -> &str;
    fn health_check(&self) -> bool;
    fn provider_kind(&self) -> &str {
        "unknown"
    }
    fn endpoint(&self) -> Option<&str> {
        None
    }

    fn select_runtime_query(
        &self,
        _prompt: &str,
    ) -> Result<Option<ReadOnlyRuntimeQuery>, RuntimeError> {
        Ok(None)
    }

    fn preflight(&self, prompt: &str) -> Result<AITurnPreflight, RuntimeError> {
        Ok(AITurnPreflight {
            query: self.select_runtime_query(prompt)?,
            suggestion: None,
            plan_candidate: None,
            memory_proposal: None,
        })
    }

    fn stream_chat(
        &self,
        messages: &[ChatMessage],
        on_chunk: &mut dyn FnMut(&str),
    ) -> Result<String, RuntimeError> {
        let prompt = messages
            .iter()
            .rev()
            .find(|message| message.role == ChatRole::User)
            .map(|message| message.content.as_str())
            .ok_or_else(|| {
                RuntimeError::InvalidConfiguration(
                    "chat request requires at least one user message".to_string(),
                )
            })?;
        let response = self.generate(prompt)?;
        if response.is_empty() {
            return Err(RuntimeError::IOError(
                "AI provider produced no chat content".to_string(),
            ));
        }
        on_chunk(&response);
        Ok(response)
    }

    fn structured_chat(&self, messages: &[ChatMessage]) -> Result<String, RuntimeError> {
        self.stream_chat(messages, &mut |_| {})
    }

    fn readiness(&self) -> Result<(), RuntimeError> {
        if self.health_check() {
            Ok(())
        } else {
            Err(RuntimeError::ResourceUnavailable(format!(
                "AI provider '{}' is unavailable",
                self.model_name()
            )))
        }
    }
}

impl fmt::Debug for dyn AIProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AIProvider")
            .field("model", &self.model_name())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AIProviderConfig {
    pub provider: String,
    pub base_url: String,
    pub model: String,
    pub timeout_seconds: u64,
}

impl Default for AIProviderConfig {
    fn default() -> Self {
        Self {
            provider: "ollama".to_string(),
            base_url: DEFAULT_OLLAMA_BASE_URL.to_string(),
            model: DEFAULT_OLLAMA_MODEL.to_string(),
            timeout_seconds: DEFAULT_OLLAMA_TIMEOUT_SECONDS,
        }
    }
}

impl AIProviderConfig {
    pub fn from_env() -> Result<Self, RuntimeError> {
        let defaults = Self::default();

        let bear_provider = env::var("BEAR_AI_PROVIDER").ok().filter(|v| !v.is_empty());
        let wb_provider = env::var("WORKBENCH_AI_PROVIDER")
            .ok()
            .filter(|v| !v.is_empty());
        let provider = resolve_conflicting_var(
            &[
                ("BEAR_AI_PROVIDER", bear_provider),
                ("WORKBENCH_AI_PROVIDER", wb_provider),
            ],
            &defaults.provider,
        )?;

        let bear_base = env::var("BEAR_OLLAMA_BASE_URL")
            .ok()
            .filter(|v| !v.is_empty());
        let wb_base = env::var("WORKBENCH_OLLAMA_BASE_URL")
            .ok()
            .filter(|v| !v.is_empty());
        let ollama_base = env::var("OLLAMA_BASE_URL").ok().filter(|v| !v.is_empty());
        let base_url = resolve_conflicting_var(
            &[
                ("BEAR_OLLAMA_BASE_URL", bear_base),
                ("WORKBENCH_OLLAMA_BASE_URL", wb_base),
                ("OLLAMA_BASE_URL", ollama_base),
            ],
            &defaults.base_url,
        )?;

        let bear_model = env::var("BEAR_OLLAMA_MODEL").ok().filter(|v| !v.is_empty());
        let wb_model = env::var("WORKBENCH_OLLAMA_MODEL")
            .ok()
            .filter(|v| !v.is_empty());
        let ollama_model = env::var("OLLAMA_MODEL").ok().filter(|v| !v.is_empty());
        let model = resolve_conflicting_var(
            &[
                ("BEAR_OLLAMA_MODEL", bear_model),
                ("WORKBENCH_OLLAMA_MODEL", wb_model),
                ("OLLAMA_MODEL", ollama_model),
            ],
            &defaults.model,
        )?;

        let bear_timeout = env::var("BEAR_OLLAMA_TIMEOUT_SECONDS")
            .ok()
            .filter(|v| !v.is_empty());
        let wb_timeout = env::var("WORKBENCH_OLLAMA_TIMEOUT_SECONDS")
            .ok()
            .filter(|v| !v.is_empty());
        let ollama_timeout = env::var("OLLAMA_TIMEOUT_SECONDS")
            .ok()
            .filter(|v| !v.is_empty());
        let timeout_raw = resolve_conflicting_var(
            &[
                ("BEAR_OLLAMA_TIMEOUT_SECONDS", bear_timeout),
                ("WORKBENCH_OLLAMA_TIMEOUT_SECONDS", wb_timeout),
                ("OLLAMA_TIMEOUT_SECONDS", ollama_timeout),
            ],
            &defaults.timeout_seconds.to_string(),
        )?;

        let timeout_seconds = timeout_raw.trim().parse::<u64>().map_err(|_| {
            RuntimeError::InvalidConfiguration(format!(
                "OLLAMA_TIMEOUT_SECONDS must be a positive integer, got '{timeout_raw}'"
            ))
        })?;

        if timeout_seconds == 0 {
            return Err(RuntimeError::InvalidConfiguration(
                "OLLAMA_TIMEOUT_SECONDS must be greater than zero".to_string(),
            ));
        }

        Ok(Self {
            provider,
            base_url,
            model,
            timeout_seconds,
        })
    }
}

fn resolve_conflicting_var(
    vars: &[(&'static str, Option<String>)],
    default: &str,
) -> Result<String, RuntimeError> {
    let mut resolved: Option<(&'static str, String)> = None;
    for (name, val) in vars {
        if let Some(val) = val {
            if let Some((first_name, first_val)) = &resolved {
                if first_val != val {
                    return Err(RuntimeError::InvalidConfiguration(format!(
                        "Configuration conflict: both {first_name} ('{first_val}') and {name} ('{val}') are set with differing values. Resolve this ambiguity by setting only one variable."
                    )));
                }
            } else {
                resolved = Some((*name, val.clone()));
            }
        }
    }
    Ok(resolved
        .map(|(_, v)| v)
        .unwrap_or_else(|| default.to_string()))
}

pub fn build_provider(config: &AIProviderConfig) -> Result<SharedAIProvider, RuntimeError> {
    match config.provider.trim().to_ascii_lowercase().as_str() {
        "mock" => Ok(Arc::new(MockAIProvider::new("mock-response"))),
        "none" | "disabled" => Ok(Arc::new(DisabledAIProvider)),
        "ollama" => Ok(Arc::new(OllamaProvider::with_endpoint(
            config.model.clone(),
            config.base_url.clone(),
            Duration::from_secs(config.timeout_seconds),
        )?)),
        provider => Err(RuntimeError::InvalidConfiguration(format!(
            "unsupported AI provider '{provider}'; expected 'ollama', 'mock', or 'none'"
        ))),
    }
}

pub fn provider_from_env() -> Result<SharedAIProvider, RuntimeError> {
    let config = AIProviderConfig::from_env()?;
    build_provider(&config)
}

#[derive(Debug, Default)]
pub struct MockAIProvider {
    response: String,
    selected_query: Option<ReadOnlyRuntimeQuery>,
    scripted_preflight: Option<AITurnPreflight>,
    chunks: Vec<String>,
}

impl MockAIProvider {
    pub fn new(response: impl Into<String>) -> Self {
        let response = response.into();
        Self {
            chunks: vec![response.clone()],
            response,
            selected_query: None,
            scripted_preflight: None,
        }
    }

    pub fn scripted(selected_query: Option<ReadOnlyRuntimeQuery>, chunks: Vec<String>) -> Self {
        Self {
            response: chunks.concat(),
            selected_query,
            scripted_preflight: None,
            chunks,
        }
    }

    pub fn scripted_preflight(preflight: AITurnPreflight, chunks: Vec<String>) -> Self {
        Self {
            response: chunks.concat(),
            selected_query: preflight.query,
            scripted_preflight: Some(preflight),
            chunks,
        }
    }
}

impl AIProvider for MockAIProvider {
    fn generate(&self, prompt: &str) -> Result<String, RuntimeError> {
        Ok(format!(
            "{}\n[provider:mock] prompt={}",
            self.response, prompt
        ))
    }

    fn model_name(&self) -> &str {
        "mock-model"
    }

    fn health_check(&self) -> bool {
        true
    }

    fn provider_kind(&self) -> &str {
        "mock"
    }

    fn select_runtime_query(
        &self,
        _prompt: &str,
    ) -> Result<Option<ReadOnlyRuntimeQuery>, RuntimeError> {
        Ok(self.selected_query)
    }

    fn preflight(&self, _prompt: &str) -> Result<AITurnPreflight, RuntimeError> {
        Ok(self.scripted_preflight.clone().unwrap_or(AITurnPreflight {
            query: self.selected_query,
            suggestion: None,
            plan_candidate: None,
            memory_proposal: None,
        }))
    }

    fn stream_chat(
        &self,
        _messages: &[ChatMessage],
        on_chunk: &mut dyn FnMut(&str),
    ) -> Result<String, RuntimeError> {
        if self.chunks.is_empty() {
            return Err(RuntimeError::IOError(
                "mock stream produced no content".to_string(),
            ));
        }

        let mut response = String::new();
        for chunk in &self.chunks {
            if !chunk.is_empty() {
                on_chunk(chunk);
                response.push_str(chunk);
            }
        }

        if response.is_empty() {
            return Err(RuntimeError::IOError(
                "mock stream produced no content".to_string(),
            ));
        }
        Ok(response)
    }
}

/// Explicit standalone provider mode when no local or remote AI model is configured.
#[derive(Debug, Default)]
pub struct DisabledAIProvider;

impl AIProvider for DisabledAIProvider {
    fn generate(&self, _prompt: &str) -> Result<String, RuntimeError> {
        Err(RuntimeError::ResourceUnavailable(
            "AI provider is explicitly disabled (BEAR_AI_PROVIDER=none)".to_string(),
        ))
    }

    fn model_name(&self) -> &str {
        "none"
    }

    fn health_check(&self) -> bool {
        false
    }

    fn provider_kind(&self) -> &str {
        "none"
    }

    fn stream_chat(
        &self,
        _messages: &[ChatMessage],
        _on_chunk: &mut dyn FnMut(&str),
    ) -> Result<String, RuntimeError> {
        Err(RuntimeError::ResourceUnavailable(
            "AI provider is explicitly disabled (BEAR_AI_PROVIDER=none)".to_string(),
        ))
    }

    fn structured_chat(&self, _messages: &[ChatMessage]) -> Result<String, RuntimeError> {
        Err(RuntimeError::ResourceUnavailable(
            "AI provider is explicitly disabled (BEAR_AI_PROVIDER=none)".to_string(),
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OllamaThinkingPolicy {
    ProviderDefault,
    Disabled,
}

impl OllamaThinkingPolicy {
    fn for_model(model: &str) -> Self {
        if model.eq_ignore_ascii_case(QWEN_35_PROTOTYPE_MODEL) {
            Self::Disabled
        } else {
            Self::ProviderDefault
        }
    }

    const fn request_value(self) -> Option<bool> {
        match self {
            Self::ProviderDefault => None,
            Self::Disabled => Some(false),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OllamaProviderProfile {
    thinking: OllamaThinkingPolicy,
}

impl OllamaProviderProfile {
    fn for_model(model: &str) -> Self {
        Self {
            thinking: OllamaThinkingPolicy::for_model(model),
        }
    }
}

#[derive(Debug)]
pub struct OllamaProvider {
    model: String,
    base_url: String,
    client: Client,
    profile: OllamaProviderProfile,
    last_completion: Mutex<Option<OllamaCompletionDiagnostics>>,
}

impl OllamaProvider {
    pub fn new(model: impl Into<String>) -> Result<Self, RuntimeError> {
        Self::with_endpoint(
            model,
            DEFAULT_OLLAMA_BASE_URL,
            Duration::from_secs(DEFAULT_OLLAMA_TIMEOUT_SECONDS),
        )
    }

    pub fn with_endpoint(
        model: impl Into<String>,
        base_url: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeError> {
        let model = model.into().trim().to_string();
        if model.is_empty() {
            return Err(RuntimeError::InvalidConfiguration(
                "OLLAMA_MODEL cannot be blank".to_string(),
            ));
        }

        let base_url = base_url.into().trim().trim_end_matches('/').to_string();
        if base_url.is_empty() {
            return Err(RuntimeError::InvalidConfiguration(
                "OLLAMA_BASE_URL cannot be blank".to_string(),
            ));
        }

        let parsed_url = reqwest::Url::parse(&base_url).map_err(|error| {
            RuntimeError::InvalidConfiguration(format!(
                "OLLAMA_BASE_URL '{base_url}' is invalid: {error}"
            ))
        })?;
        if !matches!(parsed_url.scheme(), "http" | "https") {
            return Err(RuntimeError::InvalidConfiguration(format!(
                "OLLAMA_BASE_URL must use http or https, got '{}'",
                parsed_url.scheme()
            )));
        }

        if timeout.is_zero() {
            return Err(RuntimeError::InvalidConfiguration(
                "Ollama request timeout must be greater than zero".to_string(),
            ));
        }

        let client = Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|error| {
                RuntimeError::InvalidConfiguration(format!(
                    "failed to configure Ollama HTTP client: {error}"
                ))
            })?;
        let profile = OllamaProviderProfile::for_model(&model);

        Ok(Self {
            model,
            base_url,
            client,
            profile,
            last_completion: Mutex::new(None),
        })
    }

    pub fn last_completion_diagnostics(&self) -> Option<OllamaCompletionDiagnostics> {
        self.last_completion.lock().unwrap().clone()
    }

    fn clear_completion_diagnostics(&self) {
        *self.last_completion.lock().unwrap() = None;
    }

    fn record_completion_diagnostics(&self, diagnostics: OllamaCompletionDiagnostics) {
        *self.last_completion.lock().unwrap() = Some(diagnostics);
    }

    fn thinking_request_value(&self) -> Option<bool> {
        self.profile.thinking.request_value()
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    fn map_request_error(&self, operation: &str, error: reqwest::Error) -> RuntimeError {
        if error.is_timeout() {
            RuntimeError::ResourceUnavailable(format!(
                "Ollama request timed out while {operation} at {}",
                self.base_url
            ))
        } else if error.is_connect() {
            RuntimeError::ResourceUnavailable(format!(
                "Ollama is unavailable at {} while {operation}",
                self.base_url
            ))
        } else {
            RuntimeError::IOError(format!("Ollama request failed while {operation}: {error}"))
        }
    }

    fn response_error(&self, response: Response, operation: &str) -> RuntimeError {
        let status = response.status();
        let body = response.text().unwrap_or_default();
        let message = serde_json::from_str::<OllamaErrorResponse>(&body)
            .map(|payload| payload.error)
            .unwrap_or_else(|_| {
                if body.trim().is_empty() {
                    format!("HTTP {status}")
                } else {
                    body
                }
            });
        let normalized_message = message.to_ascii_lowercase();

        if status == StatusCode::NOT_FOUND || normalized_message.contains("not found") {
            RuntimeError::ResourceUnavailable(format!(
                "Ollama could not {operation} for model '{}': {message}",
                self.model
            ))
        } else {
            RuntimeError::IOError(format!("Ollama failed to {operation}: {message}"))
        }
    }

    fn classifier_messages(&self, prompt: &str) -> Vec<ChatMessage> {
        let mut instructions = String::from(
            "Select at most one WorkbenchOS read-only runtime query needed to answer the user, optionally suggest one authoritative workspace focus update, optionally propose one non-executable plan, and optionally propose one durable project memory. \
Return only JSON with keys command, suggestion, plan, and memory. command may be a command name or null. suggestion may be null or {\"field\":\"project|task\",\"value\":\"value\"}. \
plan may be null or {\"goal\":\"goal\",\"steps\":[{\"description\":\"step\",\"capability\":null,\"permission\":\"safe|sensitive|critical\"}],\"permissions\":[],\"risks\":[],\"expected_results\":[],\"rollback_notes\":[]}. \
memory may be null or {\"kind\":\"architecture|milestone|blocker|next-task\",\"content\":\"single grounded sentence\",\"supersedes\":null}. Set supersedes to an existing memory ID only when replacing it. Never forget memory through AI preflight. \
A plan is review-only and non-executable. Memory is only a proposal and requires explicit approval. Never invent a command, never claim a suggestion was applied, never claim a plan was executed, and never claim memory was saved. Approved commands:\n",
        );
        for query in ReadOnlyRuntimeQuery::ALL {
            instructions.push_str("- ");
            instructions.push_str(query.command());
            instructions.push_str(": ");
            instructions.push_str(query.description());
            instructions.push('\n');
        }

        vec![ChatMessage::system(instructions), ChatMessage::user(prompt)]
    }

    fn execute_preflight(&self, prompt: &str) -> Result<AITurnPreflight, RuntimeError> {
        let messages = self.classifier_messages(prompt);
        let response = self
            .client
            .post(self.endpoint("/api/chat"))
            .json(&OllamaChatRequest {
                model: &self.model,
                messages: &messages,
                stream: false,
                format: Some("json"),
                think: self.thinking_request_value(),
            })
            .send()
            .map_err(|error| self.map_request_error("classifying an AI turn", error))?;

        if !response.status().is_success() {
            return Err(self.response_error(response, "classify an AI turn"));
        }

        let response = response.json::<OllamaChatResponse>().map_err(|error| {
            RuntimeError::IOError(format!("invalid Ollama chat response: {error}"))
        })?;
        let selection =
            match serde_json::from_str::<PreflightSelection>(response.message.content.trim()) {
                Ok(selection) => selection,
                Err(_) => return Ok(AITurnPreflight::default()),
            };

        let query = selection
            .command
            .as_deref()
            .and_then(ReadOnlyRuntimeQuery::parse);
        let suggestion = selection.suggestion.and_then(|raw| {
            let field = match raw.field.trim().to_ascii_lowercase().as_str() {
                "project" => WorkspaceField::Project,
                "task" => WorkspaceField::Task,
                _ => return None,
            };
            let value = validate_workspace_value(field, &raw.value).ok()?;
            WorkspaceSuggestion::new(field, value).ok()
        });
        let plan_candidate = selection
            .plan
            .and_then(|value| serde_json::from_value::<RawPlanCandidate>(value).ok())
            .and_then(build_plan_candidate);
        let memory_proposal = selection
            .memory
            .and_then(|value| serde_json::from_value::<RawProjectMemoryProposal>(value).ok())
            .and_then(build_memory_proposal);

        Ok(AITurnPreflight {
            query,
            suggestion,
            plan_candidate,
            memory_proposal,
        })
    }
}

impl AIProvider for OllamaProvider {
    fn generate(&self, prompt: &str) -> Result<String, RuntimeError> {
        let response = self
            .client
            .post(self.endpoint("/api/generate"))
            .json(&GenerateRequest {
                model: &self.model,
                prompt,
                stream: false,
                think: self.thinking_request_value(),
            })
            .send()
            .map_err(|error| self.map_request_error("generating a response", error))?;

        if !response.status().is_success() {
            return Err(self.response_error(response, "generate a response"));
        }

        response
            .json::<GenerateResponse>()
            .map(|payload| payload.response)
            .map_err(|error| {
                RuntimeError::IOError(format!("invalid Ollama response payload: {error}"))
            })
    }

    fn model_name(&self) -> &str {
        &self.model
    }

    fn health_check(&self) -> bool {
        self.readiness().is_ok()
    }

    fn provider_kind(&self) -> &str {
        "ollama"
    }

    fn endpoint(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    fn select_runtime_query(
        &self,
        prompt: &str,
    ) -> Result<Option<ReadOnlyRuntimeQuery>, RuntimeError> {
        Ok(self.execute_preflight(prompt)?.query)
    }

    fn preflight(&self, prompt: &str) -> Result<AITurnPreflight, RuntimeError> {
        self.execute_preflight(prompt)
    }

    fn structured_chat(&self, messages: &[ChatMessage]) -> Result<String, RuntimeError> {
        let response = self
            .client
            .post(self.endpoint("/api/chat"))
            .json(&OllamaChatRequest {
                model: &self.model,
                messages,
                stream: false,
                format: Some("json"),
                think: self.thinking_request_value(),
            })
            .send()
            .map_err(|error| self.map_request_error("running structured chat", error))?;

        if !response.status().is_success() {
            return Err(self.response_error(response, "run structured chat"));
        }

        let response = response.json::<OllamaChatResponse>().map_err(|error| {
            RuntimeError::IOError(format!("invalid Ollama structured chat response: {error}"))
        })?;

        if response.message.content.trim().is_empty() {
            return Err(RuntimeError::ProviderCompletedWithoutContent(
                "Ollama structured chat completed without visible assistant content".to_string(),
            ));
        }

        Ok(response.message.content)
    }

    fn stream_chat(
        &self,
        messages: &[ChatMessage],
        on_chunk: &mut dyn FnMut(&str),
    ) -> Result<String, RuntimeError> {
        self.clear_completion_diagnostics();
        let response = self
            .client
            .post(self.endpoint("/api/chat"))
            .json(&OllamaChatRequest {
                model: &self.model,
                messages,
                stream: true,
                format: None,
                think: self.thinking_request_value(),
            })
            .send()
            .map_err(|error| self.map_request_error("streaming a chat response", error))?;

        if !response.status().is_success() {
            return Err(self.response_error(response, "stream a chat response"));
        }

        let mut reader = BufReader::new(response);
        let mut line = String::new();
        let mut assembled = String::new();
        let mut done = false;
        let mut diagnostics = OllamaCompletionDiagnostics::default();

        loop {
            line.clear();
            let bytes_read = reader.read_line(&mut line).map_err(|error| {
                RuntimeError::IOError(format!("failed reading Ollama chat stream: {error}"))
            })?;
            if bytes_read == 0 {
                break;
            }
            if line.trim().is_empty() {
                continue;
            }

            let chunk =
                serde_json::from_str::<OllamaChatResponse>(line.trim()).map_err(|error| {
                    RuntimeError::IOError(format!("invalid Ollama chat stream chunk: {error}"))
                })?;

            diagnostics.thinking_bytes = diagnostics
                .thinking_bytes
                .saturating_add(chunk.message.thinking.len());
            if let Some(done_reason) = chunk.done_reason {
                diagnostics.done_reason = Some(done_reason);
            }
            if let Some(prompt_eval_count) = chunk.prompt_eval_count {
                diagnostics.prompt_eval_count = Some(prompt_eval_count);
            }
            if let Some(eval_count) = chunk.eval_count {
                diagnostics.eval_count = Some(eval_count);
            }

            if !chunk.message.content.is_empty() {
                on_chunk(&chunk.message.content);
                assembled.push_str(&chunk.message.content);
            }
            if chunk.done {
                done = true;
                self.record_completion_diagnostics(diagnostics.clone());
                break;
            }
        }

        if !done {
            return Err(RuntimeError::IOError(
                "Ollama chat stream ended without done: true".to_string(),
            ));
        }
        if assembled.is_empty() {
            return Err(RuntimeError::ProviderCompletedWithoutContent(format!(
                "Ollama chat completed without visible assistant content; done_reason={}; prompt_eval_count={}; eval_count={}; thinking_bytes={}",
                diagnostics.done_reason.as_deref().unwrap_or("unknown"),
                format_optional_count(diagnostics.prompt_eval_count),
                format_optional_count(diagnostics.eval_count),
                diagnostics.thinking_bytes,
            )));
        }
        if diagnostics.done_reason.as_deref() == Some("length") {
            return Err(RuntimeError::ProviderCompletedWithoutContent(format!(
                "Ollama chat completion was truncated; done_reason=length; prompt_eval_count={}; eval_count={}; thinking_bytes={}",
                format_optional_count(diagnostics.prompt_eval_count),
                format_optional_count(diagnostics.eval_count),
                diagnostics.thinking_bytes,
            )));
        }
        Ok(assembled)
    }

    fn readiness(&self) -> Result<(), RuntimeError> {
        let response = self
            .client
            .get(self.endpoint("/api/tags"))
            .send()
            .map_err(|error| self.map_request_error("checking model readiness", error))?;

        if !response.status().is_success() {
            return Err(self.response_error(response, "list installed models"));
        }

        let tags = response.json::<TagsResponse>().map_err(|error| {
            RuntimeError::IOError(format!("invalid Ollama model-list response: {error}"))
        })?;
        let installed = tags
            .models
            .iter()
            .any(|model| model.name == self.model || model.model == self.model);

        if installed {
            Ok(())
        } else {
            Err(RuntimeError::ResourceUnavailable(format!(
                "Model '{}' is not installed in Ollama; run `ollama pull {}`",
                self.model, self.model
            )))
        }
    }
}

fn format_optional_count(value: Option<u64>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn build_plan_candidate(raw: RawPlanCandidate) -> Option<PlanCandidate> {
    let steps = raw
        .steps
        .into_iter()
        .enumerate()
        .map(|(index, step)| {
            PlanStep::new(
                (index + 1) as u32,
                step.description,
                step.capability.as_deref(),
                parse_permission_level(&step.permission)?,
            )
            .ok()
        })
        .collect::<Option<Vec<_>>>()?;

    let permissions = raw
        .permissions
        .into_iter()
        .map(|permission| {
            let parsed = permission
                .permissions
                .into_iter()
                .map(|name| parse_permission(&name))
                .collect::<Option<Vec<_>>>()?;
            PlanPermission::new(
                parse_permission_level(&permission.level)?,
                permission.reason,
                parsed,
            )
            .ok()
        })
        .collect::<Option<Vec<_>>>()?;

    let risks = raw
        .risks
        .into_iter()
        .map(|risk| PlanRisk::new(risk.description, risk.mitigation).ok())
        .collect::<Option<Vec<_>>>()?;

    PlanCandidate::new(
        raw.goal,
        steps,
        permissions,
        risks,
        raw.expected_results,
        raw.rollback_notes,
    )
    .ok()
}

fn build_memory_proposal(raw: RawProjectMemoryProposal) -> Option<ProjectMemoryProposal> {
    let kind = parse_memory_kind(&raw.kind)?;
    let content = validate_memory_content(&raw.content).ok()?;
    let mutation = match raw.supersedes.map(|value| value.trim().to_string()) {
        Some(memory_id) if !memory_id.is_empty() => ProjectMemoryMutation::Supersede {
            memory_id,
            kind,
            content,
        },
        _ => ProjectMemoryMutation::Remember { kind, content },
    };

    Some(ProjectMemoryProposal {
        mutation,
        source: MemorySource::AiSuggestedAndApproved,
    })
}

fn parse_permission_level(value: &str) -> Option<PermissionLevel> {
    match value.trim().to_ascii_lowercase().as_str() {
        "safe" => Some(PermissionLevel::Safe),
        "sensitive" => Some(PermissionLevel::Sensitive),
        "critical" => Some(PermissionLevel::Critical),
        _ => None,
    }
}

fn parse_permission(value: &str) -> Option<Permission> {
    match value.trim().to_ascii_uppercase().replace('-', "_").as_str() {
        "READ" => Some(Permission::Read),
        "WRITE" => Some(Permission::Write),
        "EXECUTE" => Some(Permission::Execute),
        "NETWORK" => Some(Permission::Network),
        "HARDWARE" => Some(Permission::Hardware),
        "MODEL_ACCESS" => Some(Permission::ModelAccess),
        "RESEARCH" => Some(Permission::Research),
        "ADMINISTRATIVE" => Some(Permission::Administrative),
        _ => None,
    }
}

#[derive(Debug, Serialize)]
struct GenerateRequest<'a> {
    model: &'a str,
    prompt: &'a str,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    think: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct GenerateResponse {
    response: String,
}

#[derive(Debug, Serialize)]
struct OllamaChatRequest<'a> {
    model: &'a str,
    messages: &'a [ChatMessage],
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    think: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct OllamaChatMessage {
    #[serde(default)]
    content: String,
    #[serde(default)]
    thinking: String,
}

#[derive(Debug, Deserialize)]
struct OllamaChatResponse {
    message: OllamaChatMessage,
    #[serde(default)]
    done: bool,
    #[serde(default)]
    done_reason: Option<String>,
    #[serde(default)]
    prompt_eval_count: Option<u64>,
    #[serde(default)]
    eval_count: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct PreflightSelection {
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    suggestion: Option<RawWorkspaceSuggestion>,
    #[serde(default)]
    plan: Option<serde_json::Value>,
    #[serde(default)]
    memory: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct RawWorkspaceSuggestion {
    field: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct RawPlanCandidate {
    goal: String,
    #[serde(default)]
    steps: Vec<RawPlanStep>,
    #[serde(default)]
    permissions: Vec<RawPlanPermission>,
    #[serde(default)]
    risks: Vec<RawPlanRisk>,
    #[serde(default)]
    expected_results: Vec<String>,
    #[serde(default)]
    rollback_notes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawProjectMemoryProposal {
    kind: String,
    content: String,
    #[serde(default)]
    supersedes: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawPlanStep {
    description: String,
    #[serde(default)]
    capability: Option<String>,
    permission: String,
}

#[derive(Debug, Deserialize)]
struct RawPlanPermission {
    level: String,
    reason: String,
    #[serde(default)]
    permissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawPlanRisk {
    description: String,
    mitigation: String,
}

#[derive(Debug, Deserialize)]
struct TagsResponse {
    #[serde(default)]
    models: Vec<ModelSummary>,
}

#[derive(Debug, Deserialize)]
struct ModelSummary {
    #[serde(default)]
    name: String,
    #[serde(default)]
    model: String,
}

#[derive(Debug, Deserialize)]
struct OllamaErrorResponse {
    error: String,
}

pub type SharedAIProvider = Arc<dyn AIProvider>;
