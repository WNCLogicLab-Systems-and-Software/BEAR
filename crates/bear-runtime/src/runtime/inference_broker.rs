use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixListener;

use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_MAX_REQUEST_BYTES: usize = 65_536; // 64 KB
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1_048_576; // 1 MB
pub const DEFAULT_MAX_TOKENS_BUDGET: u32 = 2048;
pub const DEFAULT_MAX_CUMULATIVE_TOKENS: u64 = 32_768;
pub const DEFAULT_MAX_SESSION_TURNS: u32 = 50;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct InferenceBrokerConfig {
    pub session_id: String,
    pub allowed_models: HashSet<String>,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub max_tokens_budget: u32,
    pub max_cumulative_tokens: u64,
    pub max_session_turns: u32,
    pub request_timeout: Duration,
    pub upstream_base_url: String,
    pub revocation_flag: Arc<AtomicBool>,
}

impl InferenceBrokerConfig {
    pub fn new(session_id: impl Into<String>, allowed_models: HashSet<String>) -> Self {
        Self {
            session_id: session_id.into(),
            allowed_models,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_tokens_budget: DEFAULT_MAX_TOKENS_BUDGET,
            max_cumulative_tokens: DEFAULT_MAX_CUMULATIVE_TOKENS,
            max_session_turns: DEFAULT_MAX_SESSION_TURNS,
            request_timeout: DEFAULT_TIMEOUT,
            upstream_base_url: "http://127.0.0.1:11434".to_string(),
            revocation_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_upstream(mut self, url: impl Into<String>) -> Self {
        self.upstream_base_url = url.into();
        self
    }

    pub fn with_max_request_bytes(mut self, bytes: usize) -> Self {
        self.max_request_bytes = bytes;
        self
    }

    pub fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    pub fn with_tokens_budget(mut self, budget: u32) -> Self {
        self.max_tokens_budget = budget;
        self
    }

    pub fn with_max_cumulative_tokens(mut self, tokens: u64) -> Self {
        self.max_cumulative_tokens = tokens;
        self
    }

    pub fn with_max_session_turns(mut self, turns: u32) -> Self {
        self.max_session_turns = turns;
        self
    }
}

/// Apply the already-authorized per-turn token limit to the provider request.
pub(super) fn apply_token_budget(parsed_body: &mut Value, path: &str, effective_budget: u32) {
    let mut budget_configured = false;

    if let Some(max_tokens) = parsed_body.get_mut("max_tokens") {
        if let Some(num) = max_tokens.as_u64() {
            if num > effective_budget as u64 {
                *max_tokens = json!(effective_budget);
            }
            budget_configured = true;
        }
    }
    if let Some(max_completion) = parsed_body.get_mut("max_completion_tokens") {
        if let Some(num) = max_completion.as_u64() {
            if num > effective_budget as u64 {
                *max_completion = json!(effective_budget);
            }
            budget_configured = true;
        }
    }
    if let Some(options) = parsed_body.get_mut("options") {
        if let Some(num_predict) = options.get_mut("num_predict") {
            if let Some(num) = num_predict.as_u64() {
                if num > effective_budget as u64 {
                    *num_predict = json!(effective_budget);
                }
                budget_configured = true;
            }
        }
    }

    // If no token limit parameter was supplied, inject default budget to prevent unbounded CPU execution
    if !budget_configured {
        if path.starts_with("/v1/") {
            parsed_body["max_tokens"] = json!(effective_budget);
        } else if path.starts_with("/api/") {
            if !parsed_body
                .get("options")
                .map(|o| o.is_object())
                .unwrap_or(false)
            {
                parsed_body["options"] = json!({});
            }
            if let Some(options) = parsed_body.get_mut("options") {
                options["num_predict"] = json!(effective_budget);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokeredToolCallProposal {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

/// Decode provider-supplied tool proposals as data, never as execution authority.
/// Preserve provider IDs; allocate a fallback only when no string ID is present.
pub(super) fn parse_tool_call_proposal(call: &Value, index: usize) -> BrokeredToolCallProposal {
    let id = call
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("call_{index}"));
    let function = call.get("function");
    let name = function
        .and_then(|value| value.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let arguments = function
        .and_then(|value| value.get("arguments"))
        .map(|value| match value.as_str() {
            Some(text) => text.to_owned(),
            None => value.to_string(),
        })
        .unwrap_or_default();
    BrokeredToolCallProposal {
        id,
        name,
        arguments,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerTurnReport {
    pub session_id: String,
    pub method: String,
    pub path: String,
    pub model: Option<String>,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub response_status: u16,
    pub duration_ms: u64,
    pub blocked: bool,
    pub rejection_reason: Option<String>,
    #[serde(default)]
    pub proposed_tool_calls: Vec<BrokeredToolCallProposal>,
    #[serde(default)]
    pub uncertain_consumption: bool,
}

impl BrokerTurnReport {
    pub fn blocked(
        session_id: impl Into<String>,
        method: impl Into<String>,
        path: impl Into<String>,
        model: Option<String>,
        response_status: u16,
        duration_ms: u64,
        rejection_reason: impl Into<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            method: method.into(),
            path: path.into(),
            model,
            prompt_tokens: None,
            completion_tokens: None,
            response_status,
            duration_ms,
            blocked: true,
            rejection_reason: Some(rejection_reason.into()),
            proposed_tool_calls: Vec::new(),
            uncertain_consumption: false,
        }
    }

    pub fn ok(
        session_id: impl Into<String>,
        method: impl Into<String>,
        path: impl Into<String>,
        model: Option<String>,
        prompt_tokens: Option<u64>,
        completion_tokens: Option<u64>,
        response_status: u16,
        duration_ms: u64,
        proposed_tool_calls: Vec<BrokeredToolCallProposal>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            method: method.into(),
            path: path.into(),
            model,
            prompt_tokens,
            completion_tokens,
            response_status,
            duration_ms,
            blocked: false,
            rejection_reason: None,
            proposed_tool_calls,
            uncertain_consumption: false,
        }
    }
}

#[derive(Debug)]
pub enum BrokerError {
    Io(std::io::Error),
    HttpClient(reqwest::Error),
    MalformedRequest(String),
    SessionRevoked,
    SecurityViolation(String),
}

impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::HttpClient(err) => write!(f, "HTTP client error: {err}"),
            Self::MalformedRequest(msg) => write!(f, "Malformed HTTP request: {msg}"),
            Self::SessionRevoked => write!(f, "Session revoked"),
            Self::SecurityViolation(msg) => write!(f, "Security violation: {msg}"),
        }
    }
}

impl std::error::Error for BrokerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::HttpClient(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for BrokerError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<reqwest::Error> for BrokerError {
    fn from(err: reqwest::Error) -> Self {
        Self::HttpClient(err)
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct SessionBudgetLedger {
    pub cumulative_tokens_used: u64,
    pub in_flight_tokens_reserved: u64,
    pub turns_completed: u32,
    pub in_flight_turns_reserved: u32,
    #[serde(default)]
    pub uncertain_tokens_charged: u64,
}

#[derive(Debug)]
pub enum BudgetReservationError {
    SessionRevoked,
    TurnLimitExceeded {
        turns_completed: u32,
        max_turns: u32,
    },
    BudgetExhausted {
        estimated_prompt_tokens: u64,
        remaining_budget: u64,
        cumulative_tokens_used: u64,
        in_flight_tokens_reserved: u64,
        max_cumulative_tokens: u64,
    },
}

#[derive(Debug)]
pub struct ReservationLease {
    ledger: Arc<Mutex<SessionBudgetLedger>>,
    pub reserved_tokens: u64,
    pub effective_budget: u32,
    committed: bool,
    counter_tokens: Arc<AtomicU64>,
    counter_inflight: Arc<AtomicU64>,
    counter_turns: Arc<AtomicU32>,
}

impl Drop for ReservationLease {
    fn drop(&mut self) {
        if !self.committed && self.reserved_tokens > 0 {
            if let Ok(mut l) = self.ledger.lock() {
                l.in_flight_tokens_reserved = l
                    .in_flight_tokens_reserved
                    .saturating_sub(self.reserved_tokens);
                l.in_flight_turns_reserved = l.in_flight_turns_reserved.saturating_sub(1);
                self.counter_inflight
                    .store(l.in_flight_tokens_reserved, Ordering::SeqCst);
            }
        }
    }
}

impl ReservationLease {
    pub fn commit(self, actual_tokens: u64) {
        self.settle(actual_tokens, false);
    }

    pub fn commit_uncertain(self, uncertain_tokens: u64) {
        self.settle(uncertain_tokens, true);
    }

    /// Settle exactly one reservation and keep measured and uncertain charges distinct.
    fn settle(mut self, tokens: u64, uncertain: bool) {
        self.committed = true;
        if let Ok(mut l) = self.ledger.lock() {
            l.in_flight_tokens_reserved = l
                .in_flight_tokens_reserved
                .saturating_sub(self.reserved_tokens);
            l.in_flight_turns_reserved = l.in_flight_turns_reserved.saturating_sub(1);
            l.cumulative_tokens_used = l.cumulative_tokens_used.saturating_add(tokens);
            if uncertain {
                l.uncertain_tokens_charged = l.uncertain_tokens_charged.saturating_add(tokens);
            }
            l.turns_completed = l.turns_completed.saturating_add(1);

            self.counter_tokens
                .store(l.cumulative_tokens_used, Ordering::SeqCst);
            self.counter_inflight
                .store(l.in_flight_tokens_reserved, Ordering::SeqCst);
            self.counter_turns
                .store(l.turns_completed, Ordering::SeqCst);
        }
    }
}

/// Reads a line from `reader` up to `max_len` bytes into `buf`.
/// Returns Ok(Some(bytes_read)) if a line was read,
/// Ok(None) on immediate EOF,
/// or Err(BrokerError) if the line exceeds `max_len` before a newline or contains invalid UTF-8.
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_len: usize,
) -> Result<Option<usize>, BrokerError> {
    buf.clear();
    let mut total_read = 0;
    while total_read < max_len {
        let available = reader.fill_buf().map_err(BrokerError::Io)?;
        if available.is_empty() {
            if total_read == 0 {
                return Ok(None);
            }
            return Ok(Some(total_read));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = pos + 1;
            if total_read + chunk_len > max_len {
                reader.consume(chunk_len);
                return Err(BrokerError::SecurityViolation(
                    "Line exceeded maximum allowed length".to_string(),
                ));
            }
            let s = std::str::from_utf8(&available[..chunk_len])
                .map_err(|_| BrokerError::MalformedRequest("Invalid UTF-8 in line".to_string()))?;
            buf.push_str(s);
            reader.consume(chunk_len);
            total_read += chunk_len;
            return Ok(Some(total_read));
        } else {
            let chunk_len = available.len();
            if total_read + chunk_len > max_len {
                reader.consume(chunk_len);
                return Err(BrokerError::SecurityViolation(
                    "Line exceeded maximum allowed length".to_string(),
                ));
            }
            let s = std::str::from_utf8(available)
                .map_err(|_| BrokerError::MalformedRequest("Invalid UTF-8 in line".to_string()))?;
            buf.push_str(s);
            reader.consume(chunk_len);
            total_read += chunk_len;
        }
    }
    let available = reader.fill_buf().map_err(BrokerError::Io)?;
    if !available.is_empty() {
        if available[0] == b'\n' {
            reader.consume(1);
            buf.push('\n');
            return Ok(Some(total_read + 1));
        }
        return Err(BrokerError::SecurityViolation(
            "Line exceeded maximum allowed length".to_string(),
        ));
    }
    if !buf.ends_with('\n') {
        return Err(BrokerError::SecurityViolation(
            "Line exceeded maximum allowed length".to_string(),
        ));
    }
    Ok(Some(total_read))
}

pub(crate) fn validate_and_sanitize_inference_request(
    endpoint: &str,
    body: &mut Value,
) -> Result<(), (&'static str, &'static str)> {
    let obj = body
        .as_object_mut()
        .ok_or(("invalid_json_body", "Request body must be a JSON object"))?;

    match endpoint {
        "/v1/chat/completions" => {
            const ALLOWED_KEYS: &[&str] = &[
                "model",
                "messages",
                "max_tokens",
                "max_completion_tokens",
                "temperature",
                "top_p",
                "tools",
                "tool_choice",
                "stream",
                "stop",
                "n",
                "seed",
                "response_format",
                "frequency_penalty",
                "presence_penalty",
                "user",
            ];
            for key in obj.keys() {
                if !ALLOWED_KEYS.contains(&key.as_str()) {
                    return Err((
                        "unauthorized_request_parameter",
                        "Unauthorized request parameter in chat completion",
                    ));
                }
            }
            if let Some(n_val) = obj.get("n") {
                if n_val.as_u64() != Some(1) {
                    return Err((
                        "unauthorized_candidate_count",
                        "Multiple candidate completions (n > 1) are forbidden",
                    ));
                }
            }
            if let Some(stream_val) = obj.get("stream") {
                if !stream_val.is_boolean() {
                    return Err((
                        "invalid_stream_parameter",
                        "stream parameter must be a boolean",
                    ));
                }
            }
            if let Some(max_tokens) = obj.get("max_tokens") {
                if let Some(n) = max_tokens.as_u64() {
                    if n == 0 {
                        return Err(("invalid_token_limit", "max_tokens must be greater than 0"));
                    }
                } else {
                    return Err((
                        "invalid_token_limit",
                        "max_tokens must be a positive integer",
                    ));
                }
            }
            if let Some(max_completion) = obj.get("max_completion_tokens") {
                if let Some(n) = max_completion.as_u64() {
                    if n == 0 {
                        return Err((
                            "invalid_token_limit",
                            "max_completion_tokens must be greater than 0",
                        ));
                    }
                } else {
                    return Err((
                        "invalid_token_limit",
                        "max_completion_tokens must be a positive integer",
                    ));
                }
            }
        }
        "/v1/completions" => {
            const ALLOWED_KEYS: &[&str] = &[
                "model",
                "prompt",
                "max_tokens",
                "temperature",
                "top_p",
                "stream",
                "stop",
                "n",
                "seed",
                "frequency_penalty",
                "presence_penalty",
                "user",
            ];
            for key in obj.keys() {
                if !ALLOWED_KEYS.contains(&key.as_str()) {
                    return Err((
                        "unauthorized_request_parameter",
                        "Unauthorized request parameter in completion",
                    ));
                }
            }
            if let Some(n_val) = obj.get("n") {
                if n_val.as_u64() != Some(1) {
                    return Err((
                        "unauthorized_candidate_count",
                        "Multiple candidate completions (n > 1) are forbidden",
                    ));
                }
            }
            if let Some(stream_val) = obj.get("stream") {
                if !stream_val.is_boolean() {
                    return Err((
                        "invalid_stream_parameter",
                        "stream parameter must be a boolean",
                    ));
                }
            }
            if let Some(max_tokens) = obj.get("max_tokens") {
                if let Some(n) = max_tokens.as_u64() {
                    if n == 0 {
                        return Err(("invalid_token_limit", "max_tokens must be greater than 0"));
                    }
                } else {
                    return Err((
                        "invalid_token_limit",
                        "max_tokens must be a positive integer",
                    ));
                }
            }
        }
        "/api/chat" => {
            const ALLOWED_KEYS: &[&str] = &[
                "model",
                "messages",
                "stream",
                "options",
                "tools",
                "format",
                "keep_alive",
                "template",
            ];
            for key in obj.keys() {
                if !ALLOWED_KEYS.contains(&key.as_str()) {
                    return Err((
                        "unauthorized_request_parameter",
                        "Unauthorized request parameter in api chat",
                    ));
                }
            }
            if let Some(stream_val) = obj.get("stream") {
                if !stream_val.is_boolean() {
                    return Err((
                        "invalid_stream_parameter",
                        "stream parameter must be a boolean",
                    ));
                }
            }
            if let Some(options_val) = obj.get("options") {
                let options_obj = options_val
                    .as_object()
                    .ok_or(("invalid_options_parameter", "options must be an object"))?;
                const ALLOWED_OPTIONS: &[&str] = &[
                    "num_predict",
                    "temperature",
                    "top_p",
                    "top_k",
                    "stop",
                    "seed",
                ];
                for opt_key in options_obj.keys() {
                    if !ALLOWED_OPTIONS.contains(&opt_key.as_str()) {
                        return Err((
                            "unauthorized_resource_option",
                            "Unauthorized resource option in options",
                        ));
                    }
                }
                if let Some(num_predict) = options_obj.get("num_predict") {
                    if let Some(n) = num_predict.as_u64() {
                        if n == 0 {
                            return Err((
                                "invalid_token_limit",
                                "num_predict must be greater than 0",
                            ));
                        }
                    } else {
                        return Err((
                            "invalid_token_limit",
                            "num_predict must be a positive integer",
                        ));
                    }
                }
            }
        }
        "/api/generate" => {
            const ALLOWED_KEYS: &[&str] = &[
                "model",
                "prompt",
                "stream",
                "options",
                "system",
                "template",
                "raw",
                "format",
                "keep_alive",
                "images",
            ];
            for key in obj.keys() {
                if !ALLOWED_KEYS.contains(&key.as_str()) {
                    return Err((
                        "unauthorized_request_parameter",
                        "Unauthorized request parameter in api generate",
                    ));
                }
            }
            if let Some(stream_val) = obj.get("stream") {
                if !stream_val.is_boolean() {
                    return Err((
                        "invalid_stream_parameter",
                        "stream parameter must be a boolean",
                    ));
                }
            }
            if let Some(options_val) = obj.get("options") {
                let options_obj = options_val
                    .as_object()
                    .ok_or(("invalid_options_parameter", "options must be an object"))?;
                const ALLOWED_OPTIONS: &[&str] = &[
                    "num_predict",
                    "temperature",
                    "top_p",
                    "top_k",
                    "stop",
                    "seed",
                ];
                for opt_key in options_obj.keys() {
                    if !ALLOWED_OPTIONS.contains(&opt_key.as_str()) {
                        return Err((
                            "unauthorized_resource_option",
                            "Unauthorized resource option in options",
                        ));
                    }
                }
                if let Some(num_predict) = options_obj.get("num_predict") {
                    if let Some(n) = num_predict.as_u64() {
                        if n == 0 {
                            return Err((
                                "invalid_token_limit",
                                "num_predict must be greater than 0",
                            ));
                        }
                    } else {
                        return Err((
                            "invalid_token_limit",
                            "num_predict must be a positive integer",
                        ));
                    }
                }
            }
        }
        _ => return Err(("unsupported_endpoint", "Unsupported inference endpoint")),
    }

    Ok(())
}

/// Broker for isolated and constrained LLM inference.
///
/// Note: Token reservation operates as an admission control budget rather than a
/// mathematically guaranteed hard ceiling, because upstream provider execution may
/// consume resources even when network or process errors prevent response delivery.
/// Post-dispatch uncertainties are conservatively committed to prevent quota circumvention.
pub struct InferenceBroker {
    config: InferenceBrokerConfig,
    http_client: Client,
    pub ledger: Arc<Mutex<SessionBudgetLedger>>,
    pub cumulative_tokens_used: Arc<AtomicU64>,
    pub in_flight_tokens_reserved: Arc<AtomicU64>,
    pub turns_completed: Arc<AtomicU32>,
    pub publication_lock: Arc<Mutex<()>>,
    #[cfg(test)]
    pub test_post_read_hook: Arc<Mutex<Option<Box<dyn Fn(libc::c_int, &str) + Send + Sync>>>>,
}

impl InferenceBroker {
    pub fn new(config: InferenceBrokerConfig) -> Result<Self, BrokerError> {
        // Enforce no redirects and document HTTP client retry assumptions:
        // - `reqwest::blocking::Client` does not perform automatic retries on failed POST requests by default.
        // - Redirects are explicitly disabled via `Policy::none()`, preventing multi-hop redirection chains.
        // - Together, these guarantees ensure that `err.is_connect()` strictly represents a failure during
        //   initial connection establishment before any request payload bytes were transmitted to the upstream
        //   provider, making immediate reservation release (lease drop / refund) provably safe against
        //   unmetered upstream compute.
        let http_client = Client::builder()
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(BrokerError::HttpClient)?;

        let ledger = Arc::new(Mutex::new(SessionBudgetLedger::default()));

        Ok(Self {
            config,
            http_client,
            ledger,
            cumulative_tokens_used: Arc::new(AtomicU64::new(0)),
            in_flight_tokens_reserved: Arc::new(AtomicU64::new(0)),
            turns_completed: Arc::new(AtomicU32::new(0)),
            publication_lock: Arc::new(Mutex::new(())),
            #[cfg(test)]
            test_post_read_hook: Arc::new(Mutex::new(None)),
        })
    }

    #[cfg(test)]
    pub fn set_post_read_hook<F>(&self, hook: F)
    where
        F: Fn(libc::c_int, &str) + Send + Sync + 'static,
    {
        *self.test_post_read_hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// Revokes session authority.
    ///
    /// Synchronizes on `publication_lock` to ensure that active response publications
    /// cannot race between checking revocation status and publishing the response file.
    pub fn revoke(&self) {
        let _guard = self.publication_lock.lock().unwrap();
        self.config.revocation_flag.store(true, Ordering::SeqCst);
    }

    pub fn is_revoked(&self) -> bool {
        self.config.revocation_flag.load(Ordering::SeqCst)
    }

    pub fn config(&self) -> &InferenceBrokerConfig {
        &self.config
    }

    pub fn cumulative_tokens(&self) -> u64 {
        if let Ok(l) = self.ledger.lock() {
            l.cumulative_tokens_used
                .max(self.cumulative_tokens_used.load(Ordering::SeqCst))
        } else {
            self.cumulative_tokens_used.load(Ordering::SeqCst)
        }
    }

    pub fn in_flight_tokens(&self) -> u64 {
        if let Ok(l) = self.ledger.lock() {
            l.in_flight_tokens_reserved
                .max(self.in_flight_tokens_reserved.load(Ordering::SeqCst))
        } else {
            self.in_flight_tokens_reserved.load(Ordering::SeqCst)
        }
    }

    pub fn turns_completed(&self) -> u32 {
        if let Ok(l) = self.ledger.lock() {
            l.turns_completed
                .max(self.turns_completed.load(Ordering::SeqCst))
        } else {
            self.turns_completed.load(Ordering::SeqCst)
        }
    }

    pub fn reserve_budget(
        &self,
        estimated_prompt_tokens: u64,
    ) -> Result<ReservationLease, BudgetReservationError> {
        if self.is_revoked() {
            return Err(BudgetReservationError::SessionRevoked);
        }
        let mut l = self.ledger.lock().unwrap();

        let turns = l
            .turns_completed
            .max(self.turns_completed.load(Ordering::SeqCst));
        let total_turns = turns.saturating_add(l.in_flight_turns_reserved);
        if total_turns >= self.config.max_session_turns {
            return Err(BudgetReservationError::TurnLimitExceeded {
                turns_completed: turns,
                max_turns: self.config.max_session_turns,
            });
        }

        let cumulative = l
            .cumulative_tokens_used
            .max(self.cumulative_tokens_used.load(Ordering::SeqCst));
        let in_flight = l
            .in_flight_tokens_reserved
            .max(self.in_flight_tokens_reserved.load(Ordering::SeqCst));
        let total_committed = cumulative.saturating_add(in_flight);
        let remaining_budget = self
            .config
            .max_cumulative_tokens
            .saturating_sub(total_committed);
        if estimated_prompt_tokens > remaining_budget {
            return Err(BudgetReservationError::BudgetExhausted {
                estimated_prompt_tokens,
                remaining_budget,
                cumulative_tokens_used: cumulative,
                in_flight_tokens_reserved: in_flight,
                max_cumulative_tokens: self.config.max_cumulative_tokens,
            });
        }

        let available_completion = remaining_budget.saturating_sub(estimated_prompt_tokens);
        let effective_budget =
            std::cmp::min(self.config.max_tokens_budget as u64, available_completion) as u32;

        if effective_budget == 0 {
            return Err(BudgetReservationError::BudgetExhausted {
                estimated_prompt_tokens,
                remaining_budget,
                cumulative_tokens_used: cumulative,
                in_flight_tokens_reserved: in_flight,
                max_cumulative_tokens: self.config.max_cumulative_tokens,
            });
        }

        let reserved_tokens = estimated_prompt_tokens.saturating_add(effective_budget as u64);
        l.in_flight_tokens_reserved = l.in_flight_tokens_reserved.saturating_add(reserved_tokens);
        l.in_flight_turns_reserved = l.in_flight_turns_reserved.saturating_add(1);

        self.in_flight_tokens_reserved
            .store(l.in_flight_tokens_reserved, Ordering::SeqCst);

        Ok(ReservationLease {
            ledger: Arc::clone(&self.ledger),
            reserved_tokens,
            effective_budget,
            committed: false,
            counter_tokens: Arc::clone(&self.cumulative_tokens_used),
            counter_inflight: Arc::clone(&self.in_flight_tokens_reserved),
            counter_turns: Arc::clone(&self.turns_completed),
        })
    }

    #[cfg(unix)]
    pub fn bind_unix_listener(socket_path: &Path) -> Result<UnixListener, BrokerError> {
        if socket_path.exists() {
            let meta = fs::symlink_metadata(socket_path).map_err(BrokerError::Io)?;
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return Err(BrokerError::SecurityViolation(format!(
                    "Path {} exists and is not a socket",
                    socket_path.display()
                )));
            }
            let _ = fs::remove_file(socket_path);
        }
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent).map_err(BrokerError::Io)?;
        }
        let listener = UnixListener::bind(socket_path).map_err(BrokerError::Io)?;
        let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600));
        listener.set_nonblocking(true).map_err(BrokerError::Io)?;
        Ok(listener)
    }

    #[cfg(unix)]
    pub fn run_unix_socket_loop(
        &self,
        listener: UnixListener,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<Vec<BrokerTurnReport>, BrokerError> {
        let mut reports = Vec::new();
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    let _ = stream.set_read_timeout(Some(self.config.request_timeout));
                    let _ = stream.set_write_timeout(Some(self.config.request_timeout));
                    match self.handle_stream(stream) {
                        Ok(report) => reports.push(report),
                        Err(BrokerError::MalformedRequest(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(BrokerError::Io(e)),
            }
        }
        Ok(reports)
    }

    /// Handles a single HTTP exchange from a client over any Read + Write stream (e.g. UnixStream).
    pub fn handle_stream<S: Read + Write>(
        &self,
        mut stream: S,
    ) -> Result<BrokerTurnReport, BrokerError> {
        let started = Instant::now();

        // 1. Check session revocation first
        if self.is_revoked() {
            let body = json!({
                "error": "session_revoked",
                "reason": "BEAR supervisor revoked session authority",
            })
            .to_string();
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                "UNKNOWN",
                "UNKNOWN",
                None,
                403,
                started.elapsed().as_millis() as u64,
                "session_revoked",
            ));
        }

        // 1a. Check session turn limit and cumulative budget on ledger
        {
            let l = self.ledger.lock().unwrap();
            let turns = l
                .turns_completed
                .max(self.turns_completed.load(Ordering::SeqCst));
            let total_turns = turns.saturating_add(l.in_flight_turns_reserved);
            if total_turns >= self.config.max_session_turns {
                let body = json!({
                    "error": "session_turn_limit_exceeded",
                    "reason": "Maximum session turns limit reached",
                    "turns_completed": turns,
                    "max_session_turns": self.config.max_session_turns,
                })
                .to_string();
                write_http_response(
                    &mut stream,
                    429,
                    "Too Many Requests",
                    "application/json",
                    body.as_bytes(),
                )?;
                return Ok(BrokerTurnReport::blocked(
                    &self.config.session_id,
                    "UNKNOWN",
                    "UNKNOWN",
                    None,
                    429,
                    started.elapsed().as_millis() as u64,
                    "session_turn_limit_exceeded",
                ));
            }

            let cumulative = l
                .cumulative_tokens_used
                .max(self.cumulative_tokens_used.load(Ordering::SeqCst));
            let in_flight = l
                .in_flight_tokens_reserved
                .max(self.in_flight_tokens_reserved.load(Ordering::SeqCst));
            let total_committed = cumulative.saturating_add(in_flight);
            let remaining_budget = self
                .config
                .max_cumulative_tokens
                .saturating_sub(total_committed);
            if remaining_budget == 0 {
                let body = json!({
                    "error": "session_budget_exhausted",
                    "reason": "Maximum cumulative session token budget exhausted",
                    "cumulative_tokens_used": cumulative,
                    "in_flight_tokens_reserved": in_flight,
                    "max_cumulative_tokens": self.config.max_cumulative_tokens,
                })
                .to_string();
                write_http_response(
                    &mut stream,
                    429,
                    "Too Many Requests",
                    "application/json",
                    body.as_bytes(),
                )?;
                return Ok(BrokerTurnReport::blocked(
                    &self.config.session_id,
                    "UNKNOWN",
                    "UNKNOWN",
                    None,
                    429,
                    started.elapsed().as_millis() as u64,
                    "session_budget_exhausted",
                ));
            }
        }

        // 2. Parse incoming HTTP request with strict bounding prior to allocation
        const MAX_REQUEST_LINE_BYTES: usize = 2048;
        const MAX_HEADER_LINE_BYTES: usize = 4096;
        const MAX_HEADER_COUNT: usize = 64;
        const MAX_HEADER_BYTES: usize = 8192;

        let mut reader = BufReader::new(&mut stream);
        let mut request_line = String::new();
        match read_bounded_line(&mut reader, &mut request_line, MAX_REQUEST_LINE_BYTES) {
            Ok(Some(_)) => {}
            Ok(None) => return Err(BrokerError::MalformedRequest("Empty request".to_string())),
            Err(_) => {
                let body = json!({
                    "error": "request_line_too_large",
                    "reason": "Request line exceeded limit before newline"
                })
                .to_string();
                write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "application/json",
                    body.as_bytes(),
                )?;
                return Ok(BrokerTurnReport::blocked(
                    &self.config.session_id,
                    "UNKNOWN",
                    "UNKNOWN",
                    None,
                    400,
                    started.elapsed().as_millis() as u64,
                    "request_line_too_large",
                ));
            }
        }

        let parts: Vec<&str> = request_line.split_whitespace().collect();
        if parts.len() < 2 {
            let body = json!({"error": "malformed_request_line"}).to_string();
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                "UNKNOWN",
                "UNKNOWN",
                None,
                400,
                started.elapsed().as_millis() as u64,
                "malformed_request_line",
            ));
        }

        let method = parts[0].to_uppercase();
        let path = parts[1].to_string();

        // Read headers with strict bounding to prevent memory exhaustion and request smuggling
        let mut content_length: Option<usize> = None;
        let mut header_count = 0;
        let mut total_header_bytes = 0;
        let mut malformed_framing = false;

        loop {
            let mut header_line = String::new();
            let bytes_read =
                match read_bounded_line(&mut reader, &mut header_line, MAX_HEADER_LINE_BYTES) {
                    Ok(Some(n)) => n,
                    Ok(None) => break,
                    Err(_) => {
                        let body = json!({
                            "error": "headers_too_large",
                            "reason": "Individual header line exceeded limit"
                        })
                        .to_string();
                        write_http_response(
                            &mut stream,
                            431,
                            "Request Header Fields Too Large",
                            "application/json",
                            body.as_bytes(),
                        )?;
                        return Ok(BrokerTurnReport::blocked(
                            &self.config.session_id,
                            &method,
                            &path,
                            None,
                            431,
                            started.elapsed().as_millis() as u64,
                            "headers_too_large",
                        ));
                    }
                };
            total_header_bytes += bytes_read;
            header_count += 1;

            if header_count > MAX_HEADER_COUNT || total_header_bytes > MAX_HEADER_BYTES {
                let body = json!({
                    "error": "headers_too_large",
                    "reason": "Header count or byte size exceeded limit"
                })
                .to_string();
                write_http_response(
                    &mut stream,
                    431,
                    "Request Header Fields Too Large",
                    "application/json",
                    body.as_bytes(),
                )?;
                return Ok(BrokerTurnReport::blocked(
                    &self.config.session_id,
                    &method,
                    &path,
                    None,
                    431,
                    started.elapsed().as_millis() as u64,
                    "headers_too_large",
                ));
            }

            let trimmed = header_line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let k_lower = k.trim().to_lowercase();
                let v_trimmed = v.trim();
                if k_lower == "content-length" {
                    if content_length.is_some() {
                        // Conflicting duplicate Content-Length header is forbidden
                        malformed_framing = true;
                    } else {
                        match v_trimmed.parse::<usize>() {
                            Ok(len) => content_length = Some(len),
                            Err(_) => malformed_framing = true,
                        }
                    }
                }
            }
        }

        if malformed_framing {
            let body = json!({
                "error": "malformed_framing",
                "reason": "Invalid or conflicting Content-Length header"
            })
            .to_string();
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                &method,
                &path,
                None,
                400,
                started.elapsed().as_millis() as u64,
                "malformed_framing",
            ));
        }

        let content_length = content_length.unwrap_or(0);

        // Enforce request size limit
        if content_length > self.config.max_request_bytes {
            let body = json!({
                "error": "request_too_large",
                "bytes": content_length,
                "max_allowed": self.config.max_request_bytes,
            })
            .to_string();
            write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                &method,
                &path,
                None,
                413,
                started.elapsed().as_millis() as u64,
                "request_too_large",
            ));
        }

        // Read request body
        let mut body_bytes = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut body_bytes)?;
        }

        // 3. Route and Permission Enforcement
        // Block administrative and dangerous Ollama endpoints explicitly
        if path.starts_with("/api/pull")
            || path.starts_with("/api/create")
            || path.starts_with("/api/delete")
            || path.starts_with("/api/copy")
            || path.starts_with("/api/push")
            || path.starts_with("/api/blobs")
        {
            let body = json!({
                "error": "forbidden_endpoint",
                "endpoint": path,
                "reason": "Administrative model operations are strictly prohibited",
            })
            .to_string();
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                &method,
                &path,
                None,
                403,
                started.elapsed().as_millis() as u64,
                "forbidden_endpoint",
            ));
        }

        // Handled synthetic discovery endpoints (GET /v1/models, GET /api/tags, GET /api/version)
        if method == "GET" && (path == "/v1/models" || path == "/v1/models/") {
            let models: Vec<Value> = self
                .config
                .allowed_models
                .iter()
                .map(|m| {
                    json!({
                        "id": m,
                        "object": "model",
                        "created": 1700000000,
                        "owned_by": "bear-inference-broker"
                    })
                })
                .collect();
            let resp = json!({
                "object": "list",
                "data": models
            })
            .to_string();
            write_http_response(&mut stream, 200, "OK", "application/json", resp.as_bytes())?;
            return Ok(BrokerTurnReport::ok(
                &self.config.session_id,
                &method,
                &path,
                None,
                None,
                None,
                200,
                started.elapsed().as_millis() as u64,
                Vec::new(),
            ));
        }

        if method == "GET" && (path == "/api/tags" || path == "/api/tags/") {
            let models: Vec<Value> = self
                .config
                .allowed_models
                .iter()
                .map(|m| {
                    json!({
                        "name": m,
                        "model": m,
                        "details": {
                            "format": "gguf",
                            "family": "bear"
                        }
                    })
                })
                .collect();
            let resp = json!({ "models": models }).to_string();
            write_http_response(&mut stream, 200, "OK", "application/json", resp.as_bytes())?;
            return Ok(BrokerTurnReport::ok(
                &self.config.session_id,
                &method,
                &path,
                None,
                None,
                None,
                200,
                started.elapsed().as_millis() as u64,
                Vec::new(),
            ));
        }

        if method == "GET" && (path == "/api/version" || path == "/api/version/") {
            let resp = json!({ "version": "0.32.14-bear-brokered" }).to_string();
            write_http_response(&mut stream, 200, "OK", "application/json", resp.as_bytes())?;
            return Ok(BrokerTurnReport::ok(
                &self.config.session_id,
                &method,
                &path,
                None,
                None,
                None,
                200,
                started.elapsed().as_millis() as u64,
                Vec::new(),
            ));
        }

        // Validate allowed inference endpoints
        let is_allowed_inference = (method == "POST" && path == "/v1/chat/completions")
            || (method == "POST" && path == "/v1/completions")
            || (method == "POST" && path == "/api/chat")
            || (method == "POST" && path == "/api/generate");

        if !is_allowed_inference {
            let body = json!({
                "error": "unsupported_endpoint",
                "endpoint": path,
                "method": method,
            })
            .to_string();
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                &method,
                &path,
                None,
                403,
                started.elapsed().as_millis() as u64,
                "unsupported_endpoint",
            ));
        }

        // 4. Model Authorization & Token Budget Verification
        let mut parsed_body: Value = match serde_json::from_slice(&body_bytes) {
            Ok(val) => val,
            Err(_) => {
                let body = json!({"error": "invalid_json_body"}).to_string();
                write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "application/json",
                    body.as_bytes(),
                )?;
                return Ok(BrokerTurnReport::blocked(
                    &self.config.session_id,
                    &method,
                    &path,
                    None,
                    400,
                    started.elapsed().as_millis() as u64,
                    "invalid_json_body",
                ));
            }
        };

        if let Err((err_code, reason)) =
            validate_and_sanitize_inference_request(&path, &mut parsed_body)
        {
            let body = json!({
                "error": err_code,
                "reason": reason,
            })
            .to_string();
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                &method,
                &path,
                None,
                400,
                started.elapsed().as_millis() as u64,
                err_code,
            ));
        }

        let model_name = parsed_body
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        if model_name.is_empty() {
            let body = json!({"error": "missing_model_parameter"}).to_string();
            write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                &method,
                &path,
                None,
                400,
                started.elapsed().as_millis() as u64,
                "missing_model_parameter",
            ));
        }

        if !self.config.allowed_models.contains(&model_name) {
            let body = json!({
                "error": "unauthorized_model",
                "model": model_name,
                "reason": "Model is not authorized in this session capability grant",
            })
            .to_string();
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                &method,
                &path,
                Some(model_name),
                403,
                started.elapsed().as_millis() as u64,
                "unauthorized_model",
            ));
        }

        // Conservative pre-dispatch resource reservation via synchronized budget ledger
        let req_body_len = body_bytes.len();
        let estimated_prompt_tokens = ((req_body_len / 4) as u64).max(1);

        let lease = match self.reserve_budget(estimated_prompt_tokens) {
            Ok(lease) => lease,
            Err(BudgetReservationError::SessionRevoked) => {
                let body = json!({
                    "error": "session_revoked",
                    "reason": "BEAR supervisor revoked session authority",
                })
                .to_string();
                write_http_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    "application/json",
                    body.as_bytes(),
                )?;
                return Ok(BrokerTurnReport::blocked(
                    &self.config.session_id,
                    &method,
                    &path,
                    Some(model_name),
                    403,
                    started.elapsed().as_millis() as u64,
                    "session_revoked",
                ));
            }
            Err(BudgetReservationError::TurnLimitExceeded {
                turns_completed,
                max_turns,
            }) => {
                let body = json!({
                    "error": "session_turn_limit_exceeded",
                    "reason": "Maximum session turns limit reached",
                    "turns_completed": turns_completed,
                    "max_session_turns": max_turns,
                })
                .to_string();
                write_http_response(
                    &mut stream,
                    429,
                    "Too Many Requests",
                    "application/json",
                    body.as_bytes(),
                )?;
                return Ok(BrokerTurnReport::blocked(
                    &self.config.session_id,
                    &method,
                    &path,
                    Some(model_name),
                    429,
                    started.elapsed().as_millis() as u64,
                    "session_turn_limit_exceeded",
                ));
            }
            Err(BudgetReservationError::BudgetExhausted {
                estimated_prompt_tokens,
                remaining_budget,
                cumulative_tokens_used,
                in_flight_tokens_reserved,
                max_cumulative_tokens,
            }) => {
                let body = json!({
                    "error": "session_budget_exhausted",
                    "reason": "Request prompt exceeds remaining cumulative session token budget",
                    "estimated_prompt_tokens": estimated_prompt_tokens,
                    "remaining_budget": remaining_budget,
                    "cumulative_tokens_used": cumulative_tokens_used,
                    "in_flight_tokens_reserved": in_flight_tokens_reserved,
                    "max_cumulative_tokens": max_cumulative_tokens,
                })
                .to_string();
                write_http_response(
                    &mut stream,
                    429,
                    "Too Many Requests",
                    "application/json",
                    body.as_bytes(),
                )?;
                return Ok(BrokerTurnReport::blocked(
                    &self.config.session_id,
                    &method,
                    &path,
                    Some(model_name),
                    429,
                    started.elapsed().as_millis() as u64,
                    "session_budget_exhausted",
                ));
            }
        };

        let effective_budget = lease.effective_budget;
        apply_token_budget(&mut parsed_body, &path, effective_budget);

        // Pre-dispatch revocation check
        if self.is_revoked() {
            let body = json!({
                "error": "session_revoked",
                "reason": "BEAR supervisor revoked session authority before upstream dispatch",
            })
            .to_string();
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport::blocked(
                &self.config.session_id,
                &method,
                &path,
                Some(model_name),
                403,
                started.elapsed().as_millis() as u64,
                "session_revoked_mid_flight",
            ));
        }

        // 5. Upstream Request Forwarding
        let upstream_url = format!(
            "{}{}",
            self.config.upstream_base_url.trim_end_matches('/'),
            path
        );
        let serialized_body = serde_json::to_vec(&parsed_body).unwrap_or(body_bytes);
        let reserved_tokens = lease.reserved_tokens;

        let mut upstream_resp = match self
            .http_client
            .post(&upstream_url)
            .header("Content-Type", "application/json")
            .body(serialized_body)
            .send()
        {
            Ok(resp) => resp,
            Err(err) => {
                let is_demonstrably_pre_dispatch = err.is_connect();
                if is_demonstrably_pre_dispatch {
                    // Demonstrably pre-dispatch: connection to upstream host failed before transmitting
                    // any request bytes. Since `reqwest::blocking::Client` does not retry POST requests
                    // and redirects are disabled (`Policy::none()`), this failure provably occurred
                    // before any payload reached upstream. Drop lease to safely refund in-flight reservation.
                    drop(lease);
                } else {
                    // Uncertain post-dispatch consumption: connection timed out, reset, or dropped after dispatch.
                    // Conservatively charge full reserved tokens (prompt + completion allowance) to prevent quota evasion.
                    // Do not populate actual prompt_tokens/completion_tokens with estimates.
                    lease.commit_uncertain(reserved_tokens);
                }
                let (err_code, reason) = if err.is_timeout() {
                    (
                        "upstream_timeout",
                        "Upstream inference provider timed out during request processing",
                    )
                } else if is_demonstrably_pre_dispatch {
                    (
                        "upstream_connect_failed",
                        "Upstream inference provider unavailable or failed to respond",
                    )
                } else {
                    (
                        "upstream_uncertain_failure",
                        "Upstream connection dropped after dispatch; consumption uncertain",
                    )
                };
                let err_body = json!({
                    "error": err_code,
                    "detail": reason,
                })
                .to_string();
                write_http_response(
                    &mut stream,
                    502,
                    "Bad Gateway",
                    "application/json",
                    err_body.as_bytes(),
                )?;
                return Ok(BrokerTurnReport {
                    session_id: self.config.session_id.clone(),
                    method,
                    path,
                    model: Some(model_name),
                    prompt_tokens: None,
                    completion_tokens: None,
                    response_status: 502,
                    duration_ms: started.elapsed().as_millis() as u64,
                    blocked: true,
                    rejection_reason: Some(err_code.to_string()),
                    proposed_tool_calls: Vec::new(),
                    uncertain_consumption: !is_demonstrably_pre_dispatch,
                });
            }
        };

        // Post-dispatch revocation check
        if self.is_revoked() {
            lease.commit_uncertain(reserved_tokens);
            let body = json!({
                "error": "session_revoked",
                "reason": "BEAR supervisor revoked session authority during upstream processing",
            })
            .to_string();
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport {
                session_id: self.config.session_id.clone(),
                method,
                path,
                model: Some(model_name),
                prompt_tokens: None,
                completion_tokens: None,
                response_status: 403,
                duration_ms: started.elapsed().as_millis() as u64,
                blocked: true,
                rejection_reason: Some("session_revoked_mid_flight".to_string()),
                proposed_tool_calls: Vec::new(),
                uncertain_consumption: true,
            });
        }

        let status_code = upstream_resp.status().as_u16();
        let status_text = upstream_resp.status().canonical_reason().unwrap_or("OK");
        let content_type = upstream_resp
            .headers()
            .get("Content-Type")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("application/json")
            .to_string();

        let mut resp_bytes = Vec::new();
        if let Err(_e) = (&mut upstream_resp)
            .take((self.config.max_response_bytes + 1) as u64)
            .read_to_end(&mut resp_bytes)
        {
            lease.commit_uncertain(reserved_tokens);
            let err_body = json!({
                "error": "upstream_read_error",
                "detail": "Failed to read response stream from upstream provider",
            })
            .to_string();
            let _ = write_http_response(
                &mut stream,
                502,
                "Bad Gateway",
                "application/json",
                err_body.as_bytes(),
            );
            return Ok(BrokerTurnReport {
                session_id: self.config.session_id.clone(),
                method,
                path,
                model: Some(model_name),
                prompt_tokens: None,
                completion_tokens: None,
                response_status: 502,
                duration_ms: started.elapsed().as_millis() as u64,
                blocked: true,
                rejection_reason: Some("upstream_read_error".to_string()),
                proposed_tool_calls: Vec::new(),
                uncertain_consumption: true,
            });
        }

        if resp_bytes.len() > self.config.max_response_bytes {
            lease.commit_uncertain(reserved_tokens);
            let body = json!({
                "error": "response_limit_exceeded",
                "bytes": resp_bytes.len(),
                "max_allowed": self.config.max_response_bytes,
            })
            .to_string();
            write_http_response(
                &mut stream,
                502,
                "Bad Gateway",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport {
                session_id: self.config.session_id.clone(),
                method,
                path,
                model: Some(model_name),
                prompt_tokens: None,
                completion_tokens: None,
                response_status: 502,
                duration_ms: started.elapsed().as_millis() as u64,
                blocked: true,
                rejection_reason: Some("response_limit_exceeded".to_string()),
                proposed_tool_calls: Vec::new(),
                uncertain_consumption: true,
            });
        }

        // Try extracting authentic provider-measured usage tokens and proposed tool calls
        let (prompt_tokens, completion_tokens, proposed_tool_calls) = if let Ok(resp_json) =
            serde_json::from_slice::<Value>(&resp_bytes)
        {
            let p_tokens = resp_json
                .get("usage")
                .and_then(|u| u.get("prompt_tokens"))
                .and_then(|n| n.as_u64())
                .or_else(|| resp_json.get("prompt_eval_count").and_then(|n| n.as_u64()));
            let c_tokens = resp_json
                .get("usage")
                .and_then(|u| u.get("completion_tokens"))
                .and_then(|n| n.as_u64())
                .or_else(|| resp_json.get("eval_count").and_then(|n| n.as_u64()));

            let mut tool_proposals = Vec::new();
            // Check OpenAI format: choices[...].message.tool_calls
            if let Some(choices) = resp_json.get("choices").and_then(|c| c.as_array()) {
                for choice in choices {
                    if let Some(tool_calls) = choice
                        .get("message")
                        .and_then(|m| m.get("tool_calls"))
                        .and_then(|tc| tc.as_array())
                    {
                        for (idx, tc) in tool_calls.iter().enumerate() {
                            tool_proposals.push(parse_tool_call_proposal(tc, idx));
                        }
                    }
                }
            }
            // Check Ollama native format: message.tool_calls
            if let Some(tool_calls) = resp_json
                .get("message")
                .and_then(|m| m.get("tool_calls"))
                .and_then(|tc| tc.as_array())
            {
                for (idx, tc) in tool_calls.iter().enumerate() {
                    tool_proposals.push(parse_tool_call_proposal(tc, idx));
                }
            }

            (p_tokens, c_tokens, tool_proposals)
        } else if content_type.contains("text/event-stream")
            || resp_bytes.starts_with(b"data: ")
            || resp_bytes.windows(7).any(|w| w == b"\ndata: ")
        {
            // Parse Server-Sent Events (SSE) stream chunks
            let mut p_tokens = None;
            let mut c_tokens = None;
            let mut tool_proposals = Vec::new();

            if let Ok(text) = std::str::from_utf8(&resp_bytes) {
                for line in text.lines() {
                    let line = line.trim();
                    if let Some(data_str) = line.strip_prefix("data: ") {
                        if data_str == "[DONE]" {
                            continue;
                        }
                        if let Ok(chunk_json) = serde_json::from_str::<Value>(data_str) {
                            if let Some(usage) = chunk_json.get("usage") {
                                if let Some(pt) =
                                    usage.get("prompt_tokens").and_then(|n| n.as_u64())
                                {
                                    p_tokens = Some(pt);
                                }
                                if let Some(ct) =
                                    usage.get("completion_tokens").and_then(|n| n.as_u64())
                                {
                                    c_tokens = Some(ct);
                                }
                            }
                            if let Some(choices) =
                                chunk_json.get("choices").and_then(|c| c.as_array())
                            {
                                for choice in choices {
                                    if let Some(delta) = choice.get("delta") {
                                        if let Some(tool_calls) =
                                            delta.get("tool_calls").and_then(|tc| tc.as_array())
                                        {
                                            for (idx, tc) in tool_calls.iter().enumerate() {
                                                let proposal = parse_tool_call_proposal(tc, idx);
                                                if !proposal.name.is_empty() {
                                                    tool_proposals.push(proposal);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            (p_tokens, c_tokens, tool_proposals)
        } else {
            (None, None, Vec::new())
        };

        // Determine token accounting:
        // If provider reported genuine prompt and completion usage, commit actual tokens.
        // If metadata is missing or malformed, treat consumption as uncertain:
        // conservatively charge reserved_tokens, leave measured token fields None,
        // and record uncertain_consumption = true.
        let (turn_tokens, is_uncertain_usage, final_prompt_tokens, final_completion_tokens) =
            reconcile_usage(prompt_tokens, completion_tokens, reserved_tokens);

        // Pre-write revocation check immediately before response delivery
        if self.is_revoked() {
            lease.settle(turn_tokens, is_uncertain_usage);
            let body = json!({
                "error": "session_revoked",
                "reason": "BEAR supervisor revoked session authority before response delivery",
            })
            .to_string();
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                body.as_bytes(),
            )?;
            return Ok(BrokerTurnReport {
                session_id: self.config.session_id.clone(),
                method,
                path,
                model: Some(model_name),
                prompt_tokens: final_prompt_tokens,
                completion_tokens: final_completion_tokens,
                response_status: 403,
                duration_ms: started.elapsed().as_millis() as u64,
                blocked: true,
                rejection_reason: Some("session_revoked_pre_delivery".to_string()),
                proposed_tool_calls: Vec::new(),
                uncertain_consumption: is_uncertain_usage,
            });
        }

        // Commit consumed tokens to ledger BEFORE delivery to client.
        // Even if client stream delivery fails (e.g. broken pipe), upstream tokens remain committed.
        lease.settle(turn_tokens, is_uncertain_usage);

        write_http_response(
            &mut stream,
            status_code,
            status_text,
            &content_type,
            &resp_bytes,
        )?;

        Ok(BrokerTurnReport {
            session_id: self.config.session_id.clone(),
            method,
            path,
            model: Some(model_name),
            prompt_tokens: final_prompt_tokens,
            completion_tokens: final_completion_tokens,
            response_status: status_code,
            duration_ms: started.elapsed().as_millis() as u64,
            blocked: false,
            rejection_reason: None,
            proposed_tool_calls,
            uncertain_consumption: is_uncertain_usage,
        })
    }

    /// Validates candidate request spool filenames:
    /// Must end with .http, length between 6 and 255 chars, alphanumeric plus `_`, `-`, and `.`,
    /// no path separators `/`, null bytes, leading dot, or `.`/`..`.
    pub fn is_valid_spool_filename(name: &str) -> bool {
        if !name.ends_with(".http") || name.len() < 6 || name.len() > 255 || name.starts_with('.') {
            return false;
        }
        if name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
            || name == "."
            || name == ".."
        {
            return false;
        }
        name.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    }

    /// Processes a single request file using pinned directory file descriptors.
    /// Defends against symlink attacks, directory traversal, hardlinks, oversized payloads,
    /// concurrent modifications, and malicious response pre-creation.
    #[cfg(unix)]
    pub fn process_spool_entry_fd(
        &self,
        req_dir_fd: RawFd,
        resp_dir_fd: RawFd,
        filename: &str,
    ) -> Result<BrokerTurnReport, BrokerError> {
        if !Self::is_valid_spool_filename(filename) {
            return Err(BrokerError::SecurityViolation(format!(
                "Invalid spool request filename: {filename}"
            )));
        }

        let filename_c = CString::new(filename).map_err(|_| {
            BrokerError::SecurityViolation("Filename contains interior null byte".to_string())
        })?;

        // 1. Open request file strictly with O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC
        // O_NONBLOCK ensures attacker-created FIFOs cannot block the broker thread.
        let req_fd = unsafe {
            libc::openat(
                req_dir_fd,
                filename_c.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };

        if req_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) || err.raw_os_error() == Some(libc::ENOTDIR)
            {
                // Neutralize symlink attack
                unsafe { libc::unlinkat(req_dir_fd, filename_c.as_ptr(), 0) };
                return Err(BrokerError::SecurityViolation(format!(
                    "Symlink attack detected on request file: {filename}"
                )));
            }
            return Err(BrokerError::Io(err));
        }

        // Wrap in File so req_fd is guaranteed closed on any exit path
        let mut req_file = unsafe { fs::File::from_raw_fd(req_fd) };

        // 2. Perform fstat checks on the opened file descriptor
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(req_file.as_raw_fd(), &mut st) } != 0 {
            return Err(BrokerError::Io(std::io::Error::last_os_error()));
        }

        // Must be a regular file (reject FIFOs, sockets, device nodes, directories)
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            unsafe { libc::unlinkat(req_dir_fd, filename_c.as_ptr(), 0) };
            return Err(BrokerError::SecurityViolation(format!(
                "Non-regular file rejected in request spool: {filename}"
            )));
        }

        // Must not have hardlinks
        if st.st_nlink != 1 {
            unsafe { libc::unlinkat(req_dir_fd, filename_c.as_ptr(), 0) };
            return Err(BrokerError::SecurityViolation(format!(
                "Hardlink detected on request file: {filename} (nlink={})",
                st.st_nlink
            )));
        }

        // Clear O_NONBLOCK for verified regular file reads
        unsafe {
            let flags = libc::fcntl(req_file.as_raw_fd(), libc::F_GETFL, 0);
            if flags >= 0 {
                libc::fcntl(
                    req_file.as_raw_fd(),
                    libc::F_SETFL,
                    flags & !libc::O_NONBLOCK,
                );
            }
        };

        // Enforce hard size bound prior to memory allocation
        if st.st_size as usize > self.config.max_request_bytes {
            unsafe { libc::unlinkat(req_dir_fd, filename_c.as_ptr(), 0) };
            return Err(BrokerError::SecurityViolation(format!(
                "Request payload too large: {} bytes > max {}",
                st.st_size, self.config.max_request_bytes
            )));
        }

        // 3. Read bounded request data
        let mut req_data = Vec::with_capacity(st.st_size as usize);
        (&mut req_file)
            .take((self.config.max_request_bytes + 1) as u64)
            .read_to_end(&mut req_data)?;

        if req_data.len() > self.config.max_request_bytes {
            unsafe { libc::unlinkat(req_dir_fd, filename_c.as_ptr(), 0) };
            return Err(BrokerError::SecurityViolation(
                "Read exceeded max_request_bytes limit".to_string(),
            ));
        }

        #[cfg(test)]
        if let Ok(guard) = self.test_post_read_hook.lock() {
            if let Some(hook) = guard.as_ref() {
                hook(req_dir_fd, filename);
            }
        }

        // Verify no concurrent modification / truncation while reading, including same-size modifications
        let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(req_file.as_raw_fd(), &mut st_after) } == 0 {
            if st_after.st_size != req_data.len() as libc::off_t
                || st_after.st_mtime != st.st_mtime
                || st_after.st_mtime_nsec != st.st_mtime_nsec
                || st_after.st_nlink != 1
                || st_after.st_ino != st.st_ino
            {
                unsafe { libc::unlinkat(req_dir_fd, filename_c.as_ptr(), 0) };
                return Err(BrokerError::SecurityViolation(
                    "Concurrent modification detected during request read".to_string(),
                ));
            }
        }

        // 3b. Unlink request file immediately upon successful read to guarantee single dispatch.
        // Even if upstream inference or response publication fails, the request is NEVER
        // left in the spool to be dispatched repeatedly.
        unsafe { libc::unlinkat(req_dir_fd, filename_c.as_ptr(), 0) };

        // 4. Process the request through the broker engine
        let mut resp_data = Vec::new();
        let report = {
            struct MemoryStream<'a> {
                cursor: std::io::Cursor<Vec<u8>>,
                writer: &'a mut Vec<u8>,
            }
            impl<'a> Read for MemoryStream<'a> {
                fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                    self.cursor.read(buf)
                }
            }
            impl<'a> Write for MemoryStream<'a> {
                fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                    self.writer.write(buf)
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    self.writer.flush()
                }
            }
            let mut mem_stream = MemoryStream {
                cursor: std::io::Cursor::new(req_data),
                writer: &mut resp_data,
            };
            self.handle_stream(&mut mem_stream)?
        };

        // 5. Atomic Response Publication with Shared Revocation Synchronization Boundary:
        // Hold publication_lock to ensure revocation cannot interleave between the check and renameat.
        // Previously delivered responses cannot be retroactively revoked, but unrenamed responses
        // are intercepted and replaced with 403 Forbidden while preserving token accounting.
        let report = {
            let _pub_guard = self.publication_lock.lock().unwrap();
            let (report, resp_data) = if self.is_revoked() {
                let body = json!({
                    "error": "session_revoked",
                    "reason": "BEAR supervisor revoked session authority before filesystem response publication",
                })
                .to_string();
                let mut forbidden_resp = Vec::new();
                write_http_response(
                    &mut forbidden_resp,
                    403,
                    "Forbidden",
                    "application/json",
                    body.as_bytes(),
                )?;
                (
                    BrokerTurnReport {
                        session_id: self.config.session_id.clone(),
                        method: report.method,
                        path: report.path,
                        model: report.model,
                        prompt_tokens: report.prompt_tokens,
                        completion_tokens: report.completion_tokens,
                        response_status: 403,
                        duration_ms: report.duration_ms,
                        blocked: true,
                        rejection_reason: Some("session_revoked_at_publication".to_string()),
                        proposed_tool_calls: Vec::new(),
                        uncertain_consumption: report.uncertain_consumption,
                    },
                    forbidden_resp,
                )
            } else {
                (report, resp_data)
            };

            // Create an unguessable temporary file in responses dir with O_CREAT | O_EXCL | O_NOFOLLOW
            let mut rand_bytes = [0u8; 8];
            let _ = getrandom::fill(&mut rand_bytes);
            let tmp_filename = format!("{}.tmp.{:016x}", filename, u64::from_ne_bytes(rand_bytes));
            let tmp_filename_c = CString::new(tmp_filename.as_bytes()).map_err(|_| {
                BrokerError::SecurityViolation("Invalid tmp response filename".to_string())
            })?;

            let resp_fd = unsafe {
                libc::openat(
                    resp_dir_fd,
                    tmp_filename_c.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };

            if resp_fd < 0 {
                return Err(BrokerError::Io(std::io::Error::last_os_error()));
            }

            {
                let mut resp_file = unsafe { fs::File::from_raw_fd(resp_fd) };
                resp_file.write_all(&resp_data)?;
                resp_file.sync_all()?;
            }

            // Atomically rename temporary file to target response file in responses dir.
            // renameat replaces the directory entry atomically without following any symlink.
            let rename_res = unsafe {
                libc::renameat(
                    resp_dir_fd,
                    tmp_filename_c.as_ptr(),
                    resp_dir_fd,
                    filename_c.as_ptr(),
                )
            };

            if rename_res != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::unlinkat(resp_dir_fd, tmp_filename_c.as_ptr(), 0) };
                return Err(BrokerError::Io(err));
            }

            report
        };

        Ok(report)
    }

    /// Processes a single request file and writes the response file atomically using descriptor-pinned operations.
    pub fn process_spool_request(
        &self,
        req_path: &Path,
        resp_path: &Path,
    ) -> Result<BrokerTurnReport, BrokerError> {
        #[cfg(unix)]
        {
            let req_dir = req_path.parent().ok_or_else(|| {
                BrokerError::SecurityViolation("Missing parent directory for request".to_string())
            })?;
            let resp_dir = resp_path.parent().ok_or_else(|| {
                BrokerError::SecurityViolation("Missing parent directory for response".to_string())
            })?;

            let req_dir_handle = open_spool_directory(req_dir, "req_dir")?;
            let resp_dir_handle = open_spool_directory(resp_dir, "resp_dir")?;
            let req_dir_fd = req_dir_handle.as_raw_fd();
            let resp_dir_fd = resp_dir_handle.as_raw_fd();

            let filename = req_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    BrokerError::SecurityViolation("Invalid request filename".to_string())
                })?;

            self.process_spool_entry_fd(req_dir_fd, resp_dir_fd, filename)
        }
        #[cfg(not(unix))]
        {
            Err(BrokerError::SecurityViolation("Unix required".to_string()))
        }
    }

    /// Continuously watches a spool directory for incoming requests until stopped using descriptor-pinned operations.
    pub fn run_spool_loop(
        &self,
        spool_dir: &Path,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<Vec<BrokerTurnReport>, BrokerError> {
        let req_dir = spool_dir.join("requests");
        let resp_dir = spool_dir.join("responses");
        fs::create_dir_all(&req_dir)?;
        fs::create_dir_all(&resp_dir)?;

        #[cfg(unix)]
        {
            let req_dir_handle = open_spool_directory(&req_dir, "req_dir")?;
            let resp_dir_handle = open_spool_directory(&resp_dir, "resp_dir")?;
            let req_dir_fd = req_dir_handle.as_raw_fd();
            let resp_dir_fd = resp_dir_handle.as_raw_fd();

            let mut reports = Vec::new();
            while !stop_flag.load(Ordering::SeqCst) {
                let mut processed_any = false;
                if let Ok(entries) = fs::read_dir(&req_dir) {
                    for entry in entries.flatten() {
                        let file_name = entry.file_name();
                        if let Some(filename_str) = file_name.to_str() {
                            if Self::is_valid_spool_filename(filename_str) {
                                match self.process_spool_entry_fd(
                                    req_dir_fd,
                                    resp_dir_fd,
                                    filename_str,
                                ) {
                                    Ok(report) => {
                                        reports.push(report);
                                        processed_any = true;
                                    }
                                    Err(_) => {
                                        // Ensure failed requests are quarantined/unlinked so they cannot repeatedly dispatch
                                        if let Ok(c_name) = CString::new(filename_str) {
                                            unsafe {
                                                libc::unlinkat(req_dir_fd, c_name.as_ptr(), 0)
                                            };
                                        }
                                        processed_any = true;
                                    }
                                }
                            } else {
                                // Invalid spool filename: unlink immediately to prevent spool jamming
                                if let Ok(c_name) = CString::new(filename_str) {
                                    unsafe { libc::unlinkat(req_dir_fd, c_name.as_ptr(), 0) };
                                }
                                processed_any = true;
                            }
                        }
                    }
                }
                if !processed_any {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            Ok(reports)
        }
        #[cfg(not(unix))]
        {
            Err(BrokerError::SecurityViolation("Unix required".to_string()))
        }
    }
}

// Keep descriptor ownership in a single RAII type. The original open flags
// and directory anchoring semantics are intentionally unchanged.
#[cfg(unix)]
pub(super) fn open_spool_directory(path: &Path, label: &str) -> Result<OwnedFd, BrokerError> {
    let path_c = CString::new(path.to_str().unwrap_or(""))
        .map_err(|_| BrokerError::SecurityViolation(format!("Invalid {label} path")))?;
    let fd = unsafe {
        libc::open(
            path_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(BrokerError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: open returned a new, valid descriptor; transfer sole ownership.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Preserve provider-reported components and conservatively saturate the
/// representable aggregate instead of panicking or wrapping on overflow.
pub(super) fn reconcile_usage(
    prompt: Option<u64>,
    completion: Option<u64>,
    reserved: u64,
) -> (u64, bool, Option<u64>, Option<u64>) {
    match (prompt, completion) {
        (Some(p), Some(c)) => (p.saturating_add(c), false, Some(p), Some(c)),
        _ => (reserved, true, None, None),
    }
}

fn write_http_response<W: Write>(
    writer: &mut W,
    status_code: u16,
    status_text: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write!(
        writer,
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_code,
        status_text,
        content_type,
        body.len()
    )?;
    writer.write_all(body)?;
    writer.flush()
}
