use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::runtime::event_bus::EventBus;
use crate::runtime::events::RuntimeEvent;
use crate::runtime::operation_registry::{OperationId, OperationSafety, operation_by_id};
use crate::runtime::user_action_authority::AuthorizedUserAction;

use super::user_action_adapter::{BjarkiKdeApplicationLaunchAdapter, BjarkiKdeWindowFocusAdapter};
use super::user_action_protocol::{
    MAX_ORIGINAL_USER_TURN_CHARS, USER_ACTION_APPLICATION_LAUNCH, USER_ACTION_WINDOW_FOCUS,
    UserActionRequest, UserActionResponse, UserActionResponseStatus, user_action_response,
    user_action_response_for, valid_application_id, valid_window_id,
};

pub const MAX_ACTION_AGE_MS: u64 = 5_000;
pub const MAX_FUTURE_SKEW_MS: u64 = 1_000;
pub const MAX_REPLAY_IDS: usize = 1_024;
pub const PRODUCTION_KRUNNER_EXECUTABLE: &str = "/usr/bin/krunner";
pub const PRODUCTION_KRUNNER_CGROUP_FRAGMENT: &str = "/background.slice/plasma-krunner.service";
const MAX_HUMAN_TARGET_CHARS: usize = 256;
const EXPLICIT_USER_AUTHORITY: &str = "explicit-user-request";

pub trait BootClock: Send + Sync {
    fn now_boottime_ms(&self) -> Result<u64, UserActionBoundaryError>;
}

pub struct SystemBootClock;

impl BootClock for SystemBootClock {
    fn now_boottime_ms(&self) -> Result<u64, UserActionBoundaryError> {
        #[cfg(target_os = "linux")]
        {
            let mut value = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let result = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) };
            if result != 0 || value.tv_sec < 0 || value.tv_nsec < 0 {
                return Err(UserActionBoundaryError::ClockUnavailable);
            }
            let seconds = u64::try_from(value.tv_sec)
                .map_err(|_| UserActionBoundaryError::ClockUnavailable)?;
            let nanos = u64::try_from(value.tv_nsec)
                .map_err(|_| UserActionBoundaryError::ClockUnavailable)?;
            Ok(seconds
                .saturating_mul(1_000)
                .saturating_add(nanos / 1_000_000))
        }

        #[cfg(not(target_os = "linux"))]
        {
            Err(UserActionBoundaryError::ClockUnavailable)
        }
    }
}

#[derive(Clone, Debug)]
pub struct FakeBootClock {
    now_ms: Arc<AtomicU64>,
}

impl FakeBootClock {
    pub fn new(now_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(now_ms)),
        }
    }

    pub fn set_ms(&self, now_ms: u64) {
        self.now_ms.store(now_ms, Ordering::SeqCst);
    }

    pub fn advance_ms(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl BootClock for FakeBootClock {
    fn now_boottime_ms(&self) -> Result<u64, UserActionBoundaryError> {
        Ok(self.now_ms.load(Ordering::SeqCst))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequesterEvidence {
    pub pid: u32,
    pub uid: u32,
    pub pinned: bool,
    pub executable: PathBuf,
    pub cgroup: String,
}

pub trait UserActionRequesterVerifier: Send + Sync {
    fn verify(&self, evidence: &RequesterEvidence) -> Result<(), UserActionBoundaryError>;
}

pub struct KRunnerRequesterVerifier {
    expected_executable: Option<PathBuf>,
    required_cgroup_fragment: Option<String>,
}

impl KRunnerRequesterVerifier {
    pub fn new(expected_executable: PathBuf, required_cgroup_fragment: String) -> Self {
        Self {
            expected_executable: Some(expected_executable),
            required_cgroup_fragment: Some(required_cgroup_fragment),
        }
    }

    pub fn unconfigured() -> Self {
        Self {
            expected_executable: None,
            required_cgroup_fragment: None,
        }
    }
}

impl UserActionRequesterVerifier for KRunnerRequesterVerifier {
    fn verify(&self, evidence: &RequesterEvidence) -> Result<(), UserActionBoundaryError> {
        if !evidence.pinned || evidence.pid == 0 {
            return Err(UserActionBoundaryError::RequesterIdentityUnavailable);
        }

        let Some(expected_executable) = self.expected_executable.as_ref() else {
            return Err(UserActionBoundaryError::RequesterPolicyUnconfigured);
        };
        let Some(required_cgroup_fragment) = self.required_cgroup_fragment.as_ref() else {
            return Err(UserActionBoundaryError::RequesterPolicyUnconfigured);
        };

        if &evidence.executable != expected_executable {
            return Err(UserActionBoundaryError::RequesterNotTrusted);
        }
        if !evidence
            .cgroup
            .lines()
            .any(|line| line.contains(required_cgroup_fragment))
        {
            return Err(UserActionBoundaryError::RequesterNotTrusted);
        }

        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedApplication {
    pub application_id: String,
    pub eligible: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserActionAdapterError {
    Unavailable,
    Malformed,
    Failed,
    NotFound,
    IdentityMismatch,
    Ineligible,
    ContextChangeRequired,
    ContextChangedUnexpectedly,
}

pub trait ApplicationLaunchAdapter: Send + Sync {
    fn resolve_current(
        &self,
        human_target: &str,
    ) -> Result<ResolvedApplication, UserActionAdapterError>;

    fn launch(&self, action: &AuthorizedApplicationLaunch) -> Result<(), UserActionAdapterError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWindow {
    pub application_id: String,
    pub window_id: String,
    pub activities: Vec<String>,
    pub desktops: Vec<String>,
    pub current_activity: String,
    pub current_desktop: String,
    pub eligible: bool,
    pub minimized: bool,
}

pub trait WindowFocusResolver: Send + Sync {
    fn resolve_current(&self, window_id: &str) -> Result<ResolvedWindow, UserActionAdapterError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedWindowFocus {
    pub application_id: String,
    pub window_id: String,
}

pub trait WindowFocusEffect: Send + Sync {
    fn focus(
        &self,
        action: &AuthorizedWindowFocus,
    ) -> Result<ResolvedWindow, UserActionAdapterError>;
}

pub struct UnavailableWindowFocusResolver;

impl WindowFocusResolver for UnavailableWindowFocusResolver {
    fn resolve_current(&self, _window_id: &str) -> Result<ResolvedWindow, UserActionAdapterError> {
        Err(UserActionAdapterError::Unavailable)
    }
}

pub struct UnavailableWindowFocusEffect;

impl WindowFocusEffect for UnavailableWindowFocusEffect {
    fn focus(
        &self,
        _action: &AuthorizedWindowFocus,
    ) -> Result<ResolvedWindow, UserActionAdapterError> {
        Err(UserActionAdapterError::Unavailable)
    }
}

pub struct UnavailableApplicationLaunchAdapter;

impl ApplicationLaunchAdapter for UnavailableApplicationLaunchAdapter {
    fn resolve_current(
        &self,
        _human_target: &str,
    ) -> Result<ResolvedApplication, UserActionAdapterError> {
        Err(UserActionAdapterError::Unavailable)
    }

    fn launch(&self, _action: &AuthorizedApplicationLaunch) -> Result<(), UserActionAdapterError> {
        Err(UserActionAdapterError::Unavailable)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedApplicationLaunch {
    pub authority: AuthorizedUserAction,
    pub human_target: String,
    pub application_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserActionBoundaryError {
    ClockUnavailable,
    StaleRequest,
    FutureRequest,
    PredatesProcess,
    Replay,
    InvalidIntent,
    RequesterIdentityUnavailable,
    RequesterPolicyUnconfigured,
    RequesterNotTrusted,
    AdapterUnavailable,
    AdapterMalformed,
    AdapterFailed,
    ApplicationIdMismatch,
    ApplicationIneligible,
    WindowNotFound,
    WindowIdMismatch,
    WindowIneligible,
    ContextChangeRequired,
    ContextChangedUnexpectedly,
    WindowAdapterUnavailable,
    WindowAdapterMalformed,
    WindowAdapterFailed,
    OperationInvariant,
    LaunchFailed,
}

impl UserActionBoundaryError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ClockUnavailable => "boottime_unavailable",
            Self::StaleRequest => "stale_request",
            Self::FutureRequest => "future_request",
            Self::PredatesProcess => "request_predates_process",
            Self::Replay => "replayed_request",
            Self::InvalidIntent => "invalid_user_intent",
            Self::RequesterIdentityUnavailable => "requester_identity_unavailable",
            Self::RequesterPolicyUnconfigured => "requester_policy_unconfigured",
            Self::RequesterNotTrusted => "requester_not_trusted",
            Self::AdapterUnavailable => "application_adapter_unavailable",
            Self::AdapterMalformed => "application_adapter_malformed",
            Self::AdapterFailed => "application_adapter_failed",
            Self::ApplicationIdMismatch => "application_id_mismatch",
            Self::ApplicationIneligible => "application_ineligible",
            Self::WindowNotFound => "stale_target",
            Self::WindowIdMismatch => "window_id_mismatch",
            Self::WindowIneligible => "window_ineligible",
            Self::ContextChangeRequired => "context_change_required",
            Self::ContextChangedUnexpectedly => "context_changed_unexpectedly",
            Self::WindowAdapterUnavailable => "window_adapter_unavailable",
            Self::WindowAdapterMalformed => "window_adapter_malformed",
            Self::WindowAdapterFailed => "window_adapter_failed",
            Self::OperationInvariant => "operation_invariant_failed",
            Self::LaunchFailed => "application_launch_failed",
        }
    }
}

pub struct UserActionBoundary {
    clock: Arc<dyn BootClock>,
    requester_verifier: Arc<dyn UserActionRequesterVerifier>,
    adapter: Arc<dyn ApplicationLaunchAdapter>,
    window_resolver: Arc<dyn WindowFocusResolver>,
    window_effect: Arc<dyn WindowFocusEffect>,
    event_bus: Option<Arc<EventBus>>,
    process_started_at_boottime_ms: Option<u64>,
    replay: ReplayCache,
}

impl UserActionBoundary {
    pub fn new(
        clock: Arc<dyn BootClock>,
        requester_verifier: Arc<dyn UserActionRequesterVerifier>,
        adapter: Arc<dyn ApplicationLaunchAdapter>,
    ) -> Self {
        Self::new_internal(clock, requester_verifier, adapter, None)
    }

    pub fn new_with_event_bus(
        clock: Arc<dyn BootClock>,
        requester_verifier: Arc<dyn UserActionRequesterVerifier>,
        adapter: Arc<dyn ApplicationLaunchAdapter>,
        event_bus: Arc<EventBus>,
    ) -> Self {
        Self::new_internal(clock, requester_verifier, adapter, Some(event_bus))
    }

    fn new_internal(
        clock: Arc<dyn BootClock>,
        requester_verifier: Arc<dyn UserActionRequesterVerifier>,
        adapter: Arc<dyn ApplicationLaunchAdapter>,
        event_bus: Option<Arc<EventBus>>,
    ) -> Self {
        let process_started_at_boottime_ms = clock.now_boottime_ms().ok();
        Self {
            clock,
            requester_verifier,
            adapter,
            window_resolver: Arc::new(UnavailableWindowFocusResolver),
            window_effect: Arc::new(UnavailableWindowFocusEffect),
            event_bus,
            process_started_at_boottime_ms,
            replay: ReplayCache::new(MAX_REPLAY_IDS),
        }
    }

    #[cfg(test)]
    pub fn with_window_resolver_for_test(mut self, resolver: Arc<dyn WindowFocusResolver>) -> Self {
        self.window_resolver = resolver;
        self
    }

    #[cfg(test)]
    pub fn with_window_effect_for_test(mut self, effect: Arc<dyn WindowFocusEffect>) -> Self {
        self.window_effect = effect;
        self
    }

    pub fn production_unavailable() -> Self {
        Self::new(
            Arc::new(SystemBootClock),
            Arc::new(KRunnerRequesterVerifier::unconfigured()),
            Arc::new(UnavailableApplicationLaunchAdapter),
        )
    }

    pub fn production_configured(event_bus: Arc<EventBus>) -> Self {
        let mut boundary = Self::new_with_event_bus(
            Arc::new(SystemBootClock),
            Arc::new(KRunnerRequesterVerifier::new(
                PathBuf::from(PRODUCTION_KRUNNER_EXECUTABLE),
                PRODUCTION_KRUNNER_CGROUP_FRAGMENT.to_string(),
            )),
            Arc::new(BjarkiKdeApplicationLaunchAdapter::new()),
            event_bus,
        );
        boundary.window_resolver = Arc::new(BjarkiKdeWindowFocusAdapter::new());
        boundary.window_effect = Arc::new(BjarkiKdeWindowFocusAdapter::new());
        boundary
    }

    pub fn authorize_and_execute(
        &mut self,
        request: UserActionRequest,
        requester: RequesterEvidence,
    ) -> Result<UserActionResponse, UserActionBoundaryError> {
        let action = crate::runtime::events::canonical_user_action(&request.action);
        let mut effect_attempted = false;
        let result = self.authorize_and_execute_inner(request, requester, &mut effect_attempted);
        // Post-effect failures cannot claim that execution was prevented.
        // StateMemory delivery remains asynchronous, optional provenance only.
        if !effect_attempted {
            if let (Err(error), Some(event_bus)) = (&result, &self.event_bus) {
                event_bus.publish(&RuntimeEvent::UserActionRejected {
                    action: action.to_string(),
                    reason_code: error.code().to_string(),
                });
            }
        }
        result
    }

    fn authorize_and_execute_inner(
        &mut self,
        request: UserActionRequest,
        requester: RequesterEvidence,
        effect_attempted: &mut bool,
    ) -> Result<UserActionResponse, UserActionBoundaryError> {
        if request.action != USER_ACTION_APPLICATION_LAUNCH
            && request.action != USER_ACTION_WINDOW_FOCUS
        {
            return Err(UserActionBoundaryError::InvalidIntent);
        }

        let now = self.clock.now_boottime_ms()?;
        let Some(process_started) = self.process_started_at_boottime_ms else {
            return Err(UserActionBoundaryError::ClockUnavailable);
        };

        if request.issued_at_boottime_ms < process_started {
            return Err(UserActionBoundaryError::PredatesProcess);
        }
        if request.issued_at_boottime_ms > now.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(UserActionBoundaryError::FutureRequest);
        }
        if now.saturating_sub(request.issued_at_boottime_ms) > MAX_ACTION_AGE_MS {
            return Err(UserActionBoundaryError::StaleRequest);
        }
        if self.replay.contains(&request.request_id) {
            return Err(UserActionBoundaryError::Replay);
        }

        if !requester.pinned || requester.pid == 0 {
            return Err(UserActionBoundaryError::RequesterIdentityUnavailable);
        }
        self.requester_verifier.verify(&requester)?;

        self.replay.consume(request.request_id.clone());

        match request.action.as_str() {
            USER_ACTION_APPLICATION_LAUNCH => {
                self.execute_application_launch(request, effect_attempted)
            }
            USER_ACTION_WINDOW_FOCUS => self.preflight_window_focus(request, effect_attempted),
            _ => Err(UserActionBoundaryError::InvalidIntent),
        }
    }

    fn execute_application_launch(
        &self,
        request: UserActionRequest,
        effect_attempted: &mut bool,
    ) -> Result<UserActionResponse, UserActionBoundaryError> {
        let human_target = parse_application_launch_intent(&request.original_user_turn)
            .map_err(|_| UserActionBoundaryError::InvalidIntent)?;

        let resolved = self
            .adapter
            .resolve_current(&human_target)
            .map_err(map_resolution_error)?;

        if !valid_application_id(&resolved.application_id) {
            return Err(UserActionBoundaryError::AdapterMalformed);
        }
        if resolved.application_id != request.application_id {
            return Err(UserActionBoundaryError::ApplicationIdMismatch);
        }
        if !resolved.eligible {
            return Err(UserActionBoundaryError::ApplicationIneligible);
        }

        let registered = operation_by_id(OperationId::ApplicationLaunch);
        if registered.safety != OperationSafety::UserInitiatedAction {
            return Err(UserActionBoundaryError::OperationInvariant);
        }

        let authorized = AuthorizedApplicationLaunch {
            authority: AuthorizedUserAction {
                operation: OperationId::ApplicationLaunch,
                target: human_target.clone(),
            },
            human_target,
            application_id: request.application_id.clone(),
        };

        *effect_attempted = true;
        self.adapter.launch(&authorized).map_err(map_launch_error)?;

        if let Some(event_bus) = &self.event_bus {
            event_bus.publish(&RuntimeEvent::ApplicationLaunchSucceeded {
                application: request.application_id.clone(),
                authority: EXPLICIT_USER_AUTHORITY.to_string(),
            });
        }

        Ok(user_action_response(
            Some(request.request_id),
            UserActionResponseStatus::Ok,
            Some(request.application_id),
            None,
        ))
    }

    fn preflight_window_focus(
        &self,
        request: UserActionRequest,
        effect_attempted: &mut bool,
    ) -> Result<UserActionResponse, UserActionBoundaryError> {
        let human_target = parse_window_focus_intent(&request.original_user_turn)
            .map_err(|_| UserActionBoundaryError::InvalidIntent)?;
        let window_id = request
            .window_id
            .as_deref()
            .ok_or(UserActionBoundaryError::InvalidIntent)?;

        if !valid_window_id(window_id) {
            return Err(UserActionBoundaryError::InvalidIntent);
        }

        let resolved_application = self
            .adapter
            .resolve_current(&human_target)
            .map_err(map_resolution_error)?;
        if !valid_application_id(&resolved_application.application_id) {
            return Err(UserActionBoundaryError::AdapterMalformed);
        }
        if resolved_application.application_id != request.application_id {
            return Err(UserActionBoundaryError::ApplicationIdMismatch);
        }
        if !resolved_application.eligible {
            return Err(UserActionBoundaryError::ApplicationIneligible);
        }

        let resolved_window = self
            .window_resolver
            .resolve_current(window_id)
            .map_err(map_window_resolution_error)?;

        if !valid_application_id(&resolved_window.application_id)
            || !valid_window_id(&resolved_window.window_id)
            || resolved_window.current_activity.is_empty()
            || resolved_window.current_desktop.is_empty()
        {
            return Err(UserActionBoundaryError::WindowAdapterMalformed);
        }
        if resolved_window.window_id != window_id {
            return Err(UserActionBoundaryError::WindowIdMismatch);
        }
        if resolved_window.application_id != request.application_id {
            return Err(UserActionBoundaryError::ApplicationIdMismatch);
        }
        if !resolved_window.eligible {
            return Err(UserActionBoundaryError::WindowIneligible);
        }

        let same_activity = resolved_window
            .activities
            .iter()
            .any(|activity| activity == &resolved_window.current_activity);
        let same_desktop = resolved_window
            .desktops
            .iter()
            .any(|desktop| desktop == &resolved_window.current_desktop);
        if !same_activity || !same_desktop {
            return Err(UserActionBoundaryError::ContextChangeRequired);
        }

        let authorized = AuthorizedWindowFocus {
            application_id: request.application_id.clone(),
            window_id: window_id.to_string(),
        };
        *effect_attempted = true;
        let effect_window = self
            .window_effect
            .focus(&authorized)
            .map_err(map_window_effect_error)?;

        if !valid_application_id(&effect_window.application_id)
            || !valid_window_id(&effect_window.window_id)
            || effect_window.current_activity.is_empty()
            || effect_window.current_desktop.is_empty()
        {
            return Err(UserActionBoundaryError::WindowAdapterMalformed);
        }
        if effect_window.window_id != authorized.window_id {
            return Err(UserActionBoundaryError::WindowIdMismatch);
        }
        if effect_window.application_id != authorized.application_id {
            return Err(UserActionBoundaryError::ApplicationIdMismatch);
        }
        if !effect_window.eligible {
            return Err(UserActionBoundaryError::WindowIneligible);
        }
        if !effect_window
            .activities
            .iter()
            .any(|activity| activity == &effect_window.current_activity)
            || !effect_window
                .desktops
                .iter()
                .any(|desktop| desktop == &effect_window.current_desktop)
        {
            return Err(UserActionBoundaryError::ContextChangeRequired);
        }

        if let Some(event_bus) = &self.event_bus {
            event_bus.publish(&RuntimeEvent::WindowFocusSucceeded {
                application: authorized.application_id.clone(),
                window_id: authorized.window_id.clone(),
                authority: EXPLICIT_USER_AUTHORITY.to_string(),
            });
        }

        Ok(user_action_response_for(
            USER_ACTION_WINDOW_FOCUS,
            Some(request.request_id),
            UserActionResponseStatus::Ok,
            Some(request.application_id),
            Some(authorized.window_id),
            None,
        ))
    }
}

pub fn response_for_boundary_error(
    request: &UserActionRequest,
    error: UserActionBoundaryError,
) -> UserActionResponse {
    let status = match error {
        UserActionBoundaryError::ClockUnavailable
        | UserActionBoundaryError::AdapterUnavailable
        | UserActionBoundaryError::WindowAdapterUnavailable => {
            UserActionResponseStatus::Unavailable
        }
        UserActionBoundaryError::AdapterMalformed
        | UserActionBoundaryError::AdapterFailed
        | UserActionBoundaryError::WindowAdapterMalformed
        | UserActionBoundaryError::WindowAdapterFailed
        | UserActionBoundaryError::ContextChangedUnexpectedly
        | UserActionBoundaryError::OperationInvariant
        | UserActionBoundaryError::LaunchFailed => UserActionResponseStatus::Error,
        _ => UserActionResponseStatus::Rejected,
    };

    user_action_response_for(
        &request.action,
        Some(request.request_id.clone()),
        status,
        Some(request.application_id.clone()),
        request.window_id.clone(),
        Some(error.code().to_string()),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserActionIntentError {
    InvalidGrammar,
    UnsafeTarget,
}

pub fn parse_window_focus_intent(
    original_user_turn: &str,
) -> Result<String, UserActionIntentError> {
    let trimmed = original_user_turn.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_ORIGINAL_USER_TURN_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(UserActionIntentError::InvalidGrammar);
    }

    let lower = trimmed.to_ascii_lowercase();
    let (body, body_lower) = match lower.strip_prefix("please ") {
        Some(stripped_lower) => (&trimmed["please ".len()..], stripped_lower),
        None => (trimmed, lower.as_str()),
    };

    let Some(stripped) = body_lower.strip_prefix("focus ") else {
        return Err(UserActionIntentError::InvalidGrammar);
    };
    let target = &body[body.len() - stripped.len()..];
    let target = target.trim();
    if !safe_human_target(target) {
        return Err(UserActionIntentError::UnsafeTarget);
    }

    Ok(target.to_string())
}

pub fn parse_application_launch_intent(
    original_user_turn: &str,
) -> Result<String, UserActionIntentError> {
    let trimmed = original_user_turn.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_ORIGINAL_USER_TURN_CHARS
        || trimmed.chars().any(char::is_control)
    {
        return Err(UserActionIntentError::InvalidGrammar);
    }

    let lower = trimmed.to_ascii_lowercase();
    let (body, body_lower) = match lower.strip_prefix("please ") {
        Some(stripped_lower) => (&trimmed["please ".len()..], stripped_lower),
        None => (trimmed, lower.as_str()),
    };

    let target = if let Some(stripped) = body_lower.strip_prefix("open ") {
        &body[body.len() - stripped.len()..]
    } else if let Some(stripped) = body_lower.strip_prefix("launch ") {
        &body[body.len() - stripped.len()..]
    } else if let Some(stripped) = body_lower.strip_prefix("start ") {
        &body[body.len() - stripped.len()..]
    } else {
        return Err(UserActionIntentError::InvalidGrammar);
    };

    let target = target.trim();
    if !safe_human_target(target) {
        return Err(UserActionIntentError::UnsafeTarget);
    }

    Ok(target.to_string())
}

fn safe_human_target(target: &str) -> bool {
    if target.is_empty()
        || target.chars().count() > MAX_HUMAN_TARGET_CHARS
        || target.chars().any(char::is_control)
        || target.contains("://")
        || target.contains('/')
        || target.contains('\\')
        || target.contains('?')
        || target
            .chars()
            .any(|ch| matches!(ch, ';' | '|' | '&' | '\u{0060}' | '$' | '<' | '>' | '='))
    {
        return false;
    }

    let lower = target.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "it" | "this" | "that" | "them" | "something"
    ) || lower.ends_with(" for me")
        || lower.ends_with(" please")
        || lower.contains("don't")
        || lower.contains("dont")
        || lower.contains("do not")
        || lower.contains("never")
    {
        return false;
    }

    let tokens = lower
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect::<Vec<_>>();

    if tokens.iter().any(|token| {
        matches!(
            *token,
            "if" | "unless"
                | "when"
                | "whenever"
                | "once"
                | "after"
                | "before"
                | "maybe"
                | "perhaps"
                | "not"
                | "never"
        )
    }) {
        return false;
    }

    if target
        .split_whitespace()
        .any(|token| token.starts_with('-'))
    {
        return false;
    }

    true
}

fn map_resolution_error(error: UserActionAdapterError) -> UserActionBoundaryError {
    match error {
        UserActionAdapterError::Unavailable => UserActionBoundaryError::AdapterUnavailable,
        UserActionAdapterError::Malformed => UserActionBoundaryError::AdapterMalformed,
        UserActionAdapterError::Failed
        | UserActionAdapterError::NotFound
        | UserActionAdapterError::IdentityMismatch
        | UserActionAdapterError::Ineligible
        | UserActionAdapterError::ContextChangeRequired
        | UserActionAdapterError::ContextChangedUnexpectedly => {
            UserActionBoundaryError::AdapterFailed
        }
    }
}

fn map_window_resolution_error(error: UserActionAdapterError) -> UserActionBoundaryError {
    match error {
        UserActionAdapterError::Unavailable => UserActionBoundaryError::WindowAdapterUnavailable,
        UserActionAdapterError::Malformed => UserActionBoundaryError::WindowAdapterMalformed,
        UserActionAdapterError::Failed => UserActionBoundaryError::WindowAdapterFailed,
        UserActionAdapterError::NotFound => UserActionBoundaryError::WindowNotFound,
        UserActionAdapterError::IdentityMismatch => UserActionBoundaryError::WindowIdMismatch,
        UserActionAdapterError::Ineligible => UserActionBoundaryError::WindowIneligible,
        UserActionAdapterError::ContextChangeRequired => {
            UserActionBoundaryError::ContextChangeRequired
        }
        UserActionAdapterError::ContextChangedUnexpectedly => {
            UserActionBoundaryError::ContextChangedUnexpectedly
        }
    }
}

fn map_window_effect_error(error: UserActionAdapterError) -> UserActionBoundaryError {
    map_window_resolution_error(error)
}

fn map_launch_error(error: UserActionAdapterError) -> UserActionBoundaryError {
    match error {
        UserActionAdapterError::Unavailable => UserActionBoundaryError::AdapterUnavailable,
        UserActionAdapterError::Malformed => UserActionBoundaryError::AdapterMalformed,
        UserActionAdapterError::Failed
        | UserActionAdapterError::NotFound
        | UserActionAdapterError::IdentityMismatch
        | UserActionAdapterError::Ineligible
        | UserActionAdapterError::ContextChangeRequired
        | UserActionAdapterError::ContextChangedUnexpectedly => {
            UserActionBoundaryError::LaunchFailed
        }
    }
}

struct ReplayCache {
    capacity: usize,
    order: VecDeque<String>,
    entries: HashSet<String>,
}

impl ReplayCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity),
            entries: HashSet::with_capacity(capacity),
        }
    }

    fn contains(&self, request_id: &str) -> bool {
        self.entries.contains(request_id)
    }

    fn consume(&mut self, request_id: String) {
        if self.entries.contains(&request_id) {
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.entries.insert(request_id.clone());
        self.order.push_back(request_id);
    }
}
