use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::service::user_action::{
    ApplicationLaunchAdapter, AuthorizedWindowFocus, FakeBootClock, RequesterEvidence,
    ResolvedApplication, ResolvedWindow, UserActionAdapterError, UserActionBoundary,
    UserActionBoundaryError, UserActionRequesterVerifier, WindowFocusEffect, WindowFocusResolver,
    parse_window_focus_intent,
};
use crate::service::user_action_protocol::{
    USER_ACTION_WINDOW_FOCUS, UserActionRequest, UserActionResponseStatus,
};

const WINDOW_ID: &str = "cf28613a-cb0d-4d68-80bb-03111dfc1437";
const OTHER_WINDOW_ID: &str = "e527f525-2d07-452d-a28a-d505eb5af833";
const ACTIVITY: &str = "9bb9efd2-f2cd-4f75-87e0-83303dc24467";
const DESKTOP: &str = "53678112-5ec4-4988-83c8-016775222221";

#[test]
fn task4_parser_accepts_only_explicit_focus_grammar() {
    assert_eq!(
        parse_window_focus_intent("focus Konsole").as_deref(),
        Ok("Konsole")
    );
    assert_eq!(
        parse_window_focus_intent("please focus Konsole").as_deref(),
        Ok("Konsole")
    );

    for denied in [
        "focus it",
        "focus Konsole?",
        "maybe focus Konsole",
        "focus /usr/bin/konsole",
        "focus Konsole; echo nope",
        "switch to Konsole",
        "activate Konsole",
    ] {
        assert!(parse_window_focus_intent(denied).is_err(), "{denied}");
    }
}

#[test]
fn valid_current_context_target_executes_exact_authorized_focus_only() {
    let (mut boundary, clock, app, window) = boundary_with(resolved_window());
    clock.set_ms(100_100);

    let response = boundary
        .authorize_and_execute(request(100_050), trusted_peer())
        .unwrap();

    assert_eq!(response.status, UserActionResponseStatus::Ok);
    assert_eq!(response.action, USER_ACTION_WINDOW_FOCUS);
    assert_eq!(response.application_id.as_deref(), Some("org.kde.konsole"));
    assert_eq!(response.window_id.as_deref(), Some(WINDOW_ID));
    assert_eq!(app.resolutions.lock().unwrap().as_slice(), ["Konsole"]);
    assert!(app.launches.lock().unwrap().is_empty());
    assert_eq!(
        window.resolutions.lock().unwrap().as_slice(),
        [WINDOW_ID.to_string()]
    );
    assert_eq!(
        window.effects.lock().unwrap().as_slice(),
        [("org.kde.konsole".to_string(), WINDOW_ID.to_string())]
    );
}

#[test]
fn minimized_current_context_window_is_still_preflight_eligible() {
    let mut resolved = resolved_window();
    resolved.minimized = true;
    let (mut boundary, clock, app, _window) = boundary_with(resolved);
    clock.set_ms(110_100);

    assert_eq!(
        boundary
            .authorize_and_execute(request_at(110_050, "focus-minimized-0001"), trusted_peer())
            .unwrap()
            .status,
        UserActionResponseStatus::Ok
    );
    assert!(app.launches.lock().unwrap().is_empty());
}

#[test]
fn stale_native_window_uuid_fails_closed() {
    let mut resolved = resolved_window();
    resolved.window_id = OTHER_WINDOW_ID.to_string();
    let (mut boundary, clock, app, _window) = boundary_with(resolved);
    clock.set_ms(120_100);

    assert_eq!(
        boundary
            .authorize_and_execute(request_at(120_050, "focus-window-mismatch"), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::WindowIdMismatch
    );
    assert!(app.launches.lock().unwrap().is_empty());
}

#[test]
fn window_application_identity_mismatch_fails_closed() {
    let mut resolved = resolved_window();
    resolved.application_id = "org.kde.kate".to_string();
    let (mut boundary, clock, app, _window) = boundary_with(resolved);
    clock.set_ms(130_100);

    assert_eq!(
        boundary
            .authorize_and_execute(request_at(130_050, "focus-app-mismatch-01"), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::ApplicationIdMismatch
    );
    assert!(app.launches.lock().unwrap().is_empty());
}

#[test]
fn ineligible_window_fails_closed() {
    let mut resolved = resolved_window();
    resolved.eligible = false;
    let (mut boundary, clock, app, _window) = boundary_with(resolved);
    clock.set_ms(140_100);

    assert_eq!(
        boundary
            .authorize_and_execute(request_at(140_050, "focus-ineligible-000"), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::WindowIneligible
    );
    assert!(app.launches.lock().unwrap().is_empty());
}

#[test]
fn off_activity_window_requires_separate_context_change_capability() {
    let mut resolved = resolved_window();
    resolved.activities = vec!["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()];
    let (mut boundary, clock, app, _window) = boundary_with(resolved);
    clock.set_ms(150_100);

    assert_eq!(
        boundary
            .authorize_and_execute(request_at(150_050, "focus-other-activity"), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::ContextChangeRequired
    );
    assert!(app.launches.lock().unwrap().is_empty());
}

#[test]
fn off_desktop_window_requires_separate_context_change_capability() {
    let mut resolved = resolved_window();
    resolved.desktops = vec!["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()];
    let (mut boundary, clock, app, _window) = boundary_with(resolved);
    clock.set_ms(160_100);

    assert_eq!(
        boundary
            .authorize_and_execute(request_at(160_050, "focus-other-desktop0"), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::ContextChangeRequired
    );
    assert!(app.launches.lock().unwrap().is_empty());
}

#[test]
fn effect_time_revalidation_still_fails_closed_on_context_drift() {
    let resolved = resolved_window();
    let mut effect = resolved_window();
    effect.desktops = vec!["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()];

    let (mut boundary, clock, app, window) = boundary_with_effect(170_000, resolved, effect);
    clock.set_ms(170_100);

    assert_eq!(
        boundary
            .authorize_and_execute(request_at(170_050, "focus-effect-drift-01"), trusted_peer(),)
            .unwrap_err(),
        UserActionBoundaryError::ContextChangeRequired
    );
    assert!(app.launches.lock().unwrap().is_empty());
    assert_eq!(window.effects.lock().unwrap().len(), 1);
}

#[test]
fn focus_request_reuses_freshness_replay_and_requester_guards() {
    let (mut boundary, clock, app, _window) = boundary_with(resolved_window());

    clock.set_ms(177_000);
    assert_eq!(
        boundary
            .authorize_and_execute(request_at(170_050, "focus-stale-0000001"), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::StaleRequest
    );

    let (mut boundary, clock, _app, _window) = boundary_with_start(180_000, resolved_window());
    clock.set_ms(180_100);
    let replay = request_at(180_050, "focus-replay-000001");
    assert_eq!(
        boundary
            .authorize_and_execute(replay.clone(), trusted_peer())
            .unwrap()
            .status,
        UserActionResponseStatus::Ok
    );
    assert_eq!(
        boundary
            .authorize_and_execute(replay, trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::Replay
    );

    let (mut boundary, clock, _app, _window) = boundary_with_start(190_000, resolved_window());
    clock.set_ms(190_100);
    let mut peer = trusted_peer();
    peer.pinned = false;
    assert_eq!(
        boundary
            .authorize_and_execute(request_at(190_050, "focus-untrusted-0001"), peer)
            .unwrap_err(),
        UserActionBoundaryError::RequesterIdentityUnavailable
    );

    assert!(app.launches.lock().unwrap().is_empty());
}

fn request(issued_at_boottime_ms: u64) -> UserActionRequest {
    request_at(issued_at_boottime_ms, "focus-request-012345")
}

fn request_at(issued_at_boottime_ms: u64, request_id: &str) -> UserActionRequest {
    UserActionRequest {
        request_id: request_id.to_string(),
        action: USER_ACTION_WINDOW_FOCUS.to_string(),
        application_id: "org.kde.konsole".to_string(),
        window_id: Some(WINDOW_ID.to_string()),
        original_user_turn: "focus Konsole".to_string(),
        issued_at_boottime_ms,
    }
}

fn trusted_peer() -> RequesterEvidence {
    RequesterEvidence {
        pid: 4242,
        uid: 1000,
        pinned: true,
        executable: PathBuf::from("/usr/bin/krunner"),
        cgroup: "0::/user.slice/user-1000.slice/background.slice/plasma-krunner.service"
            .to_string(),
    }
}

fn resolved_window() -> ResolvedWindow {
    ResolvedWindow {
        application_id: "org.kde.konsole".to_string(),
        window_id: WINDOW_ID.to_string(),
        activities: vec![ACTIVITY.to_string()],
        desktops: vec![DESKTOP.to_string()],
        current_activity: ACTIVITY.to_string(),
        current_desktop: DESKTOP.to_string(),
        eligible: true,
        minimized: false,
    }
}

fn boundary_with(
    resolved: ResolvedWindow,
) -> (
    UserActionBoundary,
    Arc<FakeBootClock>,
    Arc<RecordingApplicationAdapter>,
    Arc<RecordingWindowAdapter>,
) {
    boundary_with_start(100_000, resolved)
}

fn boundary_with_start(
    start_ms: u64,
    resolved: ResolvedWindow,
) -> (
    UserActionBoundary,
    Arc<FakeBootClock>,
    Arc<RecordingApplicationAdapter>,
    Arc<RecordingWindowAdapter>,
) {
    boundary_with_effect(start_ms, resolved.clone(), resolved)
}

fn boundary_with_effect(
    start_ms: u64,
    resolved: ResolvedWindow,
    effect_result: ResolvedWindow,
) -> (
    UserActionBoundary,
    Arc<FakeBootClock>,
    Arc<RecordingApplicationAdapter>,
    Arc<RecordingWindowAdapter>,
) {
    let clock = Arc::new(FakeBootClock::new(start_ms));
    let app = Arc::new(RecordingApplicationAdapter::new());
    let window = Arc::new(RecordingWindowAdapter::new(resolved, effect_result));
    let boundary =
        UserActionBoundary::new(clock.clone(), Arc::new(AllowPinnedRequester), app.clone())
            .with_window_resolver_for_test(window.clone())
            .with_window_effect_for_test(window.clone());
    (boundary, clock, app, window)
}

struct AllowPinnedRequester;

impl UserActionRequesterVerifier for AllowPinnedRequester {
    fn verify(&self, evidence: &RequesterEvidence) -> Result<(), UserActionBoundaryError> {
        if evidence.pinned {
            Ok(())
        } else {
            Err(UserActionBoundaryError::RequesterIdentityUnavailable)
        }
    }
}

struct RecordingApplicationAdapter {
    resolutions: Mutex<Vec<String>>,
    launches: Mutex<Vec<String>>,
}

impl RecordingApplicationAdapter {
    fn new() -> Self {
        Self {
            resolutions: Mutex::new(Vec::new()),
            launches: Mutex::new(Vec::new()),
        }
    }
}

impl ApplicationLaunchAdapter for RecordingApplicationAdapter {
    fn resolve_current(
        &self,
        human_target: &str,
    ) -> Result<ResolvedApplication, UserActionAdapterError> {
        self.resolutions
            .lock()
            .unwrap()
            .push(human_target.to_string());
        Ok(ResolvedApplication {
            application_id: "org.kde.konsole".to_string(),
            eligible: true,
        })
    }

    fn launch(
        &self,
        action: &crate::service::user_action::AuthorizedApplicationLaunch,
    ) -> Result<(), UserActionAdapterError> {
        self.launches
            .lock()
            .unwrap()
            .push(action.application_id.clone());
        Ok(())
    }
}

struct RecordingWindowAdapter {
    resolved: Mutex<ResolvedWindow>,
    effect_result: Mutex<ResolvedWindow>,
    resolutions: Mutex<Vec<String>>,
    effects: Mutex<Vec<(String, String)>>,
}

impl RecordingWindowAdapter {
    fn new(resolved: ResolvedWindow, effect_result: ResolvedWindow) -> Self {
        Self {
            resolved: Mutex::new(resolved),
            effect_result: Mutex::new(effect_result),
            resolutions: Mutex::new(Vec::new()),
            effects: Mutex::new(Vec::new()),
        }
    }
}

impl WindowFocusResolver for RecordingWindowAdapter {
    fn resolve_current(&self, window_id: &str) -> Result<ResolvedWindow, UserActionAdapterError> {
        self.resolutions.lock().unwrap().push(window_id.to_string());
        Ok(self.resolved.lock().unwrap().clone())
    }
}

impl WindowFocusEffect for RecordingWindowAdapter {
    fn focus(
        &self,
        action: &AuthorizedWindowFocus,
    ) -> Result<ResolvedWindow, UserActionAdapterError> {
        self.effects
            .lock()
            .unwrap()
            .push((action.application_id.clone(), action.window_id.clone()));
        Ok(self.effect_result.lock().unwrap().clone())
    }
}
