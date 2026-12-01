use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::runtime::event_bus::EventBus;
use crate::runtime::events::{EventListener, RuntimeEvent};
use crate::service::user_action::{
    ApplicationLaunchAdapter, AuthorizedWindowFocus, FakeBootClock, RequesterEvidence,
    ResolvedApplication, ResolvedWindow, UserActionAdapterError, UserActionBoundary,
    UserActionBoundaryError, UserActionRequesterVerifier, WindowFocusEffect, WindowFocusResolver,
};
use crate::service::user_action_protocol::{
    USER_ACTION_WINDOW_FOCUS, UserActionRequest, UserActionResponseStatus,
};

const WINDOW_ID: &str = "cf28613a-cb0d-4d68-80bb-03111dfc1437";
const OTHER_WINDOW_ID: &str = "e527f525-2d07-452d-a28a-d505eb5af833";
const ACTIVITY: &str = "9bb9efd2-f2cd-4f75-87e0-83303dc24467";
const DESKTOP: &str = "53678112-5ec4-4988-83c8-016775222221";

#[test]
fn window_resolver_context_change_emits_a_pre_effect_rejection() {
    let (mut boundary, clock, events) = boundary_with(
        950_000,
        Ok(()),
        Ok(resolved_application()),
        Err(UserActionAdapterError::ContextChangedUnexpectedly),
        Ok(resolved_window()),
    );
    let effect = Arc::new(CountingFocusEffect::default());
    boundary = boundary.with_window_effect_for_test(effect.clone());
    clock.set_ms(950_100);
    assert_eq!(
        boundary
            .authorize_and_execute(
                request_at(950_050, "focus-resolver-context"),
                trusted_peer()
            )
            .unwrap_err(),
        UserActionBoundaryError::ContextChangedUnexpectedly
    );
    assert_eq!(
        *events.events.lock().unwrap(),
        vec![RuntimeEvent::UserActionRejected {
            action: "window.focus".to_string(),
            reason_code: "context_changed_unexpectedly".to_string(),
        }]
    );
    assert_eq!(*effect.0.lock().unwrap(), 0);
}

#[derive(Default)]
struct CountingFocusEffect(Mutex<usize>);

impl WindowFocusEffect for CountingFocusEffect {
    fn focus(&self, _: &AuthorizedWindowFocus) -> Result<ResolvedWindow, UserActionAdapterError> {
        *self.0.lock().unwrap() += 1;
        Ok(resolved_window())
    }
}

#[test]
fn post_effect_mismatch_is_not_reported_as_zero_effect_rejection() {
    let mut changed = resolved_window();
    changed.application_id = "org.kde.kate".to_string();
    let (mut boundary, clock, events) = boundary_with(
        950_000,
        Ok(()),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(changed),
    );
    clock.set_ms(950_100);
    assert_eq!(
        boundary
            .authorize_and_execute(request_at(950_050, "focus-post-mismatch"), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::ApplicationIdMismatch
    );
    assert!(
        events.events.lock().unwrap().is_empty(),
        "effect was attempted, so a zero-effect rejection event would be false"
    );
}

#[test]
fn successful_focus_emits_exactly_one_post_effect_success_event() {
    let (mut boundary, clock, events) = boundary_with(
        100_000,
        Ok(()),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(resolved_window()),
    );
    clock.set_ms(100_100);

    let response = boundary
        .authorize_and_execute(request_at(100_050, "focus-success-0001"), trusted_peer())
        .unwrap();

    assert_eq!(response.status, UserActionResponseStatus::Ok);
    assert_eq!(
        events.window_focus_successes(),
        vec![(
            "org.kde.konsole".to_string(),
            WINDOW_ID.to_string(),
            "explicit-user-request".to_string(),
        )]
    );
}

#[test]
fn untrusted_requester_emits_zero_focus_success_events() {
    let (mut boundary, clock, events) = boundary_with(
        200_000,
        Err(UserActionBoundaryError::RequesterNotTrusted),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(resolved_window()),
    );
    clock.set_ms(200_100);

    assert_eq!(
        boundary
            .authorize_and_execute(request_at(200_050, "focus-untrusted-01"), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::RequesterNotTrusted
    );
    assert_no_focus_success(&events);
}

#[test]
fn stale_future_and_predates_process_emit_zero_focus_success_events() {
    let cases = [
        (
            300_000,
            306_000,
            300_500,
            "focus-stale-000001",
            UserActionBoundaryError::StaleRequest,
        ),
        (
            400_000,
            400_100,
            401_101,
            "focus-future-00001",
            UserActionBoundaryError::FutureRequest,
        ),
        (
            500_000,
            500_100,
            499_999,
            "focus-predates-001",
            UserActionBoundaryError::PredatesProcess,
        ),
    ];

    for (start, now, issued, request_id, expected) in cases {
        let (mut boundary, clock, events) = boundary_with(
            start,
            Ok(()),
            Ok(resolved_application()),
            Ok(resolved_window()),
            Ok(resolved_window()),
        );
        clock.set_ms(now);

        assert_eq!(
            boundary
                .authorize_and_execute(request_at(issued, request_id), trusted_peer())
                .unwrap_err(),
            expected
        );
        assert_no_focus_success(&events);
    }
}

#[test]
fn replayed_focus_attempt_adds_zero_success_events() {
    let (mut boundary, clock, events) = boundary_with(
        600_000,
        Ok(()),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(resolved_window()),
    );
    clock.set_ms(600_100);
    let request = request_at(600_050, "focus-replay-00001");

    assert_eq!(
        boundary
            .authorize_and_execute(request.clone(), trusted_peer())
            .unwrap()
            .status,
        UserActionResponseStatus::Ok
    );
    assert_eq!(events.window_focus_successes().len(), 1);

    assert_eq!(
        boundary
            .authorize_and_execute(request, trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::Replay
    );
    assert_eq!(events.window_focus_successes().len(), 1);
}

#[test]
fn invalid_intent_application_and_window_targets_emit_zero_focus_success_events() {
    let mut invalid_intent = request_at(700_050, "focus-invalid-intent");
    invalid_intent.original_user_turn = "maybe focus Konsole".to_string();
    assert_rejected_without_focus_event(
        700_000,
        invalid_intent,
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(resolved_window()),
        UserActionBoundaryError::InvalidIntent,
    );

    let invalid_application = ResolvedApplication {
        application_id: "org/kde/konsole".to_string(),
        eligible: true,
    };
    assert_rejected_without_focus_event(
        710_000,
        request_at(710_050, "focus-invalid-app-01"),
        Ok(invalid_application),
        Ok(resolved_window()),
        Ok(resolved_window()),
        UserActionBoundaryError::AdapterMalformed,
    );

    let mut app_mismatch = request_at(720_050, "focus-app-mismatch");
    app_mismatch.application_id = "org.kde.kate".to_string();
    assert_rejected_without_focus_event(
        720_000,
        app_mismatch,
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(resolved_window()),
        UserActionBoundaryError::ApplicationIdMismatch,
    );

    let mut ineligible_application = resolved_application();
    ineligible_application.eligible = false;
    assert_rejected_without_focus_event(
        730_000,
        request_at(730_050, "focus-app-ineligible"),
        Ok(ineligible_application),
        Ok(resolved_window()),
        Ok(resolved_window()),
        UserActionBoundaryError::ApplicationIneligible,
    );

    let mut missing_window = request_at(740_050, "focus-missing-window");
    missing_window.window_id = None;
    assert_rejected_without_focus_event(
        740_000,
        missing_window,
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(resolved_window()),
        UserActionBoundaryError::InvalidIntent,
    );

    let mut malformed_window = request_at(750_050, "focus-malformed-uuid");
    malformed_window.window_id = Some("NOT-A-KWIN-UUID".to_string());
    assert_rejected_without_focus_event(
        750_000,
        malformed_window,
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(resolved_window()),
        UserActionBoundaryError::InvalidIntent,
    );

    assert_rejected_without_focus_event(
        760_000,
        request_at(760_050, "focus-window-notfound"),
        Ok(resolved_application()),
        Err(UserActionAdapterError::NotFound),
        Ok(resolved_window()),
        UserActionBoundaryError::WindowNotFound,
    );

    let mut mismatched_window = resolved_window();
    mismatched_window.window_id = OTHER_WINDOW_ID.to_string();
    assert_rejected_without_focus_event(
        770_000,
        request_at(770_050, "focus-window-mismatch"),
        Ok(resolved_application()),
        Ok(mismatched_window),
        Ok(resolved_window()),
        UserActionBoundaryError::WindowIdMismatch,
    );

    let mut ineligible_window = resolved_window();
    ineligible_window.eligible = false;
    assert_rejected_without_focus_event(
        780_000,
        request_at(780_050, "focus-window-inelig"),
        Ok(resolved_application()),
        Ok(ineligible_window),
        Ok(resolved_window()),
        UserActionBoundaryError::WindowIneligible,
    );
}

#[test]
fn off_context_focus_emits_zero_focus_success_events() {
    let mut off_activity = resolved_window();
    off_activity.activities = vec!["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()];
    assert_rejected_without_focus_event(
        800_000,
        request_at(800_050, "focus-off-activity1"),
        Ok(resolved_application()),
        Ok(off_activity),
        Ok(resolved_window()),
        UserActionBoundaryError::ContextChangeRequired,
    );

    let mut off_desktop = resolved_window();
    off_desktop.desktops = vec!["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()];
    assert_rejected_without_focus_event(
        810_000,
        request_at(810_050, "focus-off-desktop1"),
        Ok(resolved_application()),
        Ok(off_desktop),
        Ok(resolved_window()),
        UserActionBoundaryError::ContextChangeRequired,
    );
}

#[test]
fn adapter_and_native_effect_failures_emit_zero_focus_success_events() {
    for (index, (error, expected)) in [
        (
            UserActionAdapterError::Unavailable,
            UserActionBoundaryError::WindowAdapterUnavailable,
        ),
        (
            UserActionAdapterError::Malformed,
            UserActionBoundaryError::WindowAdapterMalformed,
        ),
        (
            UserActionAdapterError::Failed,
            UserActionBoundaryError::WindowAdapterFailed,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_rejected_without_focus_event(
            820_000 + index as u64 * 10_000,
            request_at(
                820_050 + index as u64 * 10_000,
                &format!("focus-resolver-error-{index}"),
            ),
            Ok(resolved_application()),
            Err(error),
            Ok(resolved_window()),
            expected,
        );
    }

    assert_rejected_without_focus_event(
        860_000,
        request_at(860_050, "focus-native-failed1"),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Err(UserActionAdapterError::Failed),
        UserActionBoundaryError::WindowAdapterFailed,
    );
}

#[test]
fn post_effect_validation_failures_emit_zero_focus_success_events() {
    let mut malformed = resolved_window();
    malformed.window_id = "CF28613A-CB0D-4D68-80BB-03111DFC1437".to_string();
    assert_rejected_without_focus_event(
        900_000,
        request_at(900_050, "focus-post-malformed"),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(malformed),
        UserActionBoundaryError::WindowAdapterMalformed,
    );

    let mut mismatch = resolved_window();
    mismatch.application_id = "org.kde.kate".to_string();
    assert_rejected_without_focus_event(
        910_000,
        request_at(910_050, "focus-post-app-mis"),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(mismatch),
        UserActionBoundaryError::ApplicationIdMismatch,
    );

    let mut ineligible = resolved_window();
    ineligible.eligible = false;
    assert_rejected_without_focus_event(
        920_000,
        request_at(920_050, "focus-post-inelig"),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(ineligible),
        UserActionBoundaryError::WindowIneligible,
    );

    let mut off_context = resolved_window();
    off_context.desktops = vec!["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string()];
    assert_rejected_without_focus_event(
        930_000,
        request_at(930_050, "focus-post-context"),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Ok(off_context),
        UserActionBoundaryError::ContextChangeRequired,
    );

    assert_rejected_without_focus_event(
        940_000,
        request_at(940_050, "focus-context-change"),
        Ok(resolved_application()),
        Ok(resolved_window()),
        Err(UserActionAdapterError::ContextChangedUnexpectedly),
        UserActionBoundaryError::ContextChangedUnexpectedly,
    );
}

fn assert_rejected_without_focus_event(
    start_ms: u64,
    request: UserActionRequest,
    application: Result<ResolvedApplication, UserActionAdapterError>,
    window: Result<ResolvedWindow, UserActionAdapterError>,
    effect: Result<ResolvedWindow, UserActionAdapterError>,
    expected: UserActionBoundaryError,
) {
    let (mut boundary, clock, events) =
        boundary_with(start_ms, Ok(()), application, window, effect);
    clock.set_ms(start_ms + 100);

    assert_eq!(
        boundary
            .authorize_and_execute(request, trusted_peer())
            .unwrap_err(),
        expected
    );
    assert_no_focus_success(&events);
}

fn assert_no_focus_success(events: &RecordingEvents) {
    assert!(
        events.window_focus_successes().is_empty(),
        "rejected/failed focus emitted success provenance"
    );
}

fn boundary_with(
    start_ms: u64,
    requester: Result<(), UserActionBoundaryError>,
    application: Result<ResolvedApplication, UserActionAdapterError>,
    window: Result<ResolvedWindow, UserActionAdapterError>,
    effect: Result<ResolvedWindow, UserActionAdapterError>,
) -> (UserActionBoundary, Arc<FakeBootClock>, Arc<RecordingEvents>) {
    let clock = Arc::new(FakeBootClock::new(start_ms));
    let bus = Arc::new(EventBus::new());
    let events = Arc::new(RecordingEvents::default());
    bus.subscribe(events.clone());

    let boundary = UserActionBoundary::new_with_event_bus(
        clock.clone(),
        Arc::new(FixedRequesterVerifier { result: requester }),
        Arc::new(FixedApplicationAdapter {
            result: application,
        }),
        bus,
    )
    .with_window_resolver_for_test(Arc::new(FixedWindowResolver { result: window }))
    .with_window_effect_for_test(Arc::new(FixedWindowEffect { result: effect }));

    (boundary, clock, events)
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

fn resolved_application() -> ResolvedApplication {
    ResolvedApplication {
        application_id: "org.kde.konsole".to_string(),
        eligible: true,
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

#[derive(Default)]
struct RecordingEvents {
    events: Mutex<Vec<RuntimeEvent>>,
}

impl RecordingEvents {
    fn window_focus_successes(&self) -> Vec<(String, String, String)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|event| match event {
                RuntimeEvent::WindowFocusSucceeded {
                    application,
                    window_id,
                    authority,
                } => Some((application.clone(), window_id.clone(), authority.clone())),
                _ => None,
            })
            .collect()
    }
}

impl EventListener for RecordingEvents {
    fn on_event(&self, event: &RuntimeEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

struct FixedRequesterVerifier {
    result: Result<(), UserActionBoundaryError>,
}

impl UserActionRequesterVerifier for FixedRequesterVerifier {
    fn verify(&self, _evidence: &RequesterEvidence) -> Result<(), UserActionBoundaryError> {
        self.result
    }
}

struct FixedApplicationAdapter {
    result: Result<ResolvedApplication, UserActionAdapterError>,
}

impl ApplicationLaunchAdapter for FixedApplicationAdapter {
    fn resolve_current(
        &self,
        _human_target: &str,
    ) -> Result<ResolvedApplication, UserActionAdapterError> {
        self.result.clone()
    }

    fn launch(
        &self,
        _action: &crate::service::user_action::AuthorizedApplicationLaunch,
    ) -> Result<(), UserActionAdapterError> {
        Ok(())
    }
}

struct FixedWindowResolver {
    result: Result<ResolvedWindow, UserActionAdapterError>,
}

impl WindowFocusResolver for FixedWindowResolver {
    fn resolve_current(&self, _window_id: &str) -> Result<ResolvedWindow, UserActionAdapterError> {
        self.result.clone()
    }
}

struct FixedWindowEffect {
    result: Result<ResolvedWindow, UserActionAdapterError>,
}

impl WindowFocusEffect for FixedWindowEffect {
    fn focus(
        &self,
        _action: &AuthorizedWindowFocus,
    ) -> Result<ResolvedWindow, UserActionAdapterError> {
        self.result.clone()
    }
}
