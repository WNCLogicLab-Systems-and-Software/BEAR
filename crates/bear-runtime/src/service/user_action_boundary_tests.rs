use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::runtime::event_bus::EventBus;
use crate::runtime::events::{EventListener, RuntimeEvent};
use crate::runtime::operation_registry::{OperationId, OperationSafety, operation_by_id};
use crate::service::user_action::{
    ApplicationLaunchAdapter, BootClock, FakeBootClock, KRunnerRequesterVerifier,
    MAX_ACTION_AGE_MS, MAX_FUTURE_SKEW_MS, PRODUCTION_KRUNNER_CGROUP_FRAGMENT,
    PRODUCTION_KRUNNER_EXECUTABLE, RequesterEvidence, ResolvedApplication, SystemBootClock,
    UserActionAdapterError, UserActionBoundary, UserActionBoundaryError,
    UserActionRequesterVerifier, parse_application_launch_intent,
};
use crate::service::user_action_protocol::{
    USER_ACTION_APPLICATION_LAUNCH, USER_ACTION_WINDOW_FOCUS, UserActionRequest,
    UserActionResponseStatus,
};

#[test]
fn application_id_mismatch_emits_one_bounded_rejection_with_zero_launch_effect() {
    let (mut boundary, adapter, events, provenance) = rejection_boundary("org.kde.kate", false);
    let error = boundary
        .authorize_and_execute(request(100_050), trusted_peer())
        .unwrap_err();
    assert_eq!(error, UserActionBoundaryError::ApplicationIdMismatch);
    assert_eq!(error.code(), "application_id_mismatch");
    assert_eq!(adapter.resolutions.lock().unwrap().as_slice(), ["Dolphin"]);
    assert!(adapter.launches.lock().unwrap().is_empty());
    assert_eq!(
        *events.0.lock().unwrap(),
        vec![RuntimeEvent::UserActionRejected {
            action: "application.launch".to_string(),
            reason_code: "application_id_mismatch".to_string(),
        }]
    );
    assert_eq!(provenance.pending_len(), 1);
    assert!(
        !provenance.delivery_worker_running(),
        "rejection returns without StateMemory delivery"
    );
}

#[test]
fn untrusted_requester_rejection_never_resolves_or_launches_and_omits_peer_evidence() {
    let (mut boundary, adapter, events, _) = rejection_boundary("org.kde.dolphin", true);
    let mut peer = trusted_peer();
    peer.executable = PathBuf::from("/private/requester-executable");
    peer.cgroup = "PRIVATE_REQUESTER_EVIDENCE".to_string();
    assert_eq!(
        boundary
            .authorize_and_execute(request(100_050), peer)
            .unwrap_err(),
        UserActionBoundaryError::RequesterNotTrusted
    );
    assert!(adapter.resolutions.lock().unwrap().is_empty());
    assert!(adapter.launches.lock().unwrap().is_empty());
    assert_eq!(
        *events.0.lock().unwrap(),
        vec![RuntimeEvent::UserActionRejected {
            action: "application.launch".to_string(),
            reason_code: "requester_not_trusted".to_string(),
        }]
    );
}

#[test]
fn unsupported_actions_and_invalid_turns_cannot_leak_into_rejection_provenance() {
    use crate::runtime::statememory_provenance::{BearProvenanceContext, BearProvenanceMapper};
    use crate::runtime::statememory_provenance_sender::serialize_bear_provenance;
    for (action, turn, expected_action) in [
        (
            "run /private/program --secret ENV=PRIVATE; echo MODEL_OUTPUT",
            "ORIGINAL_USER_TURN",
            "unsupported",
        ),
        ("", "ORIGINAL_USER_TURN", "unsupported"),
        ("APPLICATION.LAUNCH", "ORIGINAL_USER_TURN", "unsupported"),
        (
            "application.launch",
            "open /private/program --secret ENV=PRIVATE; echo MODEL_OUTPUT",
            "application.launch",
        ),
    ] {
        let (mut boundary, adapter, events, _) = rejection_boundary("org.kde.dolphin", false);
        let mut denied = request(100_050);
        denied.action = action.to_string();
        denied.original_user_turn = turn.to_string();
        denied.application_id = "/private/application-path".to_string();
        denied.request_id = "PRIVATE_REQUEST_ID".to_string();
        assert_eq!(
            boundary
                .authorize_and_execute(denied, trusted_peer())
                .unwrap_err(),
            UserActionBoundaryError::InvalidIntent
        );
        assert!(adapter.resolutions.lock().unwrap().is_empty());
        assert!(adapter.launches.lock().unwrap().is_empty());
        let recorded = events.0.lock().unwrap();
        assert_eq!(
            recorded.as_slice(),
            [RuntimeEvent::UserActionRejected {
                action: expected_action.to_string(),
                reason_code: "invalid_user_intent".to_string(),
            }]
        );
        let mapped = BearProvenanceMapper::from_runtime_event(
            &recorded[0],
            &BearProvenanceContext::new("bear-test-rejection", "2026-10-06T12:00:00Z"),
        )
        .unwrap();
        let bytes = serialize_bear_provenance(&mapped).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value["details"],
            serde_json::json!({"action": expected_action, "outcome": "rejected", "reason_code": "invalid_user_intent"})
        );
        for forbidden in [
            turn,
            "/private/",
            "--secret",
            "ENV=",
            "MODEL_OUTPUT",
            "PRIVATE_REQUEST_ID",
            "original_user_turn",
            "executable",
            "command",
            "environment",
            "argv",
            "requester",
        ] {
            assert!(!text.contains(forbidden), "leaked {forbidden}");
        }
    }
}

#[test]
fn replay_emits_one_rejection_and_does_not_repeat_success_or_effect() {
    let (mut boundary, adapter, events, _) = rejection_boundary("org.kde.dolphin", false);
    boundary
        .authorize_and_execute(request(100_050), trusted_peer())
        .unwrap();
    assert_eq!(
        boundary
            .authorize_and_execute(request(100_050), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::Replay
    );
    assert_eq!(adapter.launches.lock().unwrap().len(), 1);
    assert_eq!(
        *events.0.lock().unwrap(),
        vec![
            RuntimeEvent::ApplicationLaunchSucceeded {
                application: "org.kde.dolphin".to_string(),
                authority: "explicit-user-request".to_string()
            },
            RuntimeEvent::UserActionRejected {
                action: "application.launch".to_string(),
                reason_code: "replayed_request".to_string()
            },
        ]
    );
}

#[test]
fn window_focus_target_mismatch_emits_canonical_rejection_before_focus() {
    let (mut boundary, adapter, events, _) = rejection_boundary("org.kde.kate", false);
    let effect = Arc::new(RecordingFocus::default());
    boundary = boundary.with_window_effect_for_test(effect.clone());
    let mut denied = request(100_050);
    denied.action = USER_ACTION_WINDOW_FOCUS.to_string();
    denied.original_user_turn = "focus Dolphin".to_string();
    denied.window_id = Some("12345678-1234-1234-1234-123456789abc".to_string());
    assert_eq!(
        boundary
            .authorize_and_execute(denied, trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::ApplicationIdMismatch
    );
    assert!(adapter.launches.lock().unwrap().is_empty());
    assert_eq!(*effect.0.lock().unwrap(), 0);
    assert_eq!(
        *events.0.lock().unwrap(),
        vec![RuntimeEvent::UserActionRejected {
            action: "window.focus".to_string(),
            reason_code: "application_id_mismatch".to_string()
        }]
    );
}

#[test]
fn full_offline_provenance_queue_does_not_change_rejection_or_zero_effect() {
    use crate::runtime::statememory_provenance::MAX_PROVENANCE_QUEUE_EVENTS;
    let (mut boundary, adapter, events, provenance) = rejection_boundary("org.kde.kate", false);
    for _ in 0..MAX_PROVENANCE_QUEUE_EVENTS {
        provenance.on_event(&RuntimeEvent::UserActionRejected {
            action: "application.launch".to_string(),
            reason_code: "invalid_user_intent".to_string(),
        });
    }
    assert_eq!(provenance.pending_len(), MAX_PROVENANCE_QUEUE_EVENTS);
    assert_eq!(
        boundary
            .authorize_and_execute(request(100_050), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::ApplicationIdMismatch
    );
    assert!(adapter.launches.lock().unwrap().is_empty());
    assert_eq!(events.0.lock().unwrap().len(), 1);
    assert_eq!(provenance.pending_len(), MAX_PROVENANCE_QUEUE_EVENTS);
}

#[derive(Default)]
struct RecordingRuntimeEvents(Mutex<Vec<RuntimeEvent>>);

#[test]
fn failed_launch_attempt_is_not_reported_as_zero_effect_rejection() {
    let clock = Arc::new(FakeBootClock::new(100_000));
    let adapter = Arc::new(RecordingAdapter::new("org.kde.dolphin", true));
    let events = Arc::new(RecordingRuntimeEvents::default());
    let bus = Arc::new(EventBus::new());
    bus.subscribe(events.clone());
    let mut boundary = UserActionBoundary::new_with_event_bus(
        clock.clone(),
        Arc::new(AllowPinnedRequester),
        Arc::new(FailedLaunch(adapter.clone())),
        bus,
    );
    clock.set_ms(100_100);
    assert_eq!(
        boundary
            .authorize_and_execute(request(100_050), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::LaunchFailed
    );
    assert_eq!(adapter.launches.lock().unwrap().len(), 1);
    assert!(events.0.lock().unwrap().is_empty());
}

struct FailedLaunch(Arc<RecordingAdapter>);

impl ApplicationLaunchAdapter for FailedLaunch {
    fn resolve_current(&self, target: &str) -> Result<ResolvedApplication, UserActionAdapterError> {
        self.0.resolve_current(target)
    }
    fn launch(
        &self,
        action: &crate::service::user_action::AuthorizedApplicationLaunch,
    ) -> Result<(), UserActionAdapterError> {
        self.0.launch(action)?;
        Err(UserActionAdapterError::Failed)
    }
}

#[test]
fn rejection_codec_accepts_only_the_exact_pre_effect_boundary_reason_subset() {
    use crate::runtime::statememory_provenance::{BearProvenanceContext, BearProvenanceMapper};
    use crate::runtime::statememory_provenance_sender::serialize_bear_provenance;
    use UserActionBoundaryError::*;
    for error in [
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
    ] {
        let mapped = BearProvenanceMapper::from_runtime_event(
            &RuntimeEvent::UserActionRejected {
                action: "unsupported".to_string(),
                reason_code: error.code().to_string(),
            },
            &BearProvenanceContext::new("bear-test-rejection", "2026-10-06T12:00:00Z"),
        )
        .expect("current boundary code is allowlisted");
        assert!(
            serialize_bear_provenance(&mapped).is_ok(),
            "{}",
            error.code()
        );
    }
    assert!(crate::runtime::events::user_action_rejection_reason(LaunchFailed.code()).is_none());
    assert!(
        BearProvenanceMapper::from_runtime_event(
            &RuntimeEvent::UserActionRejected {
                action: "application.launch".to_string(),
                reason_code: LaunchFailed.code().to_string(),
            },
            &BearProvenanceContext::new("bear-test-rejection", "2026-10-06T12:00:00Z"),
        )
        .is_none()
    );
}

impl EventListener for RecordingRuntimeEvents {
    fn on_event(&self, event: &RuntimeEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

#[derive(Default)]
struct RecordingFocus(Mutex<usize>);

impl crate::service::user_action::WindowFocusEffect for RecordingFocus {
    fn focus(
        &self,
        _: &crate::service::user_action::AuthorizedWindowFocus,
    ) -> Result<crate::service::user_action::ResolvedWindow, UserActionAdapterError> {
        *self.0.lock().unwrap() += 1;
        Err(UserActionAdapterError::Unavailable)
    }
}

fn rejection_boundary(
    resolved_id: &str,
    reject_requester: bool,
) -> (
    UserActionBoundary,
    Arc<RecordingAdapter>,
    Arc<RecordingRuntimeEvents>,
    Arc<crate::runtime::statememory_provenance_listener::StateMemoryProvenanceListener>,
) {
    let clock = Arc::new(FakeBootClock::new(100_000));
    let adapter = Arc::new(RecordingAdapter::new(resolved_id, true));
    let events = Arc::new(RecordingRuntimeEvents::default());
    let provenance = Arc::new(
        crate::runtime::statememory_provenance_listener::StateMemoryProvenanceListener::new(
            4242,
            1_791_288_000,
        ),
    );
    let bus = Arc::new(EventBus::new());
    bus.subscribe(events.clone());
    bus.subscribe(provenance.clone());
    let verifier: Arc<dyn UserActionRequesterVerifier> = if reject_requester {
        Arc::new(KRunnerRequesterVerifier::new(
            PathBuf::from("/usr/bin/krunner"),
            "app-org.kde.krunner".to_string(),
        ))
    } else {
        Arc::new(AllowPinnedRequester)
    };
    let boundary =
        UserActionBoundary::new_with_event_bus(clock.clone(), verifier, adapter.clone(), bus);
    clock.set_ms(100_100);
    (boundary, adapter, events, provenance)
}

#[test]
fn task3_parser_accepts_only_frozen_positive_grammar() {
    for (turn, target) in [
        ("open Dolphin", "Dolphin"),
        ("launch Dolphin", "Dolphin"),
        ("start Dolphin", "Dolphin"),
        ("please open Dolphin", "Dolphin"),
        ("please launch System Settings", "System Settings"),
        ("please start Kate", "Kate"),
    ] {
        assert_eq!(
            parse_application_launch_intent(turn).unwrap(),
            target,
            "{turn}"
        );
    }
}

#[test]
fn task3_parser_fails_closed_on_ambiguous_or_permissive_language() {
    for turn in [
        "do not open Dolphin",
        "don't launch Dolphin",
        "I don't want Dolphin opened",
        "what is Dolphin?",
        "is Dolphin installed?",
        "open it",
        "open Dolphin if it is installed",
        "open https://example.invalid",
        "open /usr/bin/dolphin",
        "open Dolphin; touch /tmp/x",
        "open Dolphin --new-window",
        "can you open Dolphin?",
        "I want Dolphin opened",
        "run Dolphin",
        "maybe open Dolphin",
        "open Dolphin?",
    ] {
        assert!(parse_application_launch_intent(turn).is_err(), "{turn}");
    }
}

#[test]
fn shared_task3_language_fixture_matches_authoritative_parser() {
    let raw = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../verification/fixtures/task3_application_launch_intent_v1.json"
    ));
    let fixture: serde_json::Value = serde_json::from_str(raw).unwrap();

    assert_eq!(
        fixture["schema"].as_str(),
        Some("aios.task3.application_launch_intent.v1")
    );

    let accepted = fixture["accepted"].as_array().unwrap();
    assert_eq!(accepted.len(), 6);
    for item in accepted {
        let turn = item["turn"].as_str().unwrap();
        let target = item["target"].as_str().unwrap();
        assert_eq!(
            parse_application_launch_intent(turn).as_deref(),
            Ok(target),
            "{turn}"
        );
    }

    let denied = fixture["denied"].as_array().unwrap();
    assert_eq!(denied.len(), 21);
    for turn in denied {
        let turn = turn.as_str().unwrap();
        assert!(parse_application_launch_intent(turn).is_err(), "{turn}");
    }
}

#[test]
fn application_launch_safety_remains_user_initiated_action() {
    assert_eq!(
        operation_by_id(OperationId::ApplicationLaunch).safety,
        OperationSafety::UserInitiatedAction
    );
}

#[test]
fn boottime_freshness_rejects_stale_future_and_preprocess_requests() {
    let (mut boundary, clock, _adapter) = boundary_at(10_000);

    clock.set_ms(16_000);
    assert_eq!(
        boundary
            .authorize_and_execute(request(10_999), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::StaleRequest
    );

    clock.set_ms(12_000);
    assert_eq!(
        boundary
            .authorize_and_execute(request(12_000 + MAX_FUTURE_SKEW_MS + 1), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::FutureRequest
    );

    clock.set_ms(12_000);
    assert_eq!(
        boundary
            .authorize_and_execute(request(9_999), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::PredatesProcess
    );

    assert_eq!(MAX_ACTION_AGE_MS, 5_000);
}

#[test]
fn replay_id_is_consumed_once_and_cache_is_in_memory() {
    let (mut boundary, clock, adapter) = boundary_at(100_000);
    clock.set_ms(100_250);

    boundary
        .authorize_and_execute(request(100_200), trusted_peer())
        .unwrap();

    assert_eq!(
        boundary
            .authorize_and_execute(request(100_200), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::Replay
    );
    assert_eq!(adapter.launches.lock().unwrap().len(), 1);
}

#[test]
fn requester_must_be_pinned_and_match_configured_executable_and_cgroup() {
    let verifier = KRunnerRequesterVerifier::new(
        PathBuf::from("/usr/bin/krunner"),
        "app-org.kde.krunner".to_string(),
    );

    let mut unpinned = trusted_peer();
    unpinned.pinned = false;
    assert!(verifier.verify(&unpinned).is_err());

    let mut wrong_exe = trusted_peer();
    wrong_exe.executable = PathBuf::from("/usr/bin/python3");
    assert!(verifier.verify(&wrong_exe).is_err());

    let mut wrong_domain = trusted_peer();
    wrong_domain.cgroup = "0::/user.slice/user-1000.slice/session.slice/other.service".to_string();
    assert!(verifier.verify(&wrong_domain).is_err());

    verifier.verify(&trusted_peer()).unwrap();
}

#[test]
fn production_krunner_identity_policy_matches_observed_plasma_service() {
    let verifier = KRunnerRequesterVerifier::new(
        PathBuf::from(PRODUCTION_KRUNNER_EXECUTABLE),
        PRODUCTION_KRUNNER_CGROUP_FRAGMENT.to_string(),
    );

    let observed = RequesterEvidence {
        pid: 17_707,
        uid: 1_000,
        pinned: true,
        executable: PathBuf::from("/usr/bin/krunner"),
        cgroup: "0::/user.slice/user-1000.slice/user@1000.service/background.slice/plasma-krunner.service"
            .to_string(),
    };
    verifier.verify(&observed).unwrap();

    let mut same_uid_other_service = observed.clone();
    same_uid_other_service.cgroup =
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/other.service".to_string();
    assert_eq!(
        verifier.verify(&same_uid_other_service).unwrap_err(),
        UserActionBoundaryError::RequesterNotTrusted
    );
}

#[test]
fn requester_verifier_is_injectable_and_production_can_remain_unconfigured() {
    let verifier = KRunnerRequesterVerifier::unconfigured();
    assert!(verifier.verify(&trusted_peer()).is_err());
}

#[test]
fn production_task3a_boundary_cannot_launch_before_task3b_configuration() {
    let mut boundary = UserActionBoundary::production_unavailable();
    let issued_at_boottime_ms = SystemBootClock.now_boottime_ms().unwrap();

    let error = boundary
        .authorize_and_execute(
            UserActionRequest {
                request_id: "krunner-production-denied-0001".to_string(),
                action: USER_ACTION_APPLICATION_LAUNCH.to_string(),
                application_id: "org.kde.dolphin".to_string(),
                window_id: None,
                original_user_turn: "open Dolphin".to_string(),
                issued_at_boottime_ms,
            },
            trusted_peer(),
        )
        .unwrap_err();

    assert_eq!(error, UserActionBoundaryError::RequesterPolicyUnconfigured);
}

#[test]
fn asserted_application_id_must_equal_current_native_resolution() {
    let clock = Arc::new(FakeBootClock::new(200_000));
    let adapter = Arc::new(RecordingAdapter::new("org.kde.kate", true));
    let mut boundary = UserActionBoundary::new(
        clock.clone(),
        Arc::new(AllowPinnedRequester),
        adapter.clone(),
    );

    clock.set_ms(200_100);
    assert_eq!(
        boundary
            .authorize_and_execute(request(200_050), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::ApplicationIdMismatch
    );
    assert!(adapter.launches.lock().unwrap().is_empty());
}

#[test]
fn current_native_eligibility_is_required() {
    let clock = Arc::new(FakeBootClock::new(300_000));
    let adapter = Arc::new(RecordingAdapter::new("org.kde.dolphin", false));
    let mut boundary = UserActionBoundary::new(
        clock.clone(),
        Arc::new(AllowPinnedRequester),
        adapter.clone(),
    );

    clock.set_ms(300_100);
    assert_eq!(
        boundary
            .authorize_and_execute(request(300_050), trusted_peer())
            .unwrap_err(),
        UserActionBoundaryError::ApplicationIneligible
    );
    assert!(adapter.launches.lock().unwrap().is_empty());
}

#[test]
fn successful_task3b_launch_publishes_bounded_canonical_application_provenance_event() {
    let clock = Arc::new(FakeBootClock::new(390_000));
    let adapter = Arc::new(RecordingAdapter::new("org.kde.dolphin", true));
    let event_bus = Arc::new(EventBus::new());
    let mut boundary = UserActionBoundary::new_with_event_bus(
        clock.clone(),
        Arc::new(AllowPinnedRequester),
        adapter,
        event_bus.clone(),
    );

    clock.set_ms(390_100);
    boundary
        .authorize_and_execute(request(390_050), trusted_peer())
        .unwrap();

    assert_eq!(
        event_bus.recent_summaries(8),
        vec!["Application launched: org.kde.dolphin authority=explicit-user-request".to_string()]
    );
}

#[test]
fn successful_test_adapter_path_authorizes_exact_application_launch_without_second_prompt() {
    let (mut boundary, clock, adapter) = boundary_at(400_000);
    clock.set_ms(400_100);

    let response = boundary
        .authorize_and_execute(request(400_050), trusted_peer())
        .unwrap();

    assert_eq!(response.status, UserActionResponseStatus::Ok);
    assert_eq!(response.application_id.as_deref(), Some("org.kde.dolphin"));
    assert_eq!(adapter.resolutions.lock().unwrap().as_slice(), ["Dolphin"]);
    assert_eq!(
        adapter.launches.lock().unwrap().as_slice(),
        [(
            OperationId::ApplicationLaunch,
            "Dolphin".to_string(),
            "org.kde.dolphin".to_string()
        )]
    );
}

fn request(issued_at_boottime_ms: u64) -> UserActionRequest {
    UserActionRequest {
        request_id: "krunner-0123456789abcdef".to_string(),
        action: USER_ACTION_APPLICATION_LAUNCH.to_string(),
        application_id: "org.kde.dolphin".to_string(),
        window_id: None,
        original_user_turn: "open Dolphin".to_string(),
        issued_at_boottime_ms,
    }
}

fn trusted_peer() -> RequesterEvidence {
    RequesterEvidence {
        pid: 4242,
        uid: 1000,
        pinned: true,
        executable: PathBuf::from("/usr/bin/krunner"),
        cgroup: "0::/user.slice/user-1000.slice/app.slice/app-org.kde.krunner@abc.service"
            .to_string(),
    }
}

fn boundary_at(
    start_ms: u64,
) -> (
    UserActionBoundary,
    Arc<FakeBootClock>,
    Arc<RecordingAdapter>,
) {
    let clock = Arc::new(FakeBootClock::new(start_ms));
    let adapter = Arc::new(RecordingAdapter::new("org.kde.dolphin", true));
    let boundary = UserActionBoundary::new(
        clock.clone(),
        Arc::new(AllowPinnedRequester),
        adapter.clone(),
    );
    (boundary, clock, adapter)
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

struct RecordingAdapter {
    resolved_id: String,
    eligible: bool,
    resolutions: Mutex<Vec<String>>,
    launches: Mutex<Vec<(OperationId, String, String)>>,
}

impl RecordingAdapter {
    fn new(resolved_id: &str, eligible: bool) -> Self {
        Self {
            resolved_id: resolved_id.to_string(),
            eligible,
            resolutions: Mutex::new(Vec::new()),
            launches: Mutex::new(Vec::new()),
        }
    }
}

impl ApplicationLaunchAdapter for RecordingAdapter {
    fn resolve_current(
        &self,
        human_target: &str,
    ) -> Result<ResolvedApplication, UserActionAdapterError> {
        self.resolutions
            .lock()
            .unwrap()
            .push(human_target.to_string());
        Ok(ResolvedApplication {
            application_id: self.resolved_id.clone(),
            eligible: self.eligible,
        })
    }

    fn launch(
        &self,
        action: &crate::service::user_action::AuthorizedApplicationLaunch,
    ) -> Result<(), UserActionAdapterError> {
        self.launches.lock().unwrap().push((
            action.authority.operation,
            action.human_target.clone(),
            action.application_id.clone(),
        ));
        Ok(())
    }
}
