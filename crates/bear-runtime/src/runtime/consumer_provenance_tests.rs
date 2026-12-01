#[cfg(test)]
mod tests {
    use serde_json::Value;

    use crate::runtime::events::RuntimeEvent;
    use crate::runtime::statememory_protocol::BearProvenanceDetails;
    use crate::runtime::statememory_provenance::{BearProvenanceContext, BearProvenanceMapper};
    use crate::runtime::statememory_provenance_sender::serialize_bear_provenance;

    const APPLICATION_FIXTURE: &[u8] = include_bytes!(
        "../../../../tests/fixtures/statememory-bear-v1/bear-provenance-application-launch-valid.ndjson"
    );
    const GAME_FIXTURE: &[u8] = include_bytes!(
        "../../../../tests/fixtures/statememory-bear-v1/bear-provenance-game-launch-valid.ndjson"
    );
    const WINDOW_FOCUS_FIXTURE: &[u8] = include_bytes!(
        "../../../../tests/fixtures/statememory-bear-v1/bear-provenance-window-focus-valid.ndjson"
    );

    #[test]
    fn rejection_serialization_matches_the_statememory_persistence_fixture() {
        let mapped = BearProvenanceMapper::from_runtime_event(
            &RuntimeEvent::UserActionRejected {
                action: "application.launch".to_string(),
                reason_code: "application_id_mismatch".to_string(),
            },
            &BearProvenanceContext::new(
                "bear-fixture-user-action-rejected-1",
                "2026-10-06T12:00:00Z",
            ),
        )
        .unwrap();
        assert_fixture_equivalent(
            &mapped,
            include_bytes!(
                "../../../../tests/fixtures/statememory-bear-v1/bear-provenance-user-action-rejected-valid.ndjson"
            ),
        );
    }

    #[test]
    fn user_action_rejection_maps_to_bounded_typed_serialization_and_round_trips() {
        for action in ["application.launch", "window.focus", "unsupported"] {
            let event = RuntimeEvent::UserActionRejected {
                action: action.to_string(),
                reason_code: "application_id_mismatch".to_string(),
            };
            let mapped = BearProvenanceMapper::from_runtime_event(
                &event,
                &BearProvenanceContext::new("bear-rejection-1", "2026-10-06T12:00:00Z"),
            )
            .unwrap();
            assert_eq!(mapped.category, "user-action");
            assert_eq!(mapped.event_type, "user_action.rejected");
            assert_eq!(mapped.subject, action);
            assert_eq!(
                mapped.details,
                BearProvenanceDetails::UserActionRejected {
                    action: action.to_string(),
                    outcome: "rejected".to_string(),
                    reason_code: "application_id_mismatch".to_string()
                }
            );
            let bytes = serialize_bear_provenance(&mapped).unwrap();
            assert_eq!(bytes, serialize_bear_provenance(&mapped).unwrap());
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap(),
                serde_json::json!({
                    "protocol": "bear-provenance", "schema_version": 1, "origin": "bear",
                    "event_id": "bear-rejection-1", "occurred_at": "2026-10-06T12:00:00Z",
                    "category": "user-action", "event_type": "user_action.rejected", "subject": action,
                    "details": {"action": action, "outcome": "rejected", "reason_code": "application_id_mismatch"}
                })
            );
            let mut frame = bytes;
            frame.push(b'\n');
            assert_eq!(
                crate::runtime::statememory_protocol::parse_bear_provenance(&frame).unwrap(),
                mapped
            );
        }
    }

    #[test]
    fn rejection_mapper_bounds_unknown_actions_and_drops_unknown_reason_codes() {
        let context = BearProvenanceContext::new("bear-rejection-1", "2026-10-06T12:00:00Z");
        let mapped = BearProvenanceMapper::from_runtime_event(
            &RuntimeEvent::UserActionRejected {
                action: "run /private/program --arg SECRET=value".to_string(),
                reason_code: "invalid_user_intent".to_string(),
            },
            &context,
        )
        .unwrap();
        assert_eq!(mapped.subject, "unsupported");
        assert_eq!(
            mapped.details,
            BearProvenanceDetails::UserActionRejected {
                action: "unsupported".to_string(),
                outcome: "rejected".to_string(),
                reason_code: "invalid_user_intent".to_string()
            }
        );
        for reason in [
            "",
            "arbitrary_reason",
            "invalid_user_intent\nPRIVATE",
            "/private/program",
            "application_launch_failed",
        ] {
            assert!(
                BearProvenanceMapper::from_runtime_event(
                    &RuntimeEvent::UserActionRejected {
                        action: "application.launch".to_string(),
                        reason_code: reason.to_string()
                    },
                    &context
                )
                .is_none()
            );
        }
    }

    #[test]
    fn rejection_serializer_and_parser_reject_unbounded_detail_and_subject_values() {
        let mut event = BearProvenanceMapper::from_runtime_event(
            &RuntimeEvent::UserActionRejected {
                action: "application.launch".to_string(),
                reason_code: "invalid_user_intent".to_string(),
            },
            &BearProvenanceContext::new("bear-rejection-1", "2026-10-06T12:00:00Z"),
        )
        .unwrap();
        let valid: Value =
            serde_json::from_slice(&serialize_bear_provenance(&event).unwrap()).unwrap();
        for (action, outcome, reason) in [
            ("/private/program", "rejected", "invalid_user_intent"),
            (
                "application.launch",
                "ARBITRARY_OUTCOME",
                "invalid_user_intent",
            ),
            ("application.launch", "rejected", "ARBITRARY_REASON"),
            (
                "application.launch",
                "rejected",
                "application_launch_failed",
            ),
        ] {
            event.details = BearProvenanceDetails::UserActionRejected {
                action: action.to_string(),
                outcome: outcome.to_string(),
                reason_code: reason.to_string(),
            };
            assert!(serialize_bear_provenance(&event).is_err());
            let mut raw = valid.clone();
            raw["details"] =
                serde_json::json!({"action": action, "outcome": outcome, "reason_code": reason});
            assert!(
                crate::runtime::statememory_protocol::parse_bear_provenance(
                    &serde_json::to_vec(&raw).unwrap()
                )
                .is_err()
            );
        }
        event.details = BearProvenanceDetails::UserActionRejected {
            action: "application.launch".to_string(),
            outcome: "rejected".to_string(),
            reason_code: "invalid_user_intent".to_string(),
        };
        event.subject = "PRIVATE_SUBJECT".to_string();
        assert!(serialize_bear_provenance(&event).is_err());
        for key in [
            "subject",
            "original_user_turn",
            "path",
            "executable",
            "command",
            "environment",
            "argv",
            "arbitrary",
        ] {
            let mut raw = valid.clone();
            if key == "subject" {
                raw[key] = serde_json::json!("PRIVATE_SUBJECT");
            } else {
                raw["details"][key] = serde_json::json!("PRIVATE_PAYLOAD");
            }
            assert!(
                crate::runtime::statememory_protocol::parse_bear_provenance(
                    &serde_json::to_vec(&raw).unwrap()
                )
                .is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn successful_application_launch_maps_to_typed_existing_provenance_protocol() {
        let event = RuntimeEvent::ApplicationLaunchSucceeded {
            application: "steam".to_string(),
            authority: "explicit-user-request".to_string(),
        };
        let mapped = BearProvenanceMapper::from_runtime_event(
            &event,
            &BearProvenanceContext::new(
                "bear-fixture-application-launch-1",
                "2026-08-21T04:00:00Z",
            ),
        )
        .expect("successful application launch is curated provenance");

        assert_eq!(mapped.category, "user-action");
        assert_eq!(mapped.event_type, "application.launch");
        assert_eq!(mapped.subject, "steam");
        assert!(matches!(
            &mapped.details,
            BearProvenanceDetails::ApplicationLaunched {
                application,
                outcome,
                authority,
            } if application == "steam"
                && outcome == "succeeded"
                && authority == "explicit-user-request"
        ));

        assert_fixture_equivalent(&mapped, APPLICATION_FIXTURE);
    }

    #[test]
    fn successful_game_launch_maps_authoritative_app_id_without_execution_material() {
        let event = RuntimeEvent::GameLaunchSucceeded {
            game: "The Elder Scrolls V: Skyrim Special Edition".to_string(),
            source: "steam".to_string(),
            app_id: 489830,
            authority: "explicit-user-request".to_string(),
        };
        let mapped = BearProvenanceMapper::from_runtime_event(
            &event,
            &BearProvenanceContext::new("bear-fixture-game-launch-1", "2026-08-21T04:00:01Z"),
        )
        .expect("successful game launch is curated provenance");

        assert_eq!(mapped.category, "user-action");
        assert_eq!(mapped.event_type, "game.launch");
        assert_eq!(
            mapped.subject,
            "The Elder Scrolls V: Skyrim Special Edition"
        );
        assert!(matches!(
            &mapped.details,
            BearProvenanceDetails::GameLaunched {
                game,
                source,
                app_id: 489830,
                outcome,
                authority,
            } if game == "The Elder Scrolls V: Skyrim Special Edition"
                && source == "steam"
                && outcome == "succeeded"
                && authority == "explicit-user-request"
        ));

        let serialized = serialize_bear_provenance(&mapped).unwrap();
        let text = String::from_utf8(serialized.clone()).unwrap();
        let value: Value = serde_json::from_slice(&serialized).unwrap();
        assert_eq!(value["details"]["app_id"], 489830);
        assert!(value["details"].get("appid").is_none());
        assert!(!text.contains("/home/"));
        assert!(!text.contains("/mnt/"));
        assert!(!text.contains("-applaunch"));
        assert!(!text.contains("steam://"));
        assert!(!text.contains("executable"));
        assert!(!text.contains("command"));
        assert!(!text.contains("environment"));
        assert_fixture_equivalent(&mapped, GAME_FIXTURE);
    }

    #[test]
    fn successful_window_focus_maps_to_exact_canonical_statememory_contract() {
        let event = RuntimeEvent::WindowFocusSucceeded {
            application: "org.kde.konsole".to_string(),
            window_id: "12345678-1234-1234-1234-123456789abc".to_string(),
            authority: "explicit-user-request".to_string(),
        };
        let mapped = BearProvenanceMapper::from_runtime_event(
            &event,
            &BearProvenanceContext::new("bear-window-focus-fixture-1", "2026-09-24T23:00:00Z"),
        )
        .expect("successful window focus is curated provenance");

        assert_eq!(mapped.category, "user-action");
        assert_eq!(mapped.event_type, "window.focus");
        assert_eq!(mapped.subject, "org.kde.konsole");
        assert!(matches!(
            &mapped.details,
            BearProvenanceDetails::WindowFocused {
                application,
                window_id,
                outcome,
                authority,
            } if application == "org.kde.konsole"
                && window_id == "12345678-1234-1234-1234-123456789abc"
                && outcome == "succeeded"
                && authority == "explicit-user-request"
        ));

        let serialized = serialize_bear_provenance(&mapped).unwrap();
        let value: Value = serde_json::from_slice(&serialized).unwrap();
        let details = value["details"].as_object().unwrap();
        assert_eq!(details.len(), 4);
        assert_eq!(details["application"], "org.kde.konsole");
        assert_eq!(details["window_id"], "12345678-1234-1234-1234-123456789abc");
        assert_eq!(details["outcome"], "succeeded");
        assert_eq!(details["authority"], "explicit-user-request");
        assert_fixture_equivalent(&mapped, WINDOW_FOCUS_FIXTURE);
    }

    fn assert_fixture_equivalent(
        event: &crate::runtime::statememory_protocol::BearProvenanceEvent,
        fixture: &[u8],
    ) {
        let serialized = serialize_bear_provenance(event).unwrap();
        let actual: Value = serde_json::from_slice(&serialized).unwrap();
        let expected: Value = serde_json::from_slice(fixture).unwrap();
        assert_eq!(actual, expected);
    }
}
