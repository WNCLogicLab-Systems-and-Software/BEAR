use super::events::RuntimeEvent;
use super::health::HealthStatus;
use super::project_memory::ProjectMemoryKind;
use super::statememory_protocol::{
    BearAckStatus, BearProvenanceAck, BearProvenanceDetails, MAX_BEAR_PROVENANCE_BYTES,
};
use super::statememory_provenance::{
    BearEventIdGenerator, BearProvenanceContext, BearProvenanceMapper, MAX_PROVENANCE_QUEUE_BYTES,
    MAX_PROVENANCE_QUEUE_EVENTS, ProvenancePriority, ProvenanceRetryQueue,
};

fn context(id: &str) -> BearProvenanceContext {
    BearProvenanceContext::new(id, "2026-08-19T21:40:00Z")
}

fn ack(event_id: &str, status: BearAckStatus, reason_code: Option<&str>) -> BearProvenanceAck {
    BearProvenanceAck {
        protocol: "bear-provenance-ack".to_string(),
        schema_version: 1,
        event_id: event_id.to_string(),
        status,
        reason_code: reason_code.map(str::to_string),
    }
}

#[test]
fn statememory_provenance_maps_only_curated_runtime_events_to_typed_schemas() {
    let health = BearProvenanceMapper::from_runtime_event(
        &RuntimeEvent::HealthChanged {
            name: "software-inventory".to_string(),
            old: HealthStatus::Initializing,
            new: HealthStatus::Healthy,
        },
        &context("bear-test-1"),
    )
    .expect("service health is curated provenance");
    assert_eq!(health.protocol, "bear-provenance");
    assert_eq!(health.schema_version, 1);
    assert_eq!(health.event_id, "bear-test-1");
    assert_eq!(health.origin, "bear");
    assert_eq!(health.occurred_at, "2026-08-19T21:40:00Z");
    assert_eq!(health.category, "service-health");
    assert_eq!(health.event_type, "service.health_changed");
    assert_eq!(health.subject, "software-inventory");
    assert!(matches!(
        health.details,
        BearProvenanceDetails::ServiceHealthChanged {
            service,
            previous_status,
            status,
        } if service == "software-inventory"
            && previous_status == "initializing"
            && status == "healthy"
    ));

    let profile = BearProvenanceMapper::from_runtime_event(
        &RuntimeEvent::ProfileActivatedAutomatically {
            previous_profile: "balanced".to_string(),
            profile: "development".to_string(),
            reason_codes: vec!["developer_workload".to_string()],
        },
        &context("bear-test-2"),
    )
    .expect("profile activation is curated provenance");
    assert_eq!(profile.category, "operating-profile");
    assert_eq!(profile.event_type, "profile.activated");
    assert!(matches!(
        profile.details,
        BearProvenanceDetails::ProfileActivated {
            previous_profile,
            profile,
            activation,
            reason_codes,
        } if previous_profile == "balanced"
            && profile == "development"
            && activation == "automatic"
            && reason_codes == vec!["developer_workload"]
    ));

    let budget = BearProvenanceMapper::from_runtime_event(
        &RuntimeEvent::ResourceBudgetApproved {
            overridden_resources: 2,
        },
        &context("bear-test-3"),
    )
    .expect("approved resource budget is curated provenance");
    assert_eq!(budget.category, "resource-authority");
    assert_eq!(budget.event_type, "resource.budget_approved");
    assert!(matches!(
        budget.details,
        BearProvenanceDetails::ResourceBudgetApproved {
            overridden_resources: 2
        }
    ));

    let capability = BearProvenanceMapper::from_runtime_event(
        &RuntimeEvent::CapabilityGranted {
            requester: "AI".to_string(),
            capability_id: "read-workspace".to_string(),
            grant_id: "grant-7".to_string(),
        },
        &context("bear-test-4"),
    )
    .expect("approved capability is curated provenance");
    assert_eq!(capability.category, "capability");
    assert_eq!(capability.event_type, "capability.approved");
    assert!(matches!(
        capability.details,
        BearProvenanceDetails::CapabilityApproved {
            requester,
            capability_id,
            grant_id,
        } if requester == "AI"
            && capability_id == "read-workspace"
            && grant_id == "grant-7"
    ));

    let memory = BearProvenanceMapper::from_runtime_event(
        &RuntimeEvent::ProjectMemoryApproved {
            project_id: "workbenchos".to_string(),
            memory_id: "memory-9".to_string(),
            kind: ProjectMemoryKind::NextTask,
        },
        &context("bear-test-5"),
    )
    .expect("approved project memory metadata is curated provenance");
    assert_eq!(memory.category, "project-memory");
    assert_eq!(memory.event_type, "project_memory.approved");
    assert!(matches!(
        memory.details,
        BearProvenanceDetails::ProjectMemoryApproved {
            project_id,
            memory_id,
            kind,
        } if project_id == "workbenchos"
            && memory_id == "memory-9"
            && kind == "NEXT TASK"
    ));
}

#[test]
fn statememory_provenance_never_exports_sensitive_or_unapproved_generic_events() {
    let excluded = vec![
        RuntimeEvent::AIRequestSubmitted {
            request_id: "request-1".to_string(),
            prompt: "secret prompt material".to_string(),
        },
        RuntimeEvent::AIResponseReceived {
            request_id: "request-1".to_string(),
            model: "local-model".to_string(),
            content: "private response material".to_string(),
        },
        RuntimeEvent::AIRequestFailed {
            request_id: "request-1".to_string(),
            error: "provider stderr: private diagnostic".to_string(),
        },
        RuntimeEvent::TaskFailed {
            task_id: "task-1".to_string(),
            name: "build".to_string(),
            error: "unrestricted task error output".to_string(),
        },
        RuntimeEvent::ConfigurationChanged {
            key: "arbitrary.key".to_string(),
            value: "arbitrary payload".to_string(),
        },
        RuntimeEvent::CapabilityDenied {
            requester: "AI".to_string(),
            capability_id: "network".to_string(),
            reason: "unrestricted denial prose".to_string(),
        },
        RuntimeEvent::StateMemoryObserved {
            event_id: "sm-99".to_string(),
            revision: 99,
            category: "git".to_string(),
            event_type: "branch.changed".to_string(),
            subject: "WorkbenchOS".to_string(),
        },
    ];

    for (index, event) in excluded.iter().enumerate() {
        assert!(
            BearProvenanceMapper::from_runtime_event(
                event,
                &context(&format!("bear-excluded-{index}"))
            )
            .is_none(),
            "unapproved event must not have a generic provenance fallback: {event:?}"
        );
    }
}

#[test]
fn statememory_provenance_maps_authority_and_memory_metadata_without_content() {
    let cases = [
        (
            RuntimeEvent::ResourceBudgetProposalCreated {
                hardware_changed: true,
            },
            "resource.budget_proposed",
        ),
        (
            RuntimeEvent::ResourceBudgetRejected {
                reason_code: "operator_rejected".to_string(),
            },
            "resource.budget_rejected",
        ),
        (
            RuntimeEvent::ProfileAutonomyChanged {
                mode: "recommend".to_string(),
            },
            "profile.autonomy_changed",
        ),
        (
            RuntimeEvent::ProjectIdentityApproved {
                project_id: "workbenchos".to_string(),
            },
            "project.identity_approved",
        ),
        (
            RuntimeEvent::ProjectMemoryForgotten {
                project_id: "workbenchos".to_string(),
                memory_id: "memory-3".to_string(),
            },
            "project_memory.forgotten",
        ),
    ];

    for (index, (event, expected_type)) in cases.iter().enumerate() {
        let mapped = BearProvenanceMapper::from_runtime_event(
            event,
            &context(&format!("bear-metadata-{index}")),
        )
        .expect("curated metadata event must map");
        assert_eq!(mapped.event_type, *expected_type);
    }
}

#[test]
fn statememory_provenance_retry_queue_caps_count_and_drops_oldest_routine_first() {
    let mut queue = ProvenanceRetryQueue::new();
    queue
        .push(
            "lifecycle-1",
            b"lifecycle".to_vec(),
            ProvenancePriority::Lifecycle,
        )
        .expect("lifecycle event fits");

    for index in 0..MAX_PROVENANCE_QUEUE_EVENTS {
        queue
            .push(
                format!("routine-{index}"),
                format!("routine-payload-{index}").into_bytes(),
                ProvenancePriority::Routine,
            )
            .expect("routine event fits individually");
    }

    assert_eq!(queue.len(), MAX_PROVENANCE_QUEUE_EVENTS);
    assert!(queue.contains_event_id("lifecycle-1"));
    assert!(!queue.contains_event_id("routine-0"));
    assert!(queue.contains_event_id(&format!("routine-{}", MAX_PROVENANCE_QUEUE_EVENTS - 1)));
    assert_eq!(queue.dropped_low_priority_count(), 1);
}

#[test]
fn statememory_provenance_retry_queue_caps_total_bytes_without_dropping_authority_first() {
    let mut queue = ProvenanceRetryQueue::new();
    queue
        .push(
            "authority-1",
            vec![b'a'; 128],
            ProvenancePriority::Authority,
        )
        .expect("authority event fits");

    for index in 0..17 {
        queue
            .push(
                format!("large-routine-{index}"),
                vec![b'x'; MAX_BEAR_PROVENANCE_BYTES],
                ProvenancePriority::Routine,
            )
            .expect("single provenance frame is within protocol bound");
    }

    assert!(queue.total_bytes() <= MAX_PROVENANCE_QUEUE_BYTES);
    assert!(queue.contains_event_id("authority-1"));
    assert!(!queue.contains_event_id("large-routine-0"));
    assert!(queue.dropped_low_priority_count() >= 1);
}

#[test]
fn statememory_provenance_event_ids_are_boot_stable_and_monotonic() {
    let mut first = BearEventIdGenerator::new(4242, 1_787_167_200);
    let mut same_boot = BearEventIdGenerator::new(4242, 1_787_167_200);
    let mut next_boot = BearEventIdGenerator::new(4242, 1_787_167_201);

    let first_id = first.next_id();
    let second_id = first.next_id();

    assert_eq!(first_id, same_boot.next_id());
    assert_ne!(first_id, second_id);
    assert_ne!(first_id, next_boot.next_id());
    assert!(first_id.starts_with("bear-"));
}

#[test]
fn statememory_provenance_retry_queue_preserves_exact_serialized_bytes_for_retry() {
    let mut queue = ProvenanceRetryQueue::new();
    let serialized = br#"{"protocol":"bear-provenance","event_id":"stable-1"}\n"#.to_vec();

    queue
        .push(
            "stable-1",
            serialized.clone(),
            ProvenancePriority::Authority,
        )
        .expect("serialized event fits");

    assert_eq!(queue.front_serialized(), Some(serialized.as_slice()));
    assert_eq!(queue.front_serialized(), Some(serialized.as_slice()));
}

#[test]
fn statememory_provenance_ack_persisted_and_duplicate_resolve_the_front_event() {
    let mut queue = ProvenanceRetryQueue::new();
    queue
        .push("event-1", b"one".to_vec(), ProvenancePriority::Authority)
        .expect("first event fits");
    queue
        .push("event-2", b"two".to_vec(), ProvenancePriority::Lifecycle)
        .expect("second event fits");

    queue
        .apply_ack(&ack("event-1", BearAckStatus::Persisted, None))
        .expect("persisted ACK resolves the front event");
    assert!(!queue.contains_event_id("event-1"));
    assert!(queue.contains_event_id("event-2"));

    queue
        .apply_ack(&ack("event-2", BearAckStatus::Duplicate, None))
        .expect("duplicate ACK also resolves the retry");
    assert!(queue.is_empty());
}

#[test]
fn statememory_provenance_ack_rejected_stops_retry_and_records_bounded_rejection() {
    let mut queue = ProvenanceRetryQueue::new();
    queue
        .push(
            "event-rejected",
            b"rejected".to_vec(),
            ProvenancePriority::Authority,
        )
        .expect("event fits");

    queue
        .apply_ack(&ack(
            "event-rejected",
            BearAckStatus::Rejected,
            Some("invalid_detail_value"),
        ))
        .expect("rejection is a resolved delivery outcome");

    assert!(queue.is_empty());
    assert_eq!(queue.rejected_count(), 1);
    assert_eq!(queue.last_rejection_reason(), Some("invalid_detail_value"));
}

#[test]
fn statememory_provenance_ack_for_wrong_event_never_advances_the_queue() {
    let mut queue = ProvenanceRetryQueue::new();
    let serialized = b"must-retry-identically".to_vec();
    queue
        .push(
            "expected-event",
            serialized.clone(),
            ProvenancePriority::Authority,
        )
        .expect("event fits");

    assert!(
        queue
            .apply_ack(&ack("different-event", BearAckStatus::Persisted, None))
            .is_err()
    );
    assert!(queue.contains_event_id("expected-event"));
    assert_eq!(queue.front_serialized(), Some(serialized.as_slice()));
    assert_eq!(queue.rejected_count(), 0);
}
