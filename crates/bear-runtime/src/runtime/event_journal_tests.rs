#[cfg(test)]
mod tests {
    use crate::runtime::event_journal::RuntimeEventJournal;
    use crate::runtime::events::{EventListener, RuntimeEvent};
    use crate::runtime::project_memory::ProjectMemoryKind;
    use crate::runtime::state::RecoveryMode;

    #[test]
    fn rejection_summary_contains_only_canonical_action_and_stable_reason() {
        let journal = RuntimeEventJournal::new();
        journal.on_event(&RuntimeEvent::UserActionRejected {
            action: "application.launch".to_string(),
            reason_code: "application_id_mismatch".to_string(),
        });
        journal.on_event(&RuntimeEvent::UserActionRejected {
            action: "run /private/program --secret ENV=PRIVATE".to_string(),
            reason_code: "invalid_user_intent".to_string(),
        });
        journal.on_event(&RuntimeEvent::UserActionRejected {
            action: "window.focus".to_string(),
            reason_code: "PRIVATE_REASON".to_string(),
        });
        assert_eq!(
            journal.summaries(8),
            vec![
                "User action rejected: application.launch reason=application_id_mismatch",
                "User action rejected: unsupported reason=invalid_user_intent",
            ]
        );
    }

    #[test]
    fn journal_excludes_routine_ai_traffic_and_prioritizes_failures() {
        let journal = RuntimeEventJournal::new();
        journal.on_event(&RuntimeEvent::ServiceStarted {
            name: "AISystemService".to_string(),
        });
        journal.on_event(&RuntimeEvent::AIRequestSubmitted {
            request_id: "1".to_string(),
            prompt: "hello".to_string(),
        });
        journal.on_event(&RuntimeEvent::AIResponseReceived {
            request_id: "1".to_string(),
            model: "qwen".to_string(),
            content: "ok".to_string(),
        });
        journal.on_event(&RuntimeEvent::TaskFailed {
            task_id: "t1".to_string(),
            name: "build".to_string(),
            error: "boom".to_string(),
        });

        let summaries = journal.summaries(6);

        assert_eq!(summaries[0], "Task failed: build (boom)");
        assert_eq!(summaries[1], "Service started: AISystemService");
        assert_eq!(summaries.len(), 2);
    }

    #[test]
    fn cryptographic_events_render_safe_ids_and_reason_codes_without_secret_material() {
        let journal = RuntimeEventJournal::new();
        journal.on_event(&RuntimeEvent::SigningKeyRotated {
            trust_domain_id: "td-safe".to_string(),
            previous_key_id: "key-old".to_string(),
            current_key_id: "key-new".to_string(),
        });
        journal.on_event(&RuntimeEvent::CredentialVerificationRejected {
            credential_uid: Some("credential-safe".to_string()),
            requester_uid: "requester-safe".to_string(),
            reason_code: "signature_invalid".to_string(),
        });
        let text = journal.summaries(10).join("\n");
        assert!(text.contains("key-new"));
        assert!(text.contains("signature_invalid"));
        assert!(!text.contains("signature_bytes"));
        assert!(!text.contains("private"));
        assert!(!text.contains("resource"));
        assert!(!text.contains("effect"));
    }

    #[test]
    fn journal_keeps_failure_order_within_the_same_priority() {
        let journal = RuntimeEventJournal::new();
        journal.on_event(&RuntimeEvent::ServiceFailed {
            name: "Storage".to_string(),
            error: "disk".to_string(),
        });
        journal.on_event(&RuntimeEvent::AIRequestFailed {
            request_id: "req-2".to_string(),
            error: "timeout".to_string(),
        });
        journal.on_event(&RuntimeEvent::RecoveryStarted {
            mode: RecoveryMode::Recovering,
            reason: "unclean shutdown".to_string(),
        });

        assert_eq!(
            journal.summaries(6),
            vec![
                "Service failed: Storage (disk)".to_string(),
                "AI request failed: req-2 (timeout)".to_string(),
                "Recovery started: RECOVERING (unclean shutdown)".to_string(),
            ]
        );
    }

    #[test]
    fn journal_is_bounded_to_the_latest_sixty_four_entries() {
        let journal = RuntimeEventJournal::new();
        for index in 0..70 {
            journal.on_event(&RuntimeEvent::ConfigurationChanged {
                key: format!("k{index}"),
                value: format!("v{index}"),
            });
        }

        let summaries = journal.summaries(100);

        assert_eq!(summaries.len(), 64);
        assert_eq!(summaries[0], "Configuration changed: k6=v6");
        assert_eq!(summaries[63], "Configuration changed: k69=v69");
    }

    #[test]
    fn summary_limit_is_respected() {
        let journal = RuntimeEventJournal::new();
        for index in 0..10 {
            journal.on_event(&RuntimeEvent::TaskCompleted {
                task_id: format!("t{index}"),
                name: format!("task-{index}"),
            });
        }

        assert_eq!(journal.summaries(6).len(), 6);
        assert!(journal.summaries(0).is_empty());
    }

    #[test]
    fn project_memory_events_include_metadata_but_never_content_or_paths() {
        let journal = RuntimeEventJournal::new();
        let secret_sentence = "Project memory uses central JSON storage keyed by repository root.";
        let root_path = "/home/bear/Projects/WorkbenchOS";

        journal.on_event(&RuntimeEvent::ProjectIdentityApproved {
            project_id: "project-000001".to_string(),
        });
        journal.on_event(&RuntimeEvent::ProjectMemorySuggested {
            project_id: "project-000001".to_string(),
            kind: ProjectMemoryKind::ArchitectureDecision,
        });
        journal.on_event(&RuntimeEvent::ProjectMemoryApproved {
            project_id: "project-000001".to_string(),
            memory_id: "memory-000001".to_string(),
            kind: ProjectMemoryKind::ArchitectureDecision,
        });
        journal.on_event(&RuntimeEvent::ProjectMemoryRejected {
            project_id: "project-000001".to_string(),
            kind: ProjectMemoryKind::Blocker,
        });
        journal.on_event(&RuntimeEvent::ProjectMemorySuperseded {
            project_id: "project-000001".to_string(),
            previous_memory_id: "memory-000001".to_string(),
            memory_id: "memory-000002".to_string(),
        });
        journal.on_event(&RuntimeEvent::ProjectMemoryForgotten {
            project_id: "project-000001".to_string(),
            memory_id: "memory-000002".to_string(),
        });

        let summaries = journal.summaries(16);
        let joined = summaries.join("\n");

        assert_eq!(summaries.len(), 6);
        assert!(joined.contains("project-000001"));
        assert!(joined.contains("memory-000001"));
        assert!(joined.contains("memory-000002"));
        assert!(joined.contains("ARCHITECTURE"));
        assert!(joined.contains("BLOCKER"));
        assert!(!joined.contains(secret_sentence));
        assert!(!joined.contains(root_path));
    }

    #[test]
    fn successful_consumer_launches_have_bounded_path_free_journal_summaries() {
        let journal = RuntimeEventJournal::new();
        journal.on_event(&RuntimeEvent::ApplicationLaunchSucceeded {
            application: "steam".to_string(),
            authority: "explicit-user-request".to_string(),
        });
        journal.on_event(&RuntimeEvent::GameLaunchSucceeded {
            game: "The Elder Scrolls V: Skyrim Special Edition".to_string(),
            source: "steam".to_string(),
            app_id: 489830,
            authority: "explicit-user-request".to_string(),
        });
        journal.on_event(&RuntimeEvent::WindowFocusSucceeded {
            application: "org.kde.konsole".to_string(),
            window_id: "12345678-1234-1234-1234-123456789abc".to_string(),
            authority: "explicit-user-request".to_string(),
        });

        let joined = journal.summaries(8).join("\n");
        assert!(joined.contains("Application launched: steam"));
        assert!(joined.contains("Game launched: The Elder Scrolls V: Skyrim Special Edition"));
        assert!(joined.contains("Window focused: org.kde.konsole"));
        assert!(joined.contains("12345678-1234-1234-1234-123456789abc"));
        assert!(joined.contains("explicit-user-request"));
        assert!(!joined.contains("489830"));
        assert!(!joined.contains("/home/"));
        assert!(!joined.contains("-applaunch"));
    }

    #[test]
    fn containment_lifecycle_journal_summary_is_profiled_and_payload_free() {
        let journal = RuntimeEventJournal::new();
        journal.on_event(&RuntimeEvent::CapsuleReady {
            capsule_uid: "capsule-1".to_string(),
            process_binding_uid: "binding-1".to_string(),
            requester_uid: "requester-1".to_string(),
            profile_id: "bear.worker.strict-offline.v1".to_string(),
            profile_version: 1,
        });
        journal.on_event(&RuntimeEvent::CapsuleTerminated {
            capsule_uid: "capsule-1".to_string(),
            reason_code: "runtime_shutdown".to_string(),
        });

        let joined = journal.summaries(8).join("\n");
        assert!(joined.contains("capsule-1"));
        assert!(joined.contains("binding-1"));
        assert!(joined.contains("bear.worker.strict-offline.v1"));
        assert!(joined.contains("profile=1"));
        assert!(joined.contains("runtime_shutdown"));
        assert!(!joined.contains("/home/test-user/"));
        assert!(!joined.contains("--token"));
        assert!(!joined.contains("SSH_AUTH_SOCK"));
    }

    #[test]
    fn authority_lifecycle_events_are_typed_complete_and_privacy_safe() {
        let journal = RuntimeEventJournal::new();
        let requester = "bear-requester-41";
        let instance = "bear-instance-7-2";
        let delegation = "delegation-9";
        let authority = "authority-9";

        for event in [
            RuntimeEvent::RequesterRegistered {
                requester_uid: requester.to_string(),
                requester_instance_uid: instance.to_string(),
                requester_kind: "service".to_string(),
                parent_requester_uid: None,
            },
            RuntimeEvent::RequesterRegistrationRejected {
                requester_kind: "worker".to_string(),
                parent_requester_uid: Some(requester.to_string()),
                reason_code: "authority_lockdown".to_string(),
            },
            RuntimeEvent::RequesterPolicyRegistered {
                requester_uid: requester.to_string(),
                policy_version: 3,
            },
            RuntimeEvent::RequesterPolicyRejected {
                requester_uid: requester.to_string(),
                policy_version: 2,
                reason_code: "non_monotonic_policy_version".to_string(),
            },
            RuntimeEvent::CapabilityAuthorizationAllowed {
                requester_uid: requester.to_string(),
                capability_id: "workspace.read".to_string(),
                operation_id: "project_show".to_string(),
            },
            RuntimeEvent::CapabilityAuthorizationRequiresApproval {
                approval_uid: "approval-9".to_string(),
                requester_uid: requester.to_string(),
                capability_id: "workspace.write".to_string(),
                operation_id: "project_set".to_string(),
                policy_version: 3,
            },
            RuntimeEvent::CapabilityAuthorizationDenied {
                requester_uid: requester.to_string(),
                capability_id: "workspace.write".to_string(),
                operation_id: "project_set".to_string(),
                reason_code: "risk_exceeds_policy".to_string(),
            },
            RuntimeEvent::CapabilityApprovalAccepted {
                approval_uid: "approval-9".to_string(),
                requester_uid: requester.to_string(),
                capability_id: "workspace.write".to_string(),
                delegation_uid: delegation.to_string(),
            },
            RuntimeEvent::CapabilityApprovalRejected {
                approval_uid: "approval-9".to_string(),
                requester_uid: requester.to_string(),
                capability_id: "workspace.write".to_string(),
                reason_code: "approval_not_pending".to_string(),
            },
            RuntimeEvent::CapabilityDelegationIssued {
                delegation_uid: delegation.to_string(),
                authority_uid: authority.to_string(),
                requester_uid: requester.to_string(),
                parent_delegation_uid: None,
                capability_id: "workspace.write".to_string(),
                operation_id: "project_set".to_string(),
                policy_version: 3,
            },
            RuntimeEvent::CapabilityDelegationConsumed {
                delegation_uid: delegation.to_string(),
                requester_uid: requester.to_string(),
                remaining_uses: 0,
            },
            RuntimeEvent::CapabilityDelegationRevoked {
                delegation_uid: delegation.to_string(),
                requester_uid: requester.to_string(),
                reason_code: "explicit_revocation".to_string(),
            },
            RuntimeEvent::CapabilityDelegationExpired {
                delegation_uid: delegation.to_string(),
                requester_uid: requester.to_string(),
            },
            RuntimeEvent::CapabilityDelegationExhausted {
                delegation_uid: delegation.to_string(),
                requester_uid: requester.to_string(),
            },
            RuntimeEvent::RequesterQuarantined {
                requester_uid: requester.to_string(),
            },
            RuntimeEvent::AuthorityLockdownEntered,
        ] {
            journal.on_event(&event);
        }

        let joined = journal.summaries(32).join("\n");
        for expected in [
            requester,
            instance,
            delegation,
            authority,
            "approval-9",
            "authority_lockdown",
            "non_monotonic_policy_version",
            "risk_exceeds_policy",
            "approval_not_pending",
            "explicit_revocation",
        ] {
            assert!(joined.contains(expected), "missing {expected} in {joined}");
        }
        for secret in [
            "friendly display name",
            "/home/test-user/Projects/secret.txt",
            "top-secret-effect-payload",
        ] {
            assert!(!joined.contains(secret));
        }
        assert_eq!(journal.summaries(32).len(), 16);
    }
}
