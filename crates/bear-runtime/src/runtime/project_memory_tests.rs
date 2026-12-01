#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::runtime::project_memory::{
        MAX_ACTIVE_MEMORIES, MAX_ARCHIVED_MEMORIES, MAX_CONTEXT_MEMORIES, MAX_CONTEXT_MEMORY_CHARS,
        MemorySource, ProjectIdentity, ProjectMemory, ProjectMemoryCandidate, ProjectMemoryChange,
        ProjectMemoryEntry, ProjectMemoryIndex, ProjectMemoryKind, ProjectMemoryMutation,
        ProjectMemoryProposal, looks_like_secret, parse_memory_kind, validate_memory_content,
    };

    fn identity() -> ProjectIdentity {
        ProjectIdentity {
            id: "project-000001".to_string(),
            name: "WorkbenchOS".to_string(),
            root_path: "/home/bear/Projects/WorkbenchOS".to_string(),
            approved_at: 10,
        }
    }

    fn empty_memory() -> ProjectMemory {
        ProjectMemory {
            schema_version: 1,
            project: identity(),
            next_memory_sequence: 1,
            active: vec![],
            archived: vec![],
        }
    }

    fn entry(
        id: &str,
        kind: ProjectMemoryKind,
        content: &str,
        created_at: u64,
    ) -> ProjectMemoryEntry {
        ProjectMemoryEntry {
            id: id.to_string(),
            kind,
            content: content.to_string(),
            created_at,
            source: MemorySource::ExplicitUserCommand,
            supersedes: None,
        }
    }

    fn candidate(mutation: ProjectMemoryMutation) -> ProjectMemoryCandidate {
        ProjectMemoryCandidate {
            project_id: "project-000001".to_string(),
            mutation,
            source: MemorySource::ExplicitUserCommand,
        }
    }

    fn remember(kind: ProjectMemoryKind, content: &str) -> ProjectMemoryCandidate {
        candidate(ProjectMemoryMutation::Remember {
            kind,
            content: content.to_string(),
        })
    }

    #[test]
    fn validates_trimmed_single_line_memory() {
        assert_eq!(
            validate_memory_content("  Use central JSON storage  ").unwrap(),
            "Use central JSON storage"
        );
        assert!(validate_memory_content("").is_err());
        assert!(validate_memory_content("one\ntwo").is_err());
        assert!(validate_memory_content("bad\u{0007}value").is_err());
        assert!(validate_memory_content(&"x".repeat(401)).is_err());
    }

    #[test]
    fn rejects_secret_like_memory() {
        for value in [
            "password=hunter2",
            "Authorization: Bearer abc123",
            "api_key=abc123",
            "access_token: abc123",
            "sk-proj-example",
            "ghp_exampletoken",
            "-----BEGIN PRIVATE KEY-----",
        ] {
            assert!(looks_like_secret(value), "missed {value}");
        }

        for value in [
            "Use central JSON storage",
            "Token budgeting is limited to 2400 characters",
            "The authentication subsystem remains out of scope",
        ] {
            assert!(!looks_like_secret(value), "false positive for {value}");
        }
    }

    #[test]
    fn remember_creates_bound_entry_and_rejects_duplicate_content() {
        let memory = empty_memory();
        let proposal = remember(
            ProjectMemoryKind::ArchitectureDecision,
            "  Use central JSON storage  ",
        );

        let (next, change) = memory.apply_candidate(&proposal, 100).unwrap();

        assert!(
            memory.active.is_empty(),
            "the source state must remain immutable"
        );
        assert_eq!(next.next_memory_sequence, 2);
        assert_eq!(next.active.len(), 1);
        assert_eq!(next.archived.len(), 0);
        assert_eq!(next.active[0].id, "memory-000001");
        assert_eq!(next.active[0].kind, ProjectMemoryKind::ArchitectureDecision);
        assert_eq!(next.active[0].content, "Use central JSON storage");
        assert_eq!(next.active[0].created_at, 100);
        assert_eq!(next.active[0].source, MemorySource::ExplicitUserCommand);
        assert_eq!(next.active[0].supersedes, None);
        assert_eq!(
            change,
            ProjectMemoryChange::Remembered {
                memory_id: "memory-000001".to_string(),
                kind: ProjectMemoryKind::ArchitectureDecision,
            }
        );

        let duplicate = remember(
            ProjectMemoryKind::ArchitectureDecision,
            "use CENTRAL json storage",
        );
        assert!(next.apply_candidate(&duplicate, 101).is_err());

        let different_kind = remember(ProjectMemoryKind::NextTask, "Use central JSON storage");
        assert!(next.apply_candidate(&different_kind, 101).is_ok());
    }

    #[test]
    fn candidate_must_be_bound_to_the_same_project() {
        let memory = empty_memory();
        let mut proposal = remember(ProjectMemoryKind::Blocker, "Root detection is missing");
        proposal.project_id = "project-999999".to_string();

        assert!(memory.apply_candidate(&proposal, 100).is_err());
        assert!(memory.active.is_empty());
        assert_eq!(memory.next_memory_sequence, 1);
    }

    #[test]
    fn supersede_archives_the_unchanged_entry_and_links_the_replacement() {
        let memory = empty_memory();
        let (seeded, _) = memory
            .apply_candidate(
                &remember(
                    ProjectMemoryKind::ArchitectureDecision,
                    "Use central JSON storage",
                ),
                100,
            )
            .unwrap();
        let original = seeded.active[0].clone();
        let proposal = candidate(ProjectMemoryMutation::Supersede {
            memory_id: original.id.clone(),
            kind: ProjectMemoryKind::ArchitectureDecision,
            content: "Use versioned central JSON storage".to_string(),
        });

        let (next, change) = seeded.apply_candidate(&proposal, 200).unwrap();

        assert_eq!(seeded.active, vec![original.clone()]);
        assert_eq!(next.archived, vec![original]);
        assert_eq!(next.active.len(), 1);
        assert_eq!(next.active[0].id, "memory-000002");
        assert_eq!(next.active[0].content, "Use versioned central JSON storage");
        assert_eq!(next.active[0].supersedes, Some("memory-000001".to_string()));
        assert_eq!(next.next_memory_sequence, 3);
        assert_eq!(
            change,
            ProjectMemoryChange::Superseded {
                previous_memory_id: "memory-000001".to_string(),
                memory_id: "memory-000002".to_string(),
                kind: ProjectMemoryKind::ArchitectureDecision,
            }
        );
    }

    #[test]
    fn forget_archives_without_rewriting_and_missing_ids_fail() {
        let memory = empty_memory();
        let (seeded, _) = memory
            .apply_candidate(
                &remember(ProjectMemoryKind::Blocker, "Root detection is missing"),
                100,
            )
            .unwrap();
        let original = seeded.active[0].clone();
        let proposal = candidate(ProjectMemoryMutation::Forget {
            memory_id: original.id.clone(),
        });

        let (next, change) = seeded.apply_candidate(&proposal, 200).unwrap();

        assert!(next.active.is_empty());
        assert_eq!(next.archived, vec![original]);
        assert_eq!(next.next_memory_sequence, 2);
        assert_eq!(
            change,
            ProjectMemoryChange::Forgotten {
                memory_id: "memory-000001".to_string(),
                kind: ProjectMemoryKind::Blocker,
            }
        );

        let missing = candidate(ProjectMemoryMutation::Forget {
            memory_id: "memory-999999".to_string(),
        });
        assert!(seeded.apply_candidate(&missing, 300).is_err());
        assert_eq!(seeded.active.len(), 1);
        assert!(seeded.archived.is_empty());
    }

    #[test]
    fn active_and_archive_limits_reject_without_mutating_source_state() {
        let mut active_full = empty_memory();
        active_full.next_memory_sequence = MAX_ACTIVE_MEMORIES as u64 + 1;
        active_full.active = (1..=MAX_ACTIVE_MEMORIES)
            .map(|sequence| {
                entry(
                    &format!("memory-{sequence:06}"),
                    ProjectMemoryKind::NextTask,
                    &format!("Task {sequence}"),
                    sequence as u64,
                )
            })
            .collect();
        let active_snapshot = active_full.clone();

        assert!(
            active_full
                .apply_candidate(
                    &remember(ProjectMemoryKind::Blocker, "One more memory"),
                    1000,
                )
                .is_err()
        );
        assert_eq!(active_full, active_snapshot);

        let mut archive_full = empty_memory();
        archive_full.next_memory_sequence = 514;
        archive_full.active = vec![entry(
            "memory-000513",
            ProjectMemoryKind::Blocker,
            "Active blocker",
            513,
        )];
        archive_full.archived = (1..=MAX_ARCHIVED_MEMORIES)
            .map(|sequence| {
                entry(
                    &format!("memory-{sequence:06}"),
                    ProjectMemoryKind::CompletedMilestone,
                    &format!("Milestone {sequence}"),
                    sequence as u64,
                )
            })
            .collect();
        let archive_snapshot = archive_full.clone();

        assert!(
            archive_full
                .apply_candidate(
                    &candidate(ProjectMemoryMutation::Forget {
                        memory_id: "memory-000513".to_string(),
                    }),
                    1000,
                )
                .is_err()
        );
        assert_eq!(archive_full, archive_snapshot);
    }

    #[test]
    fn active_and_archive_rendering_is_deterministic() {
        let mut memory = empty_memory();
        memory.active = vec![
            entry(
                "memory-000003",
                ProjectMemoryKind::CompletedMilestone,
                "Inspectable plan engine completed",
                20,
            ),
            entry(
                "memory-000001",
                ProjectMemoryKind::Blocker,
                "Older blocker",
                10,
            ),
            entry(
                "memory-000004",
                ProjectMemoryKind::Blocker,
                "Newer blocker",
                30,
            ),
            entry(
                "memory-000002",
                ProjectMemoryKind::ArchitectureDecision,
                "Use central JSON storage",
                15,
            ),
        ];
        memory.archived = vec![entry(
            "memory-000005",
            ProjectMemoryKind::NextTask,
            "Archived task",
            40,
        )];

        assert_eq!(
            memory.render_active(),
            "PROJECT MEMORY\nProject: WorkbenchOS\nRoot: /home/bear/Projects/WorkbenchOS\nActive memories: 4\n- [BLOCKER] memory-000004: Newer blocker\n- [BLOCKER] memory-000001: Older blocker\n- [ARCHITECTURE] memory-000002: Use central JSON storage\n- [MILESTONE] memory-000003: Inspectable plan engine completed"
        );
        assert_eq!(
            memory.render_archive(),
            "PROJECT MEMORY ARCHIVE\nProject: WorkbenchOS\nRoot: /home/bear/Projects/WorkbenchOS\nArchived memories: 1\n- [NEXT TASK] memory-000005: Archived task"
        );
        assert_eq!(memory.render_active(), memory.render_active());
        assert_eq!(memory.render_archive(), memory.render_archive());
    }

    #[test]
    fn context_prioritizes_categories_newest_first_and_excludes_archive() {
        let mut memory = empty_memory();
        memory.active = vec![
            entry(
                "memory-000003",
                ProjectMemoryKind::CompletedMilestone,
                "Milestone",
                20,
            ),
            entry(
                "memory-000001",
                ProjectMemoryKind::Blocker,
                "Older blocker",
                10,
            ),
            entry(
                "memory-000005",
                ProjectMemoryKind::NextTask,
                "Next task",
                25,
            ),
            entry(
                "memory-000004",
                ProjectMemoryKind::Blocker,
                "Newer blocker",
                30,
            ),
            entry(
                "memory-000002",
                ProjectMemoryKind::ArchitectureDecision,
                "Architecture",
                15,
            ),
        ];
        memory.archived = vec![entry(
            "memory-000006",
            ProjectMemoryKind::Blocker,
            "Archived blocker",
            50,
        )];

        let context = memory.context_view();

        assert_eq!(context.project_id, "project-000001");
        assert_eq!(context.project_name, "WorkbenchOS");
        assert_eq!(context.root_path, "/home/bear/Projects/WorkbenchOS");
        assert_eq!(
            context
                .entries
                .iter()
                .map(|entry| entry.id.as_str())
                .collect::<Vec<_>>(),
            vec![
                "memory-000004",
                "memory-000001",
                "memory-000005",
                "memory-000002",
                "memory-000003",
            ]
        );
        assert!(
            context
                .entries
                .iter()
                .all(|entry| entry.content != "Archived blocker")
        );
    }

    #[test]
    fn context_enforces_entry_and_character_limits() {
        let mut entry_limited = empty_memory();
        entry_limited.active = (1..=MAX_CONTEXT_MEMORIES + 1)
            .map(|sequence| {
                entry(
                    &format!("memory-{sequence:06}"),
                    ProjectMemoryKind::NextTask,
                    &format!("Task {sequence}"),
                    sequence as u64,
                )
            })
            .collect();
        assert_eq!(
            entry_limited.context_view().entries.len(),
            MAX_CONTEXT_MEMORIES
        );

        let mut character_limited = empty_memory();
        character_limited.active = (1..=7)
            .map(|sequence| {
                let suffix = format!("{sequence:02}");
                let content = format!("{}{}", "x".repeat(398), suffix);
                entry(
                    &format!("memory-{sequence:06}"),
                    ProjectMemoryKind::Blocker,
                    &content,
                    sequence as u64,
                )
            })
            .collect();
        let context = character_limited.context_view();
        let content_chars = context
            .entries
            .iter()
            .map(|entry| entry.content.chars().count())
            .sum::<usize>();

        assert_eq!(context.entries.len(), 6);
        assert!(content_chars <= MAX_CONTEXT_MEMORY_CHARS);
    }

    #[test]
    fn memory_kinds_index_and_unbound_proposals_are_deterministic() {
        assert_eq!(
            parse_memory_kind("architecture"),
            Some(ProjectMemoryKind::ArchitectureDecision)
        );
        assert_eq!(
            parse_memory_kind("milestone"),
            Some(ProjectMemoryKind::CompletedMilestone)
        );
        assert_eq!(
            parse_memory_kind("blocker"),
            Some(ProjectMemoryKind::Blocker)
        );
        assert_eq!(
            parse_memory_kind("next-task"),
            Some(ProjectMemoryKind::NextTask)
        );
        assert_eq!(parse_memory_kind("unknown"), None);

        let proposal = ProjectMemoryProposal {
            mutation: ProjectMemoryMutation::Remember {
                kind: ProjectMemoryKind::ArchitectureDecision,
                content: "Use central JSON storage".to_string(),
            },
            source: MemorySource::AiSuggestedAndApproved,
        };
        assert_eq!(proposal.source, MemorySource::AiSuggestedAndApproved);

        let mut projects = BTreeMap::new();
        projects.insert("/z/project".to_string(), "project-000002".to_string());
        projects.insert("/a/project".to_string(), "project-000001".to_string());
        let index = ProjectMemoryIndex {
            schema_version: 1,
            next_project_sequence: 3,
            projects,
        };
        let json = serde_json::to_string(&index).unwrap();

        assert!(json.find("/a/project").unwrap() < json.find("/z/project").unwrap());
    }
}
