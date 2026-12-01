#[cfg(test)]
mod tests {
    use crate::runtime::pending_approval::{
        ApprovalOutcome, PendingApproval, PendingProjectRootApproval, render_approval_outcome,
        render_pending_approval, render_rejected_approval,
    };
    use crate::runtime::project_identity::ProjectRootCandidate;
    use crate::runtime::project_memory::{
        MemorySource, ProjectIdentity, ProjectMemoryCandidate, ProjectMemoryChange,
        ProjectMemoryKind, ProjectMemoryMutation, ProjectMemoryProposal,
    };
    use crate::runtime::workspace_context::{WorkspaceField, WorkspaceSuggestion};

    fn candidate(mutation: ProjectMemoryMutation) -> PendingApproval {
        PendingApproval::ProjectMemory(ProjectMemoryCandidate {
            project_id: "project-000001".to_string(),
            mutation,
            source: MemorySource::ExplicitUserCommand,
        })
    }

    #[test]
    fn renders_root_and_workspace_prompts_without_hidden_follow_up_data() {
        let root = PendingApproval::ProjectRoot(PendingProjectRootApproval {
            candidate: ProjectRootCandidate {
                name: "WorkbenchOS".to_string(),
                root_path: "/home/bear/Projects/WorkbenchOS".to_string(),
                is_git_repository: true,
            },
            follow_up_memory: Some(ProjectMemoryProposal {
                mutation: ProjectMemoryMutation::Remember {
                    kind: ProjectMemoryKind::ArchitectureDecision,
                    content: "Hidden until root approval".to_string(),
                },
                source: MemorySource::ExplicitUserCommand,
            }),
        });

        assert_eq!(
            render_pending_approval(&root),
            "Project memory location:\nName: WorkbenchOS\nPath: /home/bear/Projects/WorkbenchOS\nApprove this project identity? yes/no"
        );
        assert!(!render_pending_approval(&root).contains("Hidden until root approval"));

        let workspace = PendingApproval::WorkspaceSuggestion(
            WorkspaceSuggestion::new(WorkspaceField::Task, "Implement Phase 5.1").unwrap(),
        );
        assert_eq!(
            render_pending_approval(&workspace),
            "Suggested workspace change:\nField: Task\nValue: Implement Phase 5.1\nApply this change? yes/no"
        );
    }

    #[test]
    fn renders_each_memory_mutation_as_an_explicit_yes_no_prompt() {
        assert_eq!(
            render_pending_approval(&candidate(ProjectMemoryMutation::Remember {
                kind: ProjectMemoryKind::ArchitectureDecision,
                content: "Project memory uses central storage".to_string(),
            })),
            "Suggested project memory:\nType: Architecture decision\nRemember: Project memory uses central storage\nSave this memory? yes/no"
        );

        assert_eq!(
            render_pending_approval(&candidate(ProjectMemoryMutation::Supersede {
                memory_id: "memory-000001".to_string(),
                kind: ProjectMemoryKind::NextTask,
                content: "Run the full verification suite".to_string(),
            })),
            "Suggested project memory:\nType: Next task\nSupersede: memory-000001\nRemember: Run the full verification suite\nSave this memory? yes/no"
        );

        assert_eq!(
            render_pending_approval(&candidate(ProjectMemoryMutation::Forget {
                memory_id: "memory-000001".to_string(),
            })),
            "Suggested project memory change:\nForget: memory-000001\nArchive this memory? yes/no"
        );
    }

    #[test]
    fn renders_accepted_and_rejected_approval_results_deterministically() {
        let workspace = WorkspaceSuggestion::new(WorkspaceField::Task, "Phase 5.1").unwrap();
        assert_eq!(
            render_approval_outcome(&ApprovalOutcome::WorkspaceApplied(workspace.clone())),
            "Applied task: Phase 5.1"
        );
        assert_eq!(
            render_rejected_approval(&PendingApproval::WorkspaceSuggestion(workspace)),
            "Rejected suggested task: Phase 5.1"
        );

        let identity = ProjectIdentity {
            id: "project-000001".to_string(),
            name: "WorkbenchOS".to_string(),
            root_path: "/home/bear/Projects/WorkbenchOS".to_string(),
            approved_at: 10,
        };
        assert_eq!(
            render_approval_outcome(&ApprovalOutcome::ProjectIdentityApproved(identity)),
            "Approved project identity: WorkbenchOS (project-000001)"
        );

        assert_eq!(
            render_approval_outcome(&ApprovalOutcome::ProjectMemoryChanged(
                ProjectMemoryChange::Remembered {
                    memory_id: "memory-000001".to_string(),
                    kind: ProjectMemoryKind::Blocker,
                }
            )),
            "Saved project memory: memory-000001 (Blocker)"
        );
        assert_eq!(
            render_approval_outcome(&ApprovalOutcome::ProjectMemoryChanged(
                ProjectMemoryChange::Superseded {
                    previous_memory_id: "memory-000001".to_string(),
                    memory_id: "memory-000002".to_string(),
                    kind: ProjectMemoryKind::ArchitectureDecision,
                }
            )),
            "Superseded project memory memory-000001 with memory-000002 (Architecture decision)"
        );
        assert_eq!(
            render_approval_outcome(&ApprovalOutcome::ProjectMemoryChanged(
                ProjectMemoryChange::Forgotten {
                    memory_id: "memory-000001".to_string(),
                    kind: ProjectMemoryKind::CompletedMilestone,
                }
            )),
            "Archived project memory: memory-000001 (Completed milestone)"
        );

        let rejected = candidate(ProjectMemoryMutation::Remember {
            kind: ProjectMemoryKind::NextTask,
            content: "Add CLI routing".to_string(),
        });
        assert_eq!(
            render_rejected_approval(&rejected),
            "Rejected project memory: Next task — Add CLI routing"
        );
    }
}
