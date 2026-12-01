#[cfg(test)]
mod tests {
    use super::super::RuntimeManager;
    use super::super::read_only_query::ReadOnlyRuntimeQuery;

    #[test]
    fn read_only_query_allowlist_is_closed_and_stable() {
        let commands: Vec<_> = ReadOnlyRuntimeQuery::ALL
            .iter()
            .copied()
            .map(ReadOnlyRuntimeQuery::command)
            .collect();

        assert_eq!(
            commands,
            vec![
                "system.status",
                "resource.status",
                "scheduler.status",
                "capabilities.list",
                "state.status",
                "configuration.show",
                "recovery.status",
                "statememory.status",
                "statememory.evidence",
                "statememory.conflicts",
            ]
        );
        assert_eq!(
            ReadOnlyRuntimeQuery::parse("system.status"),
            Some(ReadOnlyRuntimeQuery::SystemStatus)
        );
        assert_eq!(
            ReadOnlyRuntimeQuery::parse("statememory.status"),
            Some(ReadOnlyRuntimeQuery::StateMemoryStatus)
        );
        assert_eq!(
            ReadOnlyRuntimeQuery::parse("statememory.evidence"),
            Some(ReadOnlyRuntimeQuery::StateMemoryEvidence)
        );
        assert_eq!(
            ReadOnlyRuntimeQuery::parse("statememory.conflicts"),
            Some(ReadOnlyRuntimeQuery::StateMemoryConflicts)
        );
        for invalid in [
            "terminal.execute",
            "SYSTEM.STATUS",
            "statememory",
            "statememory.show",
            "statememory.evidence WorkbenchOS",
            "statememory.sql",
            "STATEMEMORY.STATUS",
        ] {
            assert_eq!(
                ReadOnlyRuntimeQuery::parse(invalid),
                None,
                "accepted {invalid}"
            );
        }
    }

    #[test]
    fn every_read_only_query_renders_bounded_output() {
        let runtime = RuntimeManager::new();

        for query in ReadOnlyRuntimeQuery::ALL {
            let output = query.render(&runtime);
            assert!(
                !output.trim().is_empty(),
                "{} rendered empty output",
                query.command()
            );
            assert!(
                output.len() <= 16_384,
                "{} exceeded the observation limit",
                query.command()
            );
        }
    }

    #[test]
    fn read_only_query_rendering_keeps_stable_headings() {
        let runtime = RuntimeManager::new();

        assert!(
            ReadOnlyRuntimeQuery::SystemStatus
                .render(&runtime)
                .contains("System status:")
        );
        assert!(
            ReadOnlyRuntimeQuery::ResourceStatus
                .render(&runtime)
                .contains("RESOURCE STATUS")
        );
        assert!(
            ReadOnlyRuntimeQuery::SchedulerStatus
                .render(&runtime)
                .contains("SCHEDULER STATUS")
        );
        assert!(
            ReadOnlyRuntimeQuery::CapabilitiesList
                .render(&runtime)
                .contains("AVAILABLE CAPABILITIES")
        );
        assert!(
            ReadOnlyRuntimeQuery::StateStatus
                .render(&runtime)
                .contains("WORKBENCH STATE")
        );
        assert!(
            ReadOnlyRuntimeQuery::ConfigurationShow
                .render(&runtime)
                .contains("RUNTIME CONFIGURATION")
        );
        assert!(
            ReadOnlyRuntimeQuery::RecoveryStatus
                .render(&runtime)
                .contains("RECOVERY STATUS")
        );
    }
}
