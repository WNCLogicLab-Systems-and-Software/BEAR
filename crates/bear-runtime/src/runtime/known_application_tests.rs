#[cfg(test)]
mod tests {
    use crate::runtime::known_application::{
        ApplicationPresence, KnownApplication, known_application_status, resolve_known_application,
    };
    use crate::runtime::software_inventory::{
        SOFTWARE_INVENTORY_SCHEMA_VERSION, SoftwareInventory, SoftwareSection, SoftwareTool,
        SoftwareToolId,
    };

    #[test]
    fn only_trusted_known_application_names_resolve() {
        assert_eq!(
            resolve_known_application("Steam"),
            Some(KnownApplication::Steam)
        );
        assert_eq!(
            resolve_known_application(" steam "),
            Some(KnownApplication::Steam)
        );
        assert_eq!(resolve_known_application("/usr/bin/steam"), None);
        assert_eq!(resolve_known_application("bash"), None);
        assert_eq!(resolve_known_application("unknown"), None);
    }

    #[test]
    fn steam_presence_comes_from_existing_software_inventory() {
        let inventory = inventory_with_tools(SoftwareSection::available(vec![steam_tool(true)]));
        let status = known_application_status(&inventory, KnownApplication::Steam);
        assert_eq!(status.presence, ApplicationPresence::Available);
        assert_eq!(status.source, "software_inventory");
    }

    #[test]
    fn unavailable_steam_record_is_not_detected() {
        let inventory = inventory_with_tools(SoftwareSection::available(vec![steam_tool(false)]));
        let status = known_application_status(&inventory, KnownApplication::Steam);
        assert_eq!(status.presence, ApplicationPresence::NotDetected);
    }

    #[test]
    fn failed_or_unavailable_tools_section_is_unknown_not_false() {
        for tools in [
            SoftwareSection::failed("probe failed"),
            SoftwareSection::unavailable("not available"),
        ] {
            let inventory = inventory_with_tools(tools);
            let status = known_application_status(&inventory, KnownApplication::Steam);
            assert_eq!(status.presence, ApplicationPresence::Unknown);
        }
    }

    #[test]
    fn missing_expected_steam_record_is_unknown_not_false() {
        let inventory = inventory_with_tools(SoftwareSection::available(vec![]));
        let status = known_application_status(&inventory, KnownApplication::Steam);
        assert_eq!(status.presence, ApplicationPresence::Unknown);
    }

    #[test]
    fn status_does_not_expose_executable_or_filesystem_path() {
        let inventory = inventory_with_tools(SoftwareSection::available(vec![steam_tool(true)]));
        let status = known_application_status(&inventory, KnownApplication::Steam);
        let rendered = status.render();
        assert!(rendered.contains("Steam"));
        assert!(rendered.contains("available"));
        assert!(!rendered.contains("/home/"));
        assert!(!rendered.contains("/usr/"));
        assert!(!rendered.contains("\\"));
    }

    fn inventory_with_tools(tools: SoftwareSection<Vec<SoftwareTool>>) -> SoftwareInventory {
        SoftwareInventory {
            schema_version: SOFTWARE_INVENTORY_SCHEMA_VERSION,
            captured_at_unix_seconds: 1,
            package_managers: SoftwareSection::unavailable("not needed"),
            tools,
            proton: SoftwareSection::unavailable("not needed"),
        }
    }

    fn steam_tool(available: bool) -> SoftwareTool {
        SoftwareTool::new(
            SoftwareToolId::Steam,
            "Steam",
            if available { Some("available") } else { None },
            available,
        )
        .unwrap()
    }
}
