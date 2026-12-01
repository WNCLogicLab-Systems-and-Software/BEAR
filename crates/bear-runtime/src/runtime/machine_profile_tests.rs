#[cfg(test)]
mod tests {
    use crate::runtime::machine_profile::{
        CpuInfo, GpuInfo, HardwareFingerprint, MachineProfile, MemoryInfo, PlatformInfo,
        ProfileSection,
    };

    fn sample_profile(captured_at_unix_seconds: u64) -> MachineProfile {
        MachineProfile {
            schema_version: 1,
            captured_at_unix_seconds,
            fingerprint: HardwareFingerprint::from_identifiers([
                "machine-id-secret",
                "aa:bb:cc:dd:ee:ff",
            ]),
            platform: ProfileSection::available(PlatformInfo {
                os_name: "Kubuntu".to_string(),
                os_version: Some("26.04".to_string()),
                kernel_release: "7.0.0-28-generic".to_string(),
                architecture: "x86_64".to_string(),
                desktop_environment: Some("KDE".to_string()),
                session_type: Some("wayland".to_string()),
            }),
            cpu: ProfileSection::available(CpuInfo {
                model: "Intel Core i5-1135G7".to_string(),
                physical_packages: Some(1),
                physical_cores: Some(4),
                logical_processors: 8,
                max_mhz: Some(4_200),
            }),
            memory: ProfileSection::available(MemoryInfo {
                total_bytes: 8 * 1024 * 1024 * 1024,
                available_bytes: 5 * 1024 * 1024 * 1024,
            }),
            gpus: ProfileSection::available(vec![GpuInfo {
                name: "Intel Iris Xe Graphics".to_string(),
                vendor_id: Some("8086".to_string()),
                device_id: Some("9a49".to_string()),
                driver: Some("i915".to_string()),
                dedicated_memory_bytes: None,
            }]),
            storage: ProfileSection::unavailable("fixture omitted storage"),
            batteries: ProfileSection::unavailable("fixture omitted battery"),
            displays: ProfileSection::unavailable("fixture omitted displays"),
            network: ProfileSection::unavailable("fixture omitted network"),
        }
    }

    #[test]
    fn profile_round_trips_without_persisting_raw_unique_identifiers() {
        let profile = sample_profile(100);

        let json = serde_json::to_string_pretty(&profile).expect("profile serializes");
        let decoded: MachineProfile = serde_json::from_str(&json).expect("profile deserializes");

        assert_eq!(decoded, profile);
        assert!(!json.contains("machine-id-secret"));
        assert!(!json.contains("aa:bb:cc:dd:ee:ff"));
        assert_eq!(profile.fingerprint.source_count, 2);
        assert_eq!(profile.fingerprint.digest.len(), 64);
    }

    #[test]
    fn fingerprint_is_normalized_order_independent_and_deduplicated() {
        let first = HardwareFingerprint::from_identifiers([
            "  MACHINE-ID  ",
            "AA:BB:CC:DD:EE:FF",
            "machine-id",
        ]);
        let second = HardwareFingerprint::from_identifiers(["aa:bb:cc:dd:ee:ff", "machine-id"]);

        assert_eq!(first, second);
        assert_eq!(first.source_count, 2);
        assert!(!first.digest.contains("machine-id"));
    }

    #[test]
    fn empty_identifier_set_produces_an_unavailable_fingerprint() {
        let fingerprint = HardwareFingerprint::from_identifiers(Vec::<String>::new());

        assert!(!fingerprint.is_available());
        assert_eq!(fingerprint.digest, "");
        assert_eq!(fingerprint.source_count, 0);
    }

    #[test]
    fn diff_ignores_capture_metadata_and_reports_non_sensitive_gpu_changes() {
        let before = sample_profile(100);
        let mut after = sample_profile(200);
        after.fingerprint = HardwareFingerprint::from_identifiers(["replacement-secret"]);
        after.gpus = ProfileSection::available(vec![GpuInfo {
            name: "NVIDIA GeForce RTX 5050".to_string(),
            vendor_id: Some("10de".to_string()),
            device_id: Some("2d18".to_string()),
            driver: Some("nvidia".to_string()),
            dedicated_memory_bytes: Some(8 * 1024 * 1024 * 1024),
        }]);

        let diff = before.diff(&after);
        let summary = diff.render_summary();
        let details = diff.render_details();

        assert_eq!(diff.changed_category_count(), 1);
        assert!(summary.contains("GPU changed"));
        assert!(details.contains("Intel Iris Xe Graphics"));
        assert!(details.contains("NVIDIA GeForce RTX 5050"));
        assert!(!details.contains("replacement-secret"));
        assert!(!details.contains(&after.fingerprint.digest));
    }

    #[test]
    fn section_messages_and_diff_output_are_bounded() {
        let long = "x".repeat(20_000);
        let section: ProfileSection<Vec<GpuInfo>> = ProfileSection::failed(&long);
        let mut before = sample_profile(100);
        let mut after = sample_profile(100);
        before.gpus = section;
        after.gpus = ProfileSection::unavailable(&long);

        let json = serde_json::to_string(&before).expect("serializes");
        let details = before.diff(&after).render_details();

        assert!(json.len() < 4_000);
        assert!(details.len() <= 16_384);
    }
}
