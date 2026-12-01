#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};

    use crate::runtime::error::RuntimeError;
    use crate::runtime::linux_system_probe::{
        AllowedCommand, CommandOutput, CommandRunner, FileSystemReader, LinuxSystemProbe,
        MAX_COMMAND_OUTPUT_BYTES,
    };
    use crate::runtime::machine_profile::ProfileSection;
    use crate::runtime::machine_profile_service::SystemProbe;

    #[derive(Default)]
    struct FakeFileSystem {
        files: HashMap<PathBuf, String>,
        directories: HashMap<PathBuf, Vec<PathBuf>>,
        links: HashMap<PathBuf, PathBuf>,
    }

    impl FakeFileSystem {
        fn file(mut self, path: &str, content: &str) -> Self {
            self.files.insert(PathBuf::from(path), content.to_string());
            self
        }

        fn directory(mut self, path: &str, entries: &[&str]) -> Self {
            self.directories.insert(
                PathBuf::from(path),
                entries.iter().map(PathBuf::from).collect(),
            );
            self
        }
    }

    impl FileSystemReader for FakeFileSystem {
        fn read_to_string(&self, path: &Path) -> Result<String, RuntimeError> {
            self.files.get(path).cloned().ok_or_else(|| {
                RuntimeError::ResourceUnavailable(format!("missing fixture {}", path.display()))
            })
        }

        fn read_dir(&self, path: &Path) -> Result<Vec<PathBuf>, RuntimeError> {
            self.directories.get(path).cloned().ok_or_else(|| {
                RuntimeError::ResourceUnavailable(format!("missing directory {}", path.display()))
            })
        }

        fn read_link(&self, path: &Path) -> Result<PathBuf, RuntimeError> {
            self.links.get(path).cloned().ok_or_else(|| {
                RuntimeError::ResourceUnavailable(format!("missing link {}", path.display()))
            })
        }
    }

    #[derive(Default)]
    struct FakeCommands {
        outputs: HashMap<AllowedCommand, Result<CommandOutput, String>>,
    }

    impl FakeCommands {
        fn output(mut self, command: AllowedCommand, stdout: &str) -> Self {
            self.outputs.insert(
                command,
                Ok(CommandOutput {
                    stdout: stdout.to_string(),
                    stderr: String::new(),
                    truncated: false,
                }),
            );
            self
        }

        fn unavailable(mut self, command: AllowedCommand, message: &str) -> Self {
            self.outputs.insert(command, Err(message.to_string()));
            self
        }
    }

    impl CommandRunner for FakeCommands {
        fn run(&self, command: AllowedCommand) -> Result<CommandOutput, RuntimeError> {
            match self.outputs.get(&command) {
                Some(Ok(output)) => Ok(output.clone()),
                Some(Err(message)) => Err(RuntimeError::ResourceUnavailable(message.clone())),
                None => Err(RuntimeError::ResourceUnavailable(format!(
                    "no fixture for {}",
                    command.program()
                ))),
            }
        }
    }

    #[test]
    fn command_inventory_is_closed_and_uses_fixed_arguments() {
        assert_eq!(AllowedCommand::Lspci.program(), "lspci");
        assert_eq!(AllowedCommand::Lspci.arguments(), ["-mm", "-nn"]);
        assert_eq!(AllowedCommand::Lsblk.program(), "lsblk");
        assert_eq!(
            AllowedCommand::Lsblk.arguments(),
            [
                "--json",
                "--bytes",
                "--output",
                "NAME,SIZE,TYPE,MODEL,TRAN,ROTA,RM,MOUNTPOINTS",
            ]
        );
        assert_eq!(AllowedCommand::Xrandr.program(), "xrandr");
        assert_eq!(AllowedCommand::Xrandr.arguments(), ["--query"]);
        assert_eq!(AllowedCommand::NvidiaSmi.program(), "nvidia-smi");
        assert_eq!(
            AllowedCommand::NvidiaSmi.arguments(),
            [
                "--query-gpu=pci.device_id,driver_version,memory.total",
                "--format=csv,noheader,nounits",
            ]
        );
        assert_eq!(AllowedCommand::ALL.len(), 4);
        assert_eq!(MAX_COMMAND_OUTPUT_BYTES, 65_536);
    }

    #[test]
    fn fixture_probe_collects_general_profile_without_exposing_unique_identifiers() {
        let files = FakeFileSystem::default()
            .file(
                "/etc/os-release",
                "NAME=\"Kubuntu\"\nVERSION_ID=\"26.04\"\n",
            )
            .file("/proc/sys/kernel/osrelease", "7.0.0-28-generic\n")
            .file(
                "/proc/cpuinfo",
                "processor: 0\nphysical id: 0\ncore id: 0\nmodel name: Intel Core i5-1135G7\ncpu MHz: 2400.000\n\nprocessor: 1\nphysical id: 0\ncore id: 1\nmodel name: Intel Core i5-1135G7\ncpu MHz: 2500.000\n",
            )
            .file(
                "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
                "4200000\n",
            )
            .file(
                "/proc/meminfo",
                "MemTotal:        8053064 kB\nMemAvailable:    5242880 kB\n",
            )
            .file("/etc/machine-id", "machine-id-secret\n")
            .file("/sys/class/dmi/id/product_uuid", "dmi-uuid-secret\n")
            .directory(
                "/sys/class/net",
                &["/sys/class/net/eth0", "/sys/class/net/lo"],
            )
            .file("/sys/class/net/eth0/address", "aa:bb:cc:dd:ee:ff\n")
            .file("/sys/class/net/eth0/type", "1\n")
            .file("/sys/class/net/eth0/operstate", "up\n")
            .file("/sys/class/net/eth0/speed", "1000\n")
            .file("/sys/class/net/lo/address", "00:00:00:00:00:00\n")
            .file("/sys/class/net/lo/type", "772\n")
            .file("/sys/class/net/lo/operstate", "unknown\n")
            .directory("/sys/block", &["/sys/block/nvme0n1"])
            .file("/sys/block/nvme0n1/device/serial", "disk-serial-secret\n")
            .directory(
                "/sys/class/power_supply",
                &["/sys/class/power_supply/BAT0"],
            )
            .file("/sys/class/power_supply/BAT0/type", "Battery\n")
            .file("/sys/class/power_supply/BAT0/model_name", "AP18C8K\n")
            .file("/sys/class/power_supply/BAT0/status", "Discharging\n")
            .file("/sys/class/power_supply/BAT0/capacity", "73\n")
            .file("/sys/class/power_supply/BAT0/energy_full", "42000000\n")
            .file(
                "/sys/class/power_supply/BAT0/energy_full_design",
                "48000000\n",
            );
        let commands = FakeCommands::default()
            .output(
                AllowedCommand::Lspci,
                "00:02.0 \"VGA compatible controller [0300]\" \"Intel Corporation [8086]\" \"TigerLake-LP GT2 [Iris Xe Graphics] [9a49]\"\n",
            )
            .output(
                AllowedCommand::Lsblk,
                r#"{"blockdevices":[{"name":"nvme0n1","size":512110190592,"type":"disk","model":"Samsung SSD","tran":"nvme","rota":false,"rm":false,"mountpoints":[null,"/"]}]}"#,
            )
            .output(
                AllowedCommand::Xrandr,
                "eDP-1 connected primary 1920x1080+0+0 (normal left inverted right x axis y axis)\n   1920x1080     60.00*+  59.93\nHDMI-1 disconnected (normal left inverted right x axis y axis)\n",
            );
        let probe = LinuxSystemProbe::with_sources(Box::new(files), Box::new(commands));

        let profile = probe.probe(1_000).expect("profile probe succeeds");
        let json = serde_json::to_string_pretty(&profile).unwrap();

        assert_eq!(profile.captured_at_unix_seconds, 1_000);
        assert_eq!(profile.platform.value().unwrap().os_name, "Kubuntu");
        assert_eq!(profile.cpu.value().unwrap().logical_processors, 2);
        assert_eq!(profile.cpu.value().unwrap().max_mhz, Some(4_200));
        assert_eq!(
            profile.memory.value().unwrap().total_bytes,
            8_053_064 * 1024
        );
        assert_eq!(
            profile.gpus.value().unwrap()[0].vendor_id.as_deref(),
            Some("8086")
        );
        assert_eq!(profile.storage.value().unwrap()[0].kernel_name, "nvme0n1");
        assert_eq!(
            profile.batteries.value().unwrap()[0].charge_percent,
            Some(73)
        );
        assert_eq!(
            profile.displays.value().unwrap()[0].current_width,
            Some(1920)
        );
        assert_eq!(profile.network.value().unwrap()[0].name, "eth0");
        assert!(profile.fingerprint.is_available());
        assert!(!json.contains("machine-id-secret"));
        assert!(!json.contains("dmi-uuid-secret"));
        assert!(!json.contains("aa:bb:cc:dd:ee:ff"));
        assert!(!json.contains("disk-serial-secret"));
    }

    #[test]
    fn nvidia_evidence_enriches_only_the_matching_nvidia_gpu() {
        let files = FakeFileSystem::default()
            .file(
                "/etc/os-release",
                "NAME=\"Kubuntu\"\nVERSION_ID=\"26.04\"\n",
            )
            .file("/proc/sys/kernel/osrelease", "7.0.0-30-generic\n")
            .file("/proc/cpuinfo", "processor: 0\nmodel name: Fixture CPU\n")
            .file(
                "/proc/meminfo",
                "MemTotal: 16777216 kB\nMemAvailable: 8388608 kB\n",
            );
        let commands = FakeCommands::default()
            .output(
                AllowedCommand::Lspci,
                concat!(
                    "00:02.0 \"VGA compatible controller [0300]\" \"Intel Corporation [8086]\" \"Fixture Integrated GPU [1234]\"\n",
                    "01:00.0 \"VGA compatible controller [0300]\" \"NVIDIA Corporation [10de]\" \"GB207 [GeForce RTX Fixture] [2f18]\"\n"
                ),
            )
            .output(
                AllowedCommand::NvidiaSmi,
                "0x2F1810DE, 595.42.02, 8151\n",
            )
            .output(AllowedCommand::Lsblk, r#"{"blockdevices":[]}"#)
            .unavailable(AllowedCommand::Xrandr, "no display session");
        let probe = LinuxSystemProbe::with_sources(Box::new(files), Box::new(commands));

        let profile = probe.probe(300).expect("profile probe succeeds");
        let gpus = profile.gpus.value().expect("GPU section is available");
        let intel = gpus
            .iter()
            .find(|gpu| gpu.vendor_id.as_deref() == Some("8086"))
            .expect("Intel GPU is retained");
        let nvidia = gpus
            .iter()
            .find(|gpu| gpu.vendor_id.as_deref() == Some("10de"))
            .expect("NVIDIA GPU is retained");

        assert_eq!(intel.driver, None);
        assert_eq!(intel.dedicated_memory_bytes, None);
        assert_eq!(nvidia.driver.as_deref(), Some("595.42.02"));
        assert_eq!(nvidia.dedicated_memory_bytes, Some(8_151_u64 * 1024 * 1024));
    }

    #[test]
    fn storage_probe_excludes_memory_backed_virtual_disks() {
        let files = FakeFileSystem::default()
            .file(
                "/etc/os-release",
                "NAME=\"Kubuntu\"\nVERSION_ID=\"26.04\"\n",
            )
            .file("/proc/sys/kernel/osrelease", "7.0.0-30-generic\n")
            .file("/proc/cpuinfo", "processor: 0\nmodel name: Fixture CPU\n")
            .file("/proc/meminfo", "MemTotal: 1024 kB\nMemAvailable: 512 kB\n");
        let commands = FakeCommands::default()
            .unavailable(AllowedCommand::Lspci, "lspci missing")
            .output(
                AllowedCommand::Lsblk,
                r#"{"blockdevices":[{"name":"nvme0n1","size":1000204886016,"type":"disk","model":"MSI M470 PRO 1TB","tran":"nvme","rota":false,"rm":false,"mountpoints":[null]},{"name":"sda","size":1000204886016,"type":"disk","model":"WDC WDBNCE0010PNC","tran":"usb","rota":false,"rm":false,"mountpoints":["/"]},{"name":"zram0","size":4294967296,"type":"disk","model":null,"tran":null,"rota":false,"rm":false,"mountpoints":["[SWAP]"]},{"name":"ram0","size":67108864,"type":"disk","model":null,"tran":null,"rota":false,"rm":false,"mountpoints":[null]},{"name":"loop0","size":1048576,"type":"disk","model":null,"tran":null,"rota":false,"rm":false,"mountpoints":[null]}]}"#,
            )
            .unavailable(AllowedCommand::Xrandr, "no display session");
        let probe = LinuxSystemProbe::with_sources(Box::new(files), Box::new(commands));

        let profile = probe.probe(200).expect("profile probe succeeds");
        let storage = profile.storage.value().expect("storage is available");

        assert_eq!(storage.len(), 2);
        assert!(storage.iter().any(|device| device.kernel_name == "nvme0n1"));
        assert!(storage.iter().any(|device| device.kernel_name == "sda"));
        assert!(
            storage
                .iter()
                .all(|device| !matches!(device.kernel_name.as_str(), "zram0" | "ram0" | "loop0"))
        );
    }

    #[test]
    fn missing_optional_tools_produce_partial_sections_without_failing_profile() {
        let files = FakeFileSystem::default()
            .file("/etc/os-release", "NAME=\"Minimal Linux\"\n")
            .file("/proc/sys/kernel/osrelease", "1.0\n")
            .file("/proc/cpuinfo", "processor: 0\nmodel name: Fixture CPU\n")
            .file("/proc/meminfo", "MemTotal: 1024 kB\nMemAvailable: 512 kB\n");
        let commands = FakeCommands::default()
            .unavailable(AllowedCommand::Lspci, "lspci missing")
            .unavailable(AllowedCommand::Lsblk, "lsblk missing")
            .unavailable(AllowedCommand::Xrandr, "no display session");
        let probe = LinuxSystemProbe::with_sources(Box::new(files), Box::new(commands));

        let profile = probe.probe(100).expect("partial profile succeeds");

        assert!(matches!(profile.platform, ProfileSection::Available { .. }));
        assert!(matches!(profile.cpu, ProfileSection::Available { .. }));
        assert!(matches!(profile.memory, ProfileSection::Available { .. }));
        assert!(matches!(profile.gpus, ProfileSection::Unavailable { .. }));
        assert!(matches!(
            profile.storage,
            ProfileSection::Unavailable { .. }
        ));
        assert!(matches!(
            profile.displays,
            ProfileSection::Unavailable { .. }
        ));
        assert!(profile.available_section_count() >= 3);
    }
}
