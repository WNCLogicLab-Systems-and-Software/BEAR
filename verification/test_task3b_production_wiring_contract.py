from __future__ import annotations

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "crates" / "bear-runtime" / "src" / "service"
USER_ACTION = SERVICE / "user_action.rs"
ADAPTER = SERVICE / "user_action_adapter.rs"
SERVER = SERVICE / "server.rs"
MOD = SERVICE / "mod.rs"


class Task3bProductionWiringContractTest(unittest.TestCase):
    def test_real_krunner_identity_policy_is_frozen(self):
        source = USER_ACTION.read_text(encoding="utf-8")
        self.assertIn(
            'pub const PRODUCTION_KRUNNER_EXECUTABLE: &str = "/usr/bin/krunner";',
            source,
        )
        self.assertIn(
            'pub const PRODUCTION_KRUNNER_CGROUP_FRAGMENT: &str = '
            '"/background.slice/plasma-krunner.service";',
            source,
        )
        self.assertIn("KRunnerRequesterVerifier::new(", source)
        self.assertIn("PRODUCTION_KRUNNER_EXECUTABLE", source)
        self.assertIn("PRODUCTION_KRUNNER_CGROUP_FRAGMENT", source)

    def test_production_boundary_uses_configured_adapter(self):
        source = USER_ACTION.read_text(encoding="utf-8")
        self.assertIn(
            "pub fn production_configured(event_bus: Arc<EventBus>)",
            source,
        )
        self.assertIn("BjarkiKdeApplicationLaunchAdapter", source)
        self.assertNotIn(
            "pub fn production_configured(event_bus: Arc<EventBus>) -> Self {\n"
            "        Self::production_unavailable()",
            source,
        )

        server = SERVER.read_text(encoding="utf-8")
        self.assertIn(
            "UserActionBoundary::production_configured(event_bus)",
            server,
        )
        bind_start = server.index("pub fn bind_default(event_bus: Arc<EventBus>)")
        bind_end = server.index("pub fn serve(", bind_start)
        self.assertNotIn("production_unavailable()", server[bind_start:bind_end])

        main = (ROOT / "crates" / "bear-runtime" / "src" / "main.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "SurfaceServer::bind_default(host.runtime().event_bus())",
            main,
        )

    def test_adapter_module_is_explicitly_wired(self):
        self.assertTrue(ADAPTER.is_file())
        module = MOD.read_text(encoding="utf-8")
        self.assertIn("pub mod user_action_adapter;", module)

    def test_adapter_path_is_fixed_user_local_libexec(self):
        source = ADAPTER.read_text(encoding="utf-8")
        self.assertIn(".local/libexec/bjarki/bjarki-kde-launch-adapter", source)
        self.assertIn("HOME", source)
        self.assertNotIn("BJARKI_KDE_LAUNCH_ADAPTER", source)

    def test_adapter_is_fixed_process_not_shell_or_dynamic_command(self):
        source = ADAPTER.read_text(encoding="utf-8")
        self.assertIn("std::process::Command", source)
        self.assertNotIn('Command::new("sh")', source)
        self.assertNotIn('Command::new("bash")', source)
        self.assertNotIn('arg("-c")', source)
        self.assertNotIn("shell", source.lower())
        self.assertIn("Stdio::piped()", source)

    def test_adapter_protocol_is_bounded_and_exact(self):
        source = ADAPTER.read_text(encoding="utf-8")
        for token in (
            "bjarki.kde.launch_adapter.request.v1",
            "bjarki.kde.launch_adapter.response.v1",
            '"resolve"',
            '"launch"',
            '"human_target"',
            '"application_id"',
        ):
            with self.subTest(token=token):
                self.assertIn(token, source)
        self.assertIn("4 * 1024", source)
        self.assertIn("Duration::from_secs", source)

    def test_task3a_external_request_contract_is_unchanged(self):
        protocol = (SERVICE / "user_action_protocol.rs").read_text(encoding="utf-8")
        self.assertIn(
            'pub const USER_ACTION_REQUEST_CONTRACT: &str = '
            '"bear.user_action.request.v1";',
            protocol,
        )
        self.assertIn(
            'pub const USER_ACTION_APPLICATION_LAUNCH: &str = '
            '"application.launch";',
            protocol,
        )
        for forbidden in (
            "human_approved",
            "source_surface",
            "executable",
            "argv",
            "environment",
            "cwd",
            "url",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, protocol)


if __name__ == "__main__":
    unittest.main()
