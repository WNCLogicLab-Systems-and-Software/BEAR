from __future__ import annotations

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "crates" / "bear-runtime" / "src" / "service"
USER_ACTION = SERVICE / "user_action.rs"
ADAPTER = SERVICE / "user_action_adapter.rs"
PROTOCOL = SERVICE / "user_action_protocol.rs"


class Task4WindowFocusWiringContractTest(unittest.TestCase):
    def test_window_focus_remains_on_existing_user_action_contract(self):
        protocol = PROTOCOL.read_text(encoding="utf-8")
        self.assertIn(
            'USER_ACTION_REQUEST_CONTRACT: &str = "bear.user_action.request.v1"',
            protocol,
        )
        self.assertIn(
            'USER_ACTION_WINDOW_FOCUS: &str = "window.focus"',
            protocol,
        )
        self.assertIn("window_id: Option<String>", protocol)

        for forbidden in (
            "bear.window_focus.request",
            "surface.request",
            "human_approved",
            "pid:",
            "caption:",
            "geometry:",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, protocol)

    def test_production_boundary_wires_fixed_window_adapter_for_read_and_effect(self):
        source = USER_ACTION.read_text(encoding="utf-8")
        self.assertIn("BjarkiKdeWindowFocusAdapter", source)
        self.assertIn(
            "boundary.window_resolver = Arc::new(BjarkiKdeWindowFocusAdapter::new())",
            source,
        )
        self.assertIn(
            "boundary.window_effect = Arc::new(BjarkiKdeWindowFocusAdapter::new())",
            source,
        )

    def test_window_adapter_path_is_fixed_and_not_request_controlled(self):
        source = ADAPTER.read_text(encoding="utf-8")
        self.assertIn(
            ".local/libexec/bjarki/bjarki-kde-window-adapter",
            source,
        )
        self.assertIn("WINDOW_ADAPTER_REQUEST_SCHEMA", source)
        self.assertIn("WINDOW_ADAPTER_RESPONSE_SCHEMA", source)
        self.assertNotIn("BJARKI_KDE_WINDOW_ADAPTER", source)

    def test_window_adapter_client_has_no_shell_escape_hatch(self):
        source = ADAPTER.read_text(encoding="utf-8")
        self.assertIn("std::process::Command::new(helper_path)", source)
        for forbidden in (
            'Command::new("sh")',
            'Command::new("bash")',
            'arg("-c")',
            '"command"',
            '"argv"',
            '"environment"',
            '"cwd"',
            '"url"',
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)

    def test_bear_preflight_checks_context_before_effect(self):
        source = USER_ACTION.read_text(encoding="utf-8")
        function_start = source.index("fn preflight_window_focus(")
        function_end = source.index("\n    }\n}\n\npub fn response_for_boundary_error", function_start)
        body = source[function_start:function_end]

        effect_pos = body.index(".window_effect")
        for required in (
            "resolved_window.window_id != window_id",
            "resolved_window.application_id != request.application_id",
            "!resolved_window.eligible",
            "same_activity",
            "same_desktop",
        ):
            with self.subTest(required=required):
                self.assertLess(body.index(required), effect_pos)

    def test_surface_contract_does_not_gain_focus_dispatch(self):
        protocol = (SERVICE / "protocol.rs").read_text(encoding="utf-8")
        self.assertNotIn("window.focus", protocol)


if __name__ == "__main__":
    unittest.main()
