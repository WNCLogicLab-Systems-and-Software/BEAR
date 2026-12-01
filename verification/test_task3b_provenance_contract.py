from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Task3BProvenanceContractTest(unittest.TestCase):
    def test_successful_task3b_launch_publishes_canonical_application_event(self):
        source = (
            ROOT / "crates" / "bear-runtime" / "src" / "service" / "user_action.rs"
        ).read_text(encoding="utf-8")
        self.assertIn("RuntimeEvent::ApplicationLaunchSucceeded", source)
        self.assertIn("application: request.application_id.clone()", source)
        self.assertIn('"explicit-user-request"', source)

    def test_production_boundary_receives_runtime_event_bus(self):
        user_action = (
            ROOT / "crates" / "bear-runtime" / "src" / "service" / "user_action.rs"
        ).read_text(encoding="utf-8")
        server = (
            ROOT / "crates" / "bear-runtime" / "src" / "service" / "server.rs"
        ).read_text(encoding="utf-8")
        main = (ROOT / "crates" / "bear-runtime" / "src" / "main.rs").read_text(
            encoding="utf-8"
        )

        self.assertIn("event_bus", user_action)
        self.assertIn("production_configured(event_bus", server)
        self.assertIn("SurfaceServer::bind_default(host.runtime().event_bus())", main)

    def test_application_provenance_is_not_steam_only(self):
        source = (
            ROOT
            / "crates"
            / "bear-runtime"
            / "src"
            / "runtime"
            / "statememory_provenance_serialization.rs"
        ).read_text(encoding="utf-8")
        self.assertNotIn('application != "steam"', source)
        self.assertIn("canonical_application_identity", source)


if __name__ == "__main__":
    unittest.main()
