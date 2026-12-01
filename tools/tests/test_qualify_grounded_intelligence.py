import json
import unittest

from tools import qualify_grounded_intelligence as harness


class TestQualifyGroundedIntelligence(unittest.TestCase):
    def test_build_surface_request_frame(self) -> None:
        raw = harness.build_surface_request("req-1", "What hardware is installed on my computer?")
        self.assertTrue(raw.endswith(b"\n"))
        obj = json.loads(raw.decode("utf-8"))
        self.assertEqual(obj["contract"], "bear.surface.request.v1")
        self.assertEqual(obj["request_id"], "req-1")
        self.assertEqual(obj["type"], "chat.submit")

    def test_validate_surface_response_fails_on_mismatched_id_or_missing_text(self) -> None:
        good = (
            json.dumps(
                {
                    "contract": "bear.surface.response.v1",
                    "request_id": "req-1",
                    "status": "ok",
                    "kind": "handled",
                    "text": "MACHINE PROFILE",
                }
            )
            + "\n"
        ).encode("utf-8")
        parsed = harness.validate_surface_response(good, "req-1", "ok", "handled", None, ["MACHINE PROFILE"])
        self.assertEqual(parsed["request_id"], "req-1")

        with self.assertRaises(AssertionError):
            harness.validate_surface_response(good, "req-2", "ok", "handled", None, ["MACHINE PROFILE"])

        with self.assertRaises(AssertionError):
            harness.validate_surface_response(good, "req-1", "ok", "handled", None, ["NOT PRESENT"])

    def test_validate_terminal_segments_detects_missing_evidence(self) -> None:
        stdout = "BEAR runtime online.\nbear> MACHINE PROFILE\nbear> BEAR shutting down.\n"
        res = harness.validate_terminal_segments(stdout, [("hardware.show", ["MACHINE PROFILE"], [])])
        self.assertEqual(len(res), 1)
        with self.assertRaises(AssertionError):
            harness.validate_terminal_segments(stdout, [("hardware.show", ["MISSING"], [])])

    def test_validate_unsupported_invocation_requires_exit_code_2(self) -> None:
        harness.validate_unsupported_invocation({"argv": ["x", "ai"], "exit_code": 2, "stderr": "err"})
        with self.assertRaises(AssertionError):
            harness.validate_unsupported_invocation({"argv": ["x", "ai"], "exit_code": 0, "stderr": "err"})


if __name__ == "__main__":
    unittest.main()
