#!/usr/bin/env python3
"""Pure regression tests for fail-closed preflight classification, no host changes."""
import importlib.util
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("bear_v01_preflight", HERE / "bear_v01_preflight.py")
assert spec is not None and spec.loader is not None
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PreflightDecisionTest(unittest.TestCase):
    def test_empty_evidence_blocks(self):
        self.assertEqual(module.decision([]), "BLOCKED")

    def test_all_present_does_not_claim_security_acceptance(self):
        checks = [{"id": item, "state": "PASS"} for item in module.REQUIRED_CHECK_IDS]
        self.assertEqual(module.decision(checks), "PREREQUISITES_OBSERVED_NOT_SECURITY_ACCEPTED")

    def test_incomplete_or_duplicate_evidence_blocks(self):
        full = [{"id": item, "state": "PASS"} for item in module.REQUIRED_CHECK_IDS]
        self.assertEqual(module.decision(full[:-1]), "BLOCKED")
        self.assertEqual(module.decision(full + full[:1]), "BLOCKED")

    def test_missing_or_unknown_check_blocks(self):
        # Use every mandatory ID so the state check, not the incomplete-ID
        # guard, must reject the evidence.
        for state in ("BLOCKED", "UNKNOWN", "", "FAIL", None):
            with self.subTest(state=state):
                checks = [{"id": item, "state": "PASS"} for item in module.REQUIRED_CHECK_IDS]
                target = next(c for c in checks if c["id"] == "apparmor_profile_enforced")
                if state is None:
                    del target["state"]
                else:
                    target["state"] = state
                self.assertEqual(module.decision(checks), "BLOCKED")

    def test_unknown_id_cannot_replace_required_id(self):
        checks = [{"id": item, "state": "PASS"} for item in module.REQUIRED_CHECK_IDS]
        checks[0]["id"] = "unrecognized_check"
        self.assertEqual(module.decision(checks), "BLOCKED")

    def test_read_only_command_failure_is_not_success(self):
        ok, output = module.run_read_only(["/definitely/not/a/real/binary"])
        self.assertFalse(ok)
        self.assertEqual(output, "unavailable")

    def test_report_contains_nonacceptance_limits(self):
        # Do not run host inspect() in tests; only check exact release label.
        full = [{"id": item, "state": "PASS"} for item in module.REQUIRED_CHECK_IDS]
        self.assertEqual(module.decision(full), "PREREQUISITES_OBSERVED_NOT_SECURITY_ACCEPTED")


if __name__ == "__main__":
    unittest.main()
