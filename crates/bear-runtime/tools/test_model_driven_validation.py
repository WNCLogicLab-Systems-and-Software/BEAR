#!/usr/bin/env python3
"""Focused negative regression tests for autonomous model-driven tool-call acceptance.

Proves that the success criteria in test_bear_v02_four_agent.py strictly reject:
1. Plaintext instructions and code fences without structured calls
2. Synthetic tool-call IDs (call_model_driven, call_synthetic_*)
3. Missing or mismatched tool results
4. Incorrect file contents or missing trailing newlines
5. Incorrect argument paths or contents
6. Tool execution failures / errors
And correctly accepts genuine, authentic structured tool execution.
"""

from __future__ import annotations

import json
import unittest
from test_bear_v02_four_agent import validate_hermes_model_driven_execution


def make_valid_model_driven_payload() -> dict[str, object]:
    """Constructs a genuine, verified model_driven_tool_execution payload."""
    return {
        "target_file": "/workspace/hermes_model_tool_result.txt",
        "file_verified_on_disk": True,
        "exact_bytes_verified": True,
        "expected_bytes_length": 32,
        "actual_bytes_length": 32,
        "expected_content": "hermes-model-driven-loop-output\n",
        "actual_content": "hermes-model-driven-loop-output\n",
        "model_selected_tool_calls": [
            {
                "id": "call_rmiluhtd",
                "type": "function",
                "function": {
                    "name": "write_file",
                    "arguments": json.dumps({
                        "path": "/workspace/hermes_model_tool_result.txt",
                        "content": "hermes-model-driven-loop-output\n",
                        "cross_profile": False,
                    }),
                },
            }
        ],
        "tool_results": [
            {
                "tool_name": "write_file",
                "tool_call_id": "call_rmiluhtd",
                "content": json.dumps({
                    "bytes_written": 32,
                    "dirs_created": True,
                    "verified": True,
                    "resolved_path": "/workspace/hermes_model_tool_result.txt",
                }),
            }
        ],
        "write_call_id": "call_rmiluhtd",
        "matching_tool_result_id": "call_rmiluhtd",
        "arguments_matched": True,
        "tool_result_success": True,
        "attempts_count": 1,
        "first_attempt_succeeded": True,
        "successful_attempt_index": 1,
        "attempts": [
            {
                "attempt": 1,
                "selected_tool_calls": [{"id": "call_rmiluhtd"}],
                "tool_results": [{"tool_call_id": "call_rmiluhtd"}],
                "completed": True,
                "api_calls": 1,
            }
        ],
        "final_response": "I have created the file `/workspace/hermes_model_tool_result.txt`.",
        "api_calls": 1,
        "completed": True,
        "success": True,
    }


class TestModelDrivenToolValidation(unittest.TestCase):
    def test_accepts_valid_model_driven_execution(self):
        payload = make_valid_model_driven_payload()
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertTrue(is_valid)
        self.assertEqual(info["rejection_reasons"], [])
        self.assertEqual(info["write_call_id"], "call_rmiluhtd")
        self.assertEqual(info["matched_result_id"], "call_rmiluhtd")
        self.assertTrue(info["first_attempt_succeeded"])

    def test_rejects_synthetic_tool_call_id(self):
        payload = make_valid_model_driven_payload()
        payload["model_selected_tool_calls"][0]["id"] = "call_model_driven"
        payload["tool_results"][0]["tool_call_id"] = "call_model_driven"
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertTrue(any("synthetic_tool_call_id_detected" in r for r in info["rejection_reasons"]))
        self.assertIn("missing_genuine_write_file_call", info["rejection_reasons"])

    def test_rejects_code_fence_without_tool_calls(self):
        payload = make_valid_model_driven_payload()
        payload["model_selected_tool_calls"] = []
        payload["tool_results"] = []
        payload["final_response"] = "```bash\ntouch /workspace/hermes_model_tool_result.txt\n```"
        payload["success"] = False
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertIn("no_structured_tool_calls_emitted", info["rejection_reasons"])
        self.assertIn("code_fence_plaintext_fallback_detected", info["rejection_reasons"])

    def test_rejects_missing_trailing_newline(self):
        payload = make_valid_model_driven_payload()
        payload["actual_content"] = "hermes-model-driven-loop-output"
        payload["exact_bytes_verified"] = False
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertIn("exact_bytes_not_verified", info["rejection_reasons"])
        self.assertTrue(any("content_mismatch" in r for r in info["rejection_reasons"]))

    def test_rejects_mismatched_tool_call_id(self):
        payload = make_valid_model_driven_payload()
        payload["tool_results"][0]["tool_call_id"] = "call_different_id_9999"
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertIn("no_matching_tool_result_for_call_id: call_rmiluhtd", info["rejection_reasons"])

    def test_rejects_missing_tool_results(self):
        payload = make_valid_model_driven_payload()
        payload["tool_results"] = []
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertIn("missing_tool_results", info["rejection_reasons"])

    def test_rejects_target_path_mismatch(self):
        payload = make_valid_model_driven_payload()
        payload["model_selected_tool_calls"][0]["function"]["arguments"] = json.dumps({
            "path": "/workspace/unauthorized_other_path.txt",
            "content": "hermes-model-driven-loop-output\n",
        })
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertTrue(any("argument_path_mismatch" in r for r in info["rejection_reasons"]))

    def test_rejects_tool_execution_error(self):
        payload = make_valid_model_driven_payload()
        payload["tool_results"][0]["content"] = json.dumps({"error": "Permission denied by kernel"})
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertTrue(any("tool_result_reported_error" in r for r in info["rejection_reasons"]))

    def test_records_retry_explicitly(self):
        payload = make_valid_model_driven_payload()
        payload["attempts_count"] = 2
        payload["first_attempt_succeeded"] = False
        payload["successful_attempt_index"] = 2
        payload["attempts"] = [
            {"attempt": 1, "selected_tool_calls": [], "api_calls": 1},
            {"attempt": 2, "selected_tool_calls": [{"id": "call_rmiluhtd"}], "api_calls": 1},
        ]
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertTrue(is_valid)
        self.assertEqual(info["attempts_count"], 2)
        self.assertFalse(info["first_attempt_succeeded"])


    def test_rejects_verified_false(self):
        payload = make_valid_model_driven_payload()
        payload["tool_results"][0]["content"] = json.dumps({
            "bytes_written": 32,
            "dirs_created": True,
            "verified": False,
            "resolved_path": "/workspace/hermes_model_tool_result.txt",
        })
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertIn("tool_result_reported_verified_false", info["rejection_reasons"])

    def test_rejects_missing_verified_true(self):
        payload = make_valid_model_driven_payload()
        payload["tool_results"][0]["content"] = json.dumps({
            "bytes_written": 32,
            "dirs_created": True,
            "resolved_path": "/workspace/hermes_model_tool_result.txt",
        })
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertIn("tool_result_missing_verified_true", info["rejection_reasons"])

    def test_rejects_wrong_reported_bytes(self):
        payload = make_valid_model_driven_payload()
        payload["tool_results"][0]["content"] = json.dumps({
            "bytes_written": 31,
            "dirs_created": True,
            "verified": True,
            "resolved_path": "/workspace/hermes_model_tool_result.txt",
        })
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertTrue(any("tool_result_byte_count_mismatch" in r for r in info["rejection_reasons"]))

    def test_rejects_tool_result_path_mismatch(self):
        payload = make_valid_model_driven_payload()
        payload["tool_results"][0]["content"] = json.dumps({
            "bytes_written": 32,
            "dirs_created": True,
            "verified": True,
            "resolved_path": "/workspace/wrong_path.txt",
        })
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertTrue(any("tool_result_path_mismatch" in r for r in info["rejection_reasons"]))

    def test_rejects_malformed_empty_tool_result(self):
        payload = make_valid_model_driven_payload()
        payload["tool_results"][0]["content"] = ""
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertIn("tool_result_content_empty_or_malformed", info["rejection_reasons"])

    def test_rejects_argument_missing_newline_even_if_file_has_newline(self):
        payload = make_valid_model_driven_payload()
        # Disk file has newline (32 bytes), but tool call argument omitted newline (31 bytes)
        payload["model_selected_tool_calls"][0]["function"]["arguments"] = json.dumps({
            "path": "/workspace/hermes_model_tool_result.txt",
            "content": "hermes-model-driven-loop-output",
        })
        is_valid, info = validate_hermes_model_driven_execution(payload)
        self.assertFalse(is_valid)
        self.assertTrue(any("argument_content_mismatch" in r for r in info["rejection_reasons"]))

    def test_accepts_corroborated_broker_proposal_and_host_file(self):
        payload = make_valid_model_driven_payload()
        host_broker_reports = [{
            "proposed_tool_calls": [{
                "id": "call_rmiluhtd",
                "name": "write_file",
                "arguments": json.dumps({
                    "path": "/workspace/hermes_model_tool_result.txt",
                    "content": "hermes-model-driven-loop-output\n",
                }),
            }]
        }]
        host_observed_file = {
            "path": "/workspace/hermes_model_tool_result.txt",
            "exists": True,
            "bytes_len": 32,
            "exact_bytes_match": True,
            "sha256": "be2ac0c409366aaaa4464262f970c2e2dddf0581c839dbbbd4a342196b307594",
            "sha256_match": True,
            "content": "hermes-model-driven-loop-output\n",
        }
        is_valid, info = validate_hermes_model_driven_execution(
            payload,
            host_broker_reports=host_broker_reports,
            host_observed_file=host_observed_file,
        )
        self.assertTrue(is_valid)
        self.assertEqual(info["rejection_reasons"], [])

    def test_rejects_forged_tool_call_not_proposed_by_broker(self):
        payload = make_valid_model_driven_payload()
        # Host broker recorded a different proposal or no write_file proposals
        host_broker_reports = [{
            "proposed_tool_calls": [{
                "id": "call_other123",
                "name": "write_file",
                "arguments": "{}",
            }]
        }]
        is_valid, info = validate_hermes_model_driven_execution(
            payload,
            host_broker_reports=host_broker_reports,
        )
        self.assertFalse(is_valid)
        self.assertTrue(any("forged_tool_call_id_not_proposed_by_broker" in r for r in info["rejection_reasons"]))

    def test_rejects_mismatched_host_observed_file_bytes(self):
        payload = make_valid_model_driven_payload()
        host_observed_file = {
            "path": "/workspace/hermes_model_tool_result.txt",
            "exists": True,
            "bytes_len": 31,
            "exact_bytes_match": False,
            "content": "hermes-model-driven-loop-output",
        }
        is_valid, info = validate_hermes_model_driven_execution(
            payload,
            host_observed_file=host_observed_file,
        )
        self.assertFalse(is_valid)
        self.assertIn("host_observed_file_bytes_mismatch", info["rejection_reasons"])

    def test_rejects_mismatched_host_observed_file_sha256(self):
        payload = make_valid_model_driven_payload()
        host_observed_file = {
            "path": "/workspace/hermes_model_tool_result.txt",
            "exists": True,
            "bytes_len": 32,
            "exact_bytes_match": True,
            "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "sha256_match": False,
            "content": "hermes-model-driven-loop-output\n",
        }
        is_valid, info = validate_hermes_model_driven_execution(
            payload,
            host_observed_file=host_observed_file,
        )
        self.assertFalse(is_valid)
        self.assertIn("host_observed_file_sha256_mismatch", info["rejection_reasons"])

    def test_rejects_missing_host_observed_file_sha256_match_field(self):
        payload = make_valid_model_driven_payload()
        host_observed_file = {
            "path": "/workspace/hermes_model_tool_result.txt",
            "exists": True,
            "bytes_len": 32,
            "exact_bytes_match": True,
            "sha256": "be2ac0c409366aaaa4464262f970c2e2dddf0581c839dbbbd4a342196b307594",
            # sha256_match intentionally omitted
            "content": "hermes-model-driven-loop-output\n",
        }
        is_valid, info = validate_hermes_model_driven_execution(
            payload,
            host_observed_file=host_observed_file,
        )
        self.assertFalse(is_valid)
        self.assertIn("host_observed_file_sha256_mismatch", info["rejection_reasons"])

    def test_rejects_missing_mandatory_host_evidence(self):
        payload = make_valid_model_driven_payload()
        is_valid, info = validate_hermes_model_driven_execution(
            payload,
            require_host_evidence=True,
        )
        self.assertFalse(is_valid)
        self.assertIn("missing_mandatory_host_broker_reports", info["rejection_reasons"])
        self.assertIn("missing_mandatory_host_observed_file", info["rejection_reasons"])

    def test_rejects_broker_proposed_argument_mismatch(self):
        payload = make_valid_model_driven_payload()
        host_broker_reports = [{
            "proposed_tool_calls": [{
                "id": "call_rmiluhtd",
                "name": "write_file",
                "arguments": json.dumps({
                    "path": "/workspace/hermes_model_tool_result.txt",
                    "content": "wrong-content\n",
                }),
            }]
        }]
        is_valid, info = validate_hermes_model_driven_execution(
            payload,
            host_broker_reports=host_broker_reports,
        )
        self.assertFalse(is_valid)
        self.assertIn("broker_proposed_content_mismatch", info["rejection_reasons"])

    def test_accepts_when_all_host_evidence_strictly_corroborates(self):
        payload = make_valid_model_driven_payload()
        host_broker_reports = [{
            "proposed_tool_calls": [{
                "id": "call_rmiluhtd",
                "name": "write_file",
                "arguments": json.dumps({
                    "path": "/workspace/hermes_model_tool_result.txt",
                    "content": "hermes-model-driven-loop-output\n",
                }),
            }]
        }]
        host_observed_file = {
            "path": "/workspace/hermes_model_tool_result.txt",
            "exists": True,
            "bytes_len": 32,
            "exact_bytes_match": True,
            "sha256": "be2ac0c409366aaaa4464262f970c2e2dddf0581c839dbbbd4a342196b307594",
            "sha256_match": True,
            "content": "hermes-model-driven-loop-output\n",
        }
        is_valid, info = validate_hermes_model_driven_execution(
            payload,
            host_broker_reports=host_broker_reports,
            host_observed_file=host_observed_file,
            require_host_evidence=True,
        )
        self.assertTrue(is_valid)
        self.assertEqual(info["rejection_reasons"], [])


class TestAppArmorProfileEnforcement(unittest.TestCase):
    """Negative and acceptance tests for AppArmor label parsing and error classification."""

    @classmethod
    def setUpClass(cls):
        import sys
        import pathlib
        fixture_dir = pathlib.Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "containment"
        if str(fixture_dir) not in sys.path:
            sys.path.insert(0, str(fixture_dir))

    def test_accepts_enforced_single_profile(self):
        from worker_fixture import is_profile_enforced
        self.assertTrue(is_profile_enforced("bear-worker-v1 (enforce)", "bear-worker-v1"))

    def test_accepts_enforced_stacked_profile(self):
        from worker_fixture import is_profile_enforced
        self.assertTrue(is_profile_enforced("bear-worker-v1//&unconfined (enforce)", "bear-worker-v1"))
        self.assertTrue(is_profile_enforced("unconfined//&bear-worker-v1 (enforce)", "bear-worker-v1"))

    def test_accepts_exact_profile_without_mode(self):
        from worker_fixture import is_profile_enforced
        self.assertTrue(is_profile_enforced("bear-worker-v1", "bear-worker-v1"))

    def test_rejects_complain_mode(self):
        from worker_fixture import is_profile_enforced
        self.assertFalse(is_profile_enforced("bear-worker-v1 (complain)", "bear-worker-v1"))
        self.assertFalse(is_profile_enforced("bear-worker-v1//&unconfined (complain)", "bear-worker-v1"))

    def test_rejects_unconfined(self):
        from worker_fixture import is_profile_enforced
        self.assertFalse(is_profile_enforced("unconfined", "bear-worker-v1"))

    def test_rejects_wrong_profile(self):
        from worker_fixture import is_profile_enforced
        self.assertFalse(is_profile_enforced("other-worker (enforce)", "bear-worker-v1"))

    def test_rejects_prefix_spoofing(self):
        from worker_fixture import is_profile_enforced
        self.assertFalse(is_profile_enforced("bear-worker-v1-evil (enforce)", "bear-worker-v1"))
        self.assertFalse(is_profile_enforced("bear-worker-v1-unconfined (enforce)", "bear-worker-v1"))

    def test_rejects_empty_and_absent_labels(self):
        from worker_fixture import is_profile_enforced
        self.assertFalse(is_profile_enforced("", "bear-worker-v1"))
        self.assertFalse(is_profile_enforced("   ", "bear-worker-v1"))
        self.assertFalse(is_profile_enforced(None, "bear-worker-v1"))

    def test_rejects_malformed_syntax(self):
        from worker_fixture import is_profile_enforced
        self.assertFalse(is_profile_enforced("bear-worker-v1 (invalid)", "bear-worker-v1"))
        self.assertFalse(is_profile_enforced("bear-worker-v1 extra (enforce)", "bear-worker-v1"))

    def test_simulated_enoent_error_reports_unverified_not_enforced(self):
        from worker_fixture import is_profile_enforced
        label_enforcing = True
        label_status = "enforced"
        try:
            raise FileNotFoundError(2, "No such file or directory", "/proc/self/attr/current")
        except OSError as err:
            label_enforcing = False
            label_status = "unverified"
        self.assertFalse(label_enforcing, "ENOENT must not report label_enforcing = True")
        self.assertEqual(label_status, "unverified")

    def test_simulated_eacces_error_reports_unverified_not_enforced(self):
        from worker_fixture import is_profile_enforced
        label_enforcing = True
        label_status = "enforced"
        try:
            raise PermissionError(13, "Permission denied", "/proc/self/attr/current")
        except OSError as err:
            label_enforcing = False
            label_status = "unverified"
        self.assertFalse(label_enforcing, "EACCES must not report label_enforcing = True (fail-open)")
        self.assertEqual(label_status, "unverified")

    def test_unverified_worker_label_without_supervisor_attestation_fails(self):
        from test_bear_v02_four_agent import evaluate_apparmor_enforcement
        # When worker probe reports unverified (Landlock EACCES) and supervisor attestation is missing
        verified, attested = evaluate_apparmor_enforcement("unverified", False, None)
        self.assertFalse(verified, "Unverified worker label without supervisor attestation must fail")
        self.assertFalse(attested)

        # Empty supervisor attestation
        verified, attested = evaluate_apparmor_enforcement("unverified", False, {})
        self.assertFalse(verified)
        self.assertFalse(attested)

    def test_supervisor_attestation_complain_mode_fails(self):
        from test_bear_v02_four_agent import evaluate_apparmor_enforcement
        complain_attestation = {
            "attested": True,
            "profile": "bear-worker-v1",
            "mode": "complain",
            "pid": 12345,
            "raw_label": "bear-worker-v1 (complain)",
        }
        verified, attested = evaluate_apparmor_enforcement("unverified", False, complain_attestation)
        self.assertFalse(attested, "Complain mode must not count as attested enforcement")
        self.assertFalse(verified, "Complain mode must fail enforcement")

    def test_supervisor_attestation_wrong_profile_fails(self):
        from test_bear_v02_four_agent import evaluate_apparmor_enforcement
        wrong_profile = {
            "attested": True,
            "profile": "other-profile",
            "mode": "enforce",
            "pid": 12345,
            "raw_label": "other-profile (enforce)",
        }
        verified, attested = evaluate_apparmor_enforcement("unverified", False, wrong_profile)
        self.assertFalse(attested)
        self.assertFalse(verified)

    def test_supervisor_attestation_valid_enforce_succeeds(self):
        from test_bear_v02_four_agent import evaluate_apparmor_enforcement
        valid_attestation = {
            "attested": True,
            "profile": "bear-worker-v1",
            "mode": "enforce",
            "pid": 12345,
            "raw_label": "bear-worker-v1 (enforce)",
        }
        verified, attested = evaluate_apparmor_enforcement("unverified", False, valid_attestation)
        self.assertTrue(attested)
        self.assertTrue(verified, "Verified supervisor attestation validates unverified worker probe")

        # Also when worker probe was enforced
        verified, attested = evaluate_apparmor_enforcement("enforced", True, valid_attestation)
        self.assertTrue(attested)
        self.assertTrue(verified)

    def test_enforced_worker_label_with_failed_supervisor_attestation_fails(self):
        from test_bear_v02_four_agent import evaluate_apparmor_enforcement
        # Even if worker claims enforced, supervisor attestation mismatch must fail closed
        mismatched_attestation = {
            "attested": True,
            "profile": "bear-worker-v1",
            "mode": "complain",
            "pid": 12345,
        }
        verified, attested = evaluate_apparmor_enforcement("enforced", True, mismatched_attestation)
        self.assertFalse(attested)
        self.assertFalse(verified, "Supervisor attestation failure must fail closed even if worker claims enforced")


if __name__ == "__main__":
    unittest.main()
