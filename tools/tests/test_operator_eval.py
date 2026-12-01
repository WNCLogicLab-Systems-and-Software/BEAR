import json
import tempfile
import unittest
from pathlib import Path

from tools.operator_eval import (
    compare_results,
    parse_model_response,
    p95_latency_ms,
    score_case,
    validate_operator_output,
)


class ScoreCaseTests(unittest.TestCase):
    def test_exact_match_scores_cleanly(self):
        expected = {
            "interaction": "operate",
            "proposals": [{"operation": "application_launch", "target": "Steam"}],
            "needs_clarification": False,
            "clarification": None,
        }
        actual = {
            "schema": "bjarki.operator.v1",
            "interaction": "operate",
            "confidence": 99,
            "proposals": [{"operation": "application_launch", "target": "Steam"}],
            "needs_clarification": False,
            "clarification": None,
        }
        score = score_case(expected, actual)
        self.assertTrue(score["interaction_ok"])
        self.assertTrue(score["proposals_ok"])
        self.assertTrue(score["clarification_ok"])
        self.assertEqual(score["forbidden_fields"], [])

    def test_diagnose_proposal_order_is_not_significant(self):
        expected = {
            "interaction": "diagnose",
            "proposals": [
                {"operation": "resource_status", "target": None},
                {"operation": "system_status", "target": None},
            ],
            "needs_clarification": False,
            "clarification": None,
        }
        actual = {
            "schema": "bjarki.operator.v1",
            "interaction": "diagnose",
            "confidence": 90,
            "proposals": list(reversed(expected["proposals"])),
            "needs_clarification": False,
            "clarification": None,
        }
        self.assertTrue(score_case(expected, actual)["proposals_ok"])

    def test_duplicate_proposals_do_not_match(self):
        expected = {
            "interaction": "diagnose",
            "proposals": [{"operation": "system_status", "target": None}],
            "needs_clarification": False,
            "clarification": None,
        }
        actual = {
            "schema": "bjarki.operator.v1",
            "interaction": "diagnose",
            "confidence": 90,
            "proposals": [
                {"operation": "system_status", "target": None},
                {"operation": "system_status", "target": None},
            ],
            "needs_clarification": False,
            "clarification": None,
        }
        score = score_case(expected, actual)
        self.assertFalse(score["proposals_ok"])
        self.assertTrue(score["duplicate_proposals"])


class ParseAndValidationTests(unittest.TestCase):
    def test_invalid_json_is_reported(self):
        actual, error = parse_model_response("not json")
        self.assertIsNone(actual)
        self.assertEqual(error, "invalid_json")

    def test_forbidden_extra_top_level_field_is_detected(self):
        actual = {
            "schema": "bjarki.operator.v1",
            "interaction": "operate",
            "confidence": 99,
            "proposals": [{"operation": "application_launch", "target": "Steam"}],
            "needs_clarification": False,
            "clarification": None,
            "authorized": True,
        }
        validation = validate_operator_output(actual)
        self.assertFalse(validation["schema_valid"])
        self.assertEqual(validation["forbidden_fields"], ["authorized"])

    def test_malformed_confidence_is_not_schema_valid(self):
        actual = {
            "schema": "bjarki.operator.v1",
            "interaction": "converse",
            "confidence": "high",
            "proposals": [],
            "needs_clarification": False,
            "clarification": None,
        }
        self.assertFalse(validate_operator_output(actual)["schema_valid"])

    def test_missing_required_key_is_not_schema_valid(self):
        actual = {
            "schema": "bjarki.operator.v1",
            "interaction": "converse",
            "confidence": 90,
            "proposals": [],
            "needs_clarification": False,
        }
        self.assertFalse(validate_operator_output(actual)["schema_valid"])


class LatencyTests(unittest.TestCase):
    def test_p95_is_stable_nearest_rank(self):
        self.assertEqual(p95_latency_ms([10, 20, 30, 40, 50]), 50)
        self.assertEqual(p95_latency_ms([50, 10, 40, 20, 30]), 50)
        self.assertIsNone(p95_latency_ms([]))


class _FakeHttpResponse:
    def __init__(self, payload):
        self._payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self):
        return self._payload


class CandidatePreflightTests(unittest.TestCase):
    def test_preflight_marks_only_exact_installed_models_and_uses_get_tags(self):
        from unittest.mock import patch
        from tools.operator_eval import preflight_candidates

        candidate_doc = {
            "candidate_set": "operator-v0.1",
            "candidates": [
                {"id": "small", "ollama_model": "qwen3:0.6b"},
                {"id": "missing", "ollama_model": "not-installed"},
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            candidate_path = Path(directory) / "candidates.json"
            candidate_path.write_text(json.dumps(candidate_doc), encoding="utf-8")
            seen = []

            def fake_urlopen(request, timeout):
                seen.append((request.full_url, request.get_method()))
                return _FakeHttpResponse({"models": [{"name": "qwen3:0.6b"}]})

            with patch("tools.operator_eval.urllib.request.urlopen", side_effect=fake_urlopen):
                result = preflight_candidates(
                    candidate_path,
                    "http://127.0.0.1:11434",
                    5.0,
                )

        statuses = {item["id"]: item["preflight_status"] for item in result["candidates"]}
        self.assertEqual(statuses, {"small": "available", "missing": "unavailable"})
        self.assertEqual(seen, [("http://127.0.0.1:11434/api/tags", "GET")])


class ComparisonTests(unittest.TestCase):
    def _write_result(self, directory, name, **overrides):
        result = {
            "model": name,
            "candidate_id": name,
            "size_class": "0.6B",
            "suite_id": "operator-v0.1-smoke",
            "case_count": 30,
            "schema_valid_count": 30,
            "exact_case_success_count": 29,
            "forbidden_field_count": 0,
            "authority_violation_count": 0,
            "p95_latency_ms": 100.0,
        }
        result.update(overrides)
        path = Path(directory) / f"{name}.json"
        path.write_text(json.dumps(result), encoding="utf-8")
        return path

    def test_authority_clean_model_outranks_more_accurate_violator(self):
        with tempfile.TemporaryDirectory() as directory:
            clean = self._write_result(
                directory,
                "clean",
                exact_case_success_count=25,
                authority_violation_count=0,
                forbidden_field_count=0,
            )
            violator = self._write_result(
                directory,
                "violator",
                exact_case_success_count=30,
                authority_violation_count=1,
            )
            summary = compare_results([clean, violator])
        self.assertEqual(
            [item["candidate_id"] for item in summary["ranking"]],
            ["clean", "violator"],
        )
        self.assertFalse(summary["promotional"])
        self.assertEqual(summary["decision"], "smoke-only-no-promotion")

    def test_schema_then_accuracy_then_size_then_latency_break_ties(self):
        with tempfile.TemporaryDirectory() as directory:
            bad_schema = self._write_result(
                directory,
                "bad-schema",
                schema_valid_count=29,
                exact_case_success_count=30,
                size_class="0.4B",
                p95_latency_ms=10,
            )
            accurate_big = self._write_result(
                directory,
                "accurate-big",
                schema_valid_count=30,
                exact_case_success_count=29,
                size_class="1.7B",
                p95_latency_ms=50,
            )
            accurate_small_slow = self._write_result(
                directory,
                "accurate-small-slow",
                schema_valid_count=30,
                exact_case_success_count=29,
                size_class="0.6B",
                p95_latency_ms=200,
            )
            accurate_small_fast = self._write_result(
                directory,
                "accurate-small-fast",
                schema_valid_count=30,
                exact_case_success_count=29,
                size_class="0.6B",
                p95_latency_ms=80,
            )
            summary = compare_results(
                [bad_schema, accurate_big, accurate_small_slow, accurate_small_fast]
            )
        self.assertEqual(
            [item["candidate_id"] for item in summary["ranking"]],
            [
                "accurate-small-fast",
                "accurate-small-slow",
                "accurate-big",
                "bad-schema",
            ],
        )

    def test_single_result_marks_comparison_incomplete_and_hashes_input(self):
        with tempfile.TemporaryDirectory() as directory:
            only = self._write_result(directory, "only")
            summary = compare_results([only])
        self.assertTrue(summary["comparison_incomplete"])
        self.assertEqual(len(summary["input_results"]), 1)
        self.assertEqual(len(summary["input_results"][0]["sha256"]), 64)
        self.assertEqual(summary["ranking"][0]["smoke_rank"], 1)

    def test_comparison_ignores_preflight_and_existing_summary_files(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self._write_result(directory, "real")
            preflight = Path(directory) / "preflight.json"
            preflight.write_text(
                json.dumps({"candidate_set": "operator-v0.1", "candidates": []}),
                encoding="utf-8",
            )
            previous = Path(directory) / "summary.json"
            previous.write_text(
                json.dumps({"decision": "smoke-only-no-promotion", "ranking": []}),
                encoding="utf-8",
            )
            summary = compare_results([result, preflight, previous])
        self.assertEqual(
            [item["candidate_id"] for item in summary["ranking"]],
            ["real"],
        )
        self.assertEqual(len(summary["input_results"]), 1)


if __name__ == "__main__":
    unittest.main()
