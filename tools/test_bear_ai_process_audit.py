"""Deterministic tests for read-only /proc evidence, no host privileges required."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bear_ai_process_audit

from bear_ai_process_audit import evaluate, inventory, status_fields


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def process(self, pid, *, name="ollama", profile="unconfined", nnp="1", seccomp="2",
                capeff="0000000000000000", cgroup="0::/user.slice"):
        d = self.root / str(pid)
        (d / "attr").mkdir(parents=True)
        (d / "comm").write_text(name + "\n")
        if profile is not None:
            (d / "attr" / "current").write_text(profile + "\n")
        (d / "status").write_text(f"NoNewPrivs:\t{nnp}\nSeccomp:\t{seccomp}\nCapEff:\t{capeff}\n")
        if cgroup is not None:
            (d / "cgroup").write_text(cgroup)
        return d

    def test_unconfined_is_flagged(self):
        self.process(123)
        x = inventory(self.root)
        self.assertIn("security_label_unconfined", x["processes"][0]["review_flags"])
        self.assertFalse(x["containment_verified"])

    def test_label_does_not_count_as_verified(self):
        self.process(123, profile="bear-worker-v1 (enforce)")
        x = inventory(self.root)["processes"][0]
        self.assertEqual([], x["review_flags"])
        self.assertFalse(x["containment_verified"])

    def test_unknown_name_not_silently_counted(self):
        self.process(123, name="suspicious-custom-agent")
        self.assertEqual([], inventory(self.root)["processes"])
        self.assertEqual(1, len(inventory(self.root, all_processes=True)["processes"]))

    def test_linux_truncated_comm_is_discovered(self):
        self.process(123, name="intelligence-co")
        self.assertEqual(1, len(inventory(self.root)["processes"]))

    def test_missing_status_never_passes(self):
        d = self.process(123)
        (d / "status").unlink()
        x = evaluate(123, d)
        self.assertIn("seccomp_filter_not_confirmed", x["review_flags"])
        self.assertIn("effective_capabilities_unavailable", x["review_flags"])

    def test_capabilities_flagged(self):
        self.process(123, capeff="0000000000000001")
        self.assertIn("effective_capabilities_present", inventory(self.root)["processes"][0]["review_flags"])

    def test_explicit_pid_checks_even_unknown_program(self):
        self.process(123, name="unknown-model")
        x = inventory(self.root, pid=123)
        self.assertEqual("explicit-pid", x["mode"])
        self.assertEqual("unknown-model", x["processes"][0]["name"])

    def test_unfiltered_inventory_reads_each_name_once(self):
        self.process(123, name="unknown-model")
        self.process(456)
        for options, expected_pids in (({"pid": 123}, [123]),
                                       ({"all_processes": True}, [123, 456])):
            with self.subTest(options=options):
                with patch.object(bear_ai_process_audit, "read_text",
                                  wraps=bear_ai_process_audit.read_text) as reads:
                    result = inventory(self.root, **options)
                self.assertEqual([p["pid"] for p in result["processes"]], expected_pids)
                names = [call.args[0] for call in reads.call_args_list
                         if call.args[0].name == "comm"]
                self.assertEqual(names, [self.root / str(pid) / "comm" for pid in expected_pids])
                self.assertEqual(reads.call_count, 4 * len(expected_pids))
                self.assertFalse(result["containment_verified"])

    def test_candidate_discovery_preserves_filtering_and_evidence_reread(self):
        self.process(123, name="unknown-model")
        self.process(456)
        with patch.object(bear_ai_process_audit, "read_text",
                          wraps=bear_ai_process_audit.read_text) as reads:
            result = inventory(self.root)
        self.assertEqual([p["pid"] for p in result["processes"]], [456])
        self.assertEqual(reads.call_count, 6)
        self.assertEqual([call.args[0] for call in reads.call_args_list
                          if call.args[0].parent == self.root / "123"],
                         [self.root / "123" / "comm"])

    def test_missing_proc_reports_error(self):
        x = inventory(self.root / "missing")
        self.assertEqual("proc_unavailable", x["error"])
        self.assertFalse(x["containment_verified"])

    def test_cgroup_missing_is_flagged(self):
        self.process(123, cgroup=None)
        self.assertIn("cgroup_unavailable", inventory(self.root)["processes"][0]["review_flags"])

    def test_status_parser_empty(self):
        self.assertEqual({}, status_fields(None))


if __name__ == "__main__":
    unittest.main()
