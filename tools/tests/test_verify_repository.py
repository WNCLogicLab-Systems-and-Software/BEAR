"""Regression tests for the local gate runner; no real Cargo or host tests run."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest


RUNNER = Path(__file__).resolve().parents[1] / "verify_repository.sh"


class RepositoryGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        work = Path(self.temp.name)
        self.root = work / "repo"
        (self.root / "tools").mkdir(parents=True)
        shutil.copyfile(RUNNER, self.root / "tools/verify_repository.sh")
        (self.root / "crates/bear-runtime").mkdir(parents=True)
        (self.root / "crates/bear-runtime/Cargo.toml").write_text("")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "fixture")
        mock = work / "bin"
        mock.mkdir()
        self.log = work / "commands.log"
        for name in ("cargo", "python3"):
            executable = mock / name
            executable.write_text(
                '#!/bin/bash\nprintf "%s\\n" "$0 $*" >> "$MOCK_COMMAND_LOG"\n'
                'if [[ "$1" == check && "${FAIL_CHECK:-0}" == 1 ]]; then exit 42; fi\n'
                'exit 0\n'
            )
            executable.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{mock}:{os.environ['PATH']}",
                    "MOCK_COMMAND_LOG": str(self.log), "FAIL_CHECK": "0"}

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), *args], check=True,
                       capture_output=True, text=True, timeout=10)

    def run_gate(self, *args, failure=False):
        return subprocess.run(
            ["bash", str(self.root / "tools/verify_repository.sh"), *args],
            cwd=self.root.parent, env={**self.env, "FAIL_CHECK": str(int(failure))},
            capture_output=True, text=True, timeout=15,
        )

    def test_clean_all_gates_and_offline_clippy_flags(self):
        result = self.run_gate("--offline", "--clippy")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("gates_passed=9 gates_failed=0", result.stdout)
        self.assertIn("live_host_acceptance=NOT_RUN", result.stdout)
        commands = self.log.read_text().splitlines()
        self.assertEqual(len(commands), 9)
        for line in commands:
            if any(f"cargo {command} " in line for command in ("check", "test", "clippy")):
                self.assertIn("--locked --offline", line)
        self.assertNotIn("--ignored", "\n".join(commands))
        self.assertNotIn("test_bear_v02_four_agent.py", "\n".join(commands))

    def test_failure_is_reported_and_later_gates_still_run(self):
        result = self.run_gate(failure=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("gate=rust-check status=FAIL exit=42", result.stderr)
        self.assertIn("gates_passed=7 gates_failed=1", result.stdout)
        self.assertIn("gate=python-wiring-contracts status=PASS", result.stdout)

    def test_dirty_worktree_refused_by_default(self):
        (self.root / "untracked.txt").write_text("dirty")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2)
        self.assertIn("Refusing dirty worktree", result.stderr)
        self.assertFalse(self.log.exists())

    def test_dirty_development_requires_explicit_opt_in(self):
        (self.root / "untracked.txt").write_text("dirty")
        result = self.run_gate("--allow-dirty")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("development evidence only", result.stdout)

    def test_unknown_option_is_rejected(self):
        result = self.run_gate("--bogus")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Unknown argument", result.stderr)
        self.assertFalse(self.log.exists())

    def test_help_does_not_invoke_gates(self):
        result = self.run_gate("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Usage:", result.stdout)
        self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
