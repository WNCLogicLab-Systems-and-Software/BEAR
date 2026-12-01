"""Exercise the actual discovery helper against disposable test groups."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


RUNNER = Path(__file__).resolve().parents[1] / "run_unit_group.py"


class UnitGroupTests(unittest.TestCase):
    def run_group(self, source=None, missing=False):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            if source is not None:
                (directory / "test_fixture.py").write_text(source, encoding="utf-8")
            if missing:
                directory = directory / "missing"
            return subprocess.run(
                [sys.executable, str(RUNNER), str(directory), "test_*.py"],
                capture_output=True, text=True, timeout=10,
            )

    def test_pass(self):
        result = self.run_group("import unittest\nclass T(unittest.TestCase):\n"
                                "    def test_ok(self): self.assertTrue(True)\n")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_failure(self):
        result = self.run_group("import unittest\nclass T(unittest.TestCase):\n"
                                "    def test_bad(self): self.fail('fixture')\n")
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_import_error(self):
        result = self.run_group("raise ImportError('fixture')\n")
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_setup_error(self):
        result = self.run_group("import unittest\nclass T(unittest.TestCase):\n"
                                "    @classmethod\n"
                                "    def setUpClass(cls): raise RuntimeError('fixture')\n"
                                "    def test_ok(self): pass\n")
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_empty(self):
        result = self.run_group()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("No tests discovered", result.stderr)

    def test_all_skipped(self):
        result = self.run_group("import unittest\nclass T(unittest.TestCase):\n"
                                "    @unittest.skip('fixture')\n"
                                "    def test_skip(self): pass\n")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("No non-skipped tests", result.stderr)

    def test_missing_directory(self):
        result = self.run_group(missing=True)
        self.assertEqual(result.returncode, 2, result.stderr)


if __name__ == "__main__":
    unittest.main()
