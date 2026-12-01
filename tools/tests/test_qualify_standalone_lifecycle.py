import json
import tempfile
import unittest
from pathlib import Path

from tools import qualify_standalone_lifecycle as lifecycle


class TestQualifyStandaloneLifecycle(unittest.TestCase):
    def test_parse_sha256sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "SHA256SUMS.txt"
            p.write_text("deadbeef  bin/bear\ncafebabe *README.md\n", encoding="utf-8")
            parsed = lifecycle.parse_sha256sums(p)
            self.assertEqual(parsed, [("deadbeef", "bin/bear"), ("cafebabe", "README.md")])

    def test_verify_extracted_package_tree_detects_missing_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in lifecycle.REQUIRED_PACKAGE_ENTRIES:
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("ok", encoding="utf-8")
            prov = {"version": "0.2.0-dp1-alpha.1", "git_commit": "abc123"}
            (root / "PROVENANCE.json").write_text(json.dumps(prov), encoding="utf-8")
            rel_notes = root / "docs/release/RELEASE_NOTES_v0.2.0-dp1-alpha.1.md"
            rel_notes.write_text("notes", encoding="utf-8")

            digest = lifecycle.sha256_file(root / "README.md")
            (root / "SHA256SUMS.txt").write_text(f"{digest}  README.md\n", encoding="utf-8")

            res = lifecycle.verify_extracted_package_tree(root, expected_revision="abc123")
            self.assertEqual(res["version"], "0.2.0-dp1-alpha.1")

            (root / "README.md").write_text("tampered", encoding="utf-8")
            with self.assertRaises(AssertionError):
                lifecycle.verify_extracted_package_tree(root, expected_revision="abc123")

    def test_third_party_notices_tracks_resolved_sha2_and_license_texts(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        notices_path = repo_root / "THIRD_PARTY_NOTICES.md"
        text = notices_path.read_text(encoding="utf-8")

        self.assertIn("Project-owned B.E.A.R. material is licensed under PolyForm-Noncommercial-1.0.0", text)
        self.assertIn("PolyForm Noncommercial License 1.0.0", (repo_root / "LICENSE").read_text(encoding="utf-8"))
        self.assertIn("Required Notice: Copyright 2026 Austin Alan Bercaw-Bond", (repo_root / "NOTICE").read_text(encoding="utf-8"))
        self.assertIn("| `sha2` | `^0.10` | `0.10.9` |", text)
        self.assertIn("Apache License 2.0", text)
        self.assertIn("BSD 3-Clause License", text)
        self.assertIn("Unicode License v3", text)
        self.assertIn("MIT License", text)
        license_id = "PolyForm-Noncommercial-1.0.0"
        import tomllib
        manifest = tomllib.loads((repo_root / "crates/bear-runtime/Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(manifest["package"]["license"], license_id)
        sbom = json.loads((repo_root / "docs/legal/dependencies/sbom.cdx.json").read_text(encoding="utf-8"))
        self.assertEqual(sbom["metadata"]["component"]["licenses"], [{"license": {"id": license_id}}])
        self.assertIn("docs/legal/COMMERCIAL_LICENSING.md", lifecycle.REQUIRED_PACKAGE_ENTRIES)
        self.assertIn("separate grant", (repo_root / "docs/legal/COMMERCIAL_LICENSING.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
