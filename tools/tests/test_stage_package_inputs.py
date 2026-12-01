import csv
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


class TestStagePackageInputs(unittest.TestCase):
    def stage(self, source, destination, manifest):
        from tools.stage_package_inputs import stage
        return stage(source, destination, manifest)

    def fixture(self, root, rows):
        source = root / 'source'
        source.mkdir()
        manifest = root / 'files.tsv'
        with manifest.open('w') as f:
            writer = csv.writer(f, delimiter='\t', lineterminator='\n')
            writer.writerow(['source', 'destination'])
            writer.writerows(rows)
        return source, root / 'package', manifest

    def test_unlisted_private_document_is_not_staged(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, destination, manifest = self.fixture(Path(tmp), [('approved.md', 'docs/approved.md')])
            (source / 'approved.md').write_text('public')
            (source / 'private.md').write_text('not approved')
            self.stage(source, destination, manifest)
            self.assertEqual((destination / 'docs/approved.md').read_text(), 'public')
            self.assertEqual([p.relative_to(destination).as_posix() for p in destination.rglob('*') if p.is_file()], ['docs/approved.md'])

    def test_missing_input_refuses_before_copying_any_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, destination, manifest = self.fixture(Path(tmp), [('valid', 'valid'), ('missing', 'missing')])
            (source / 'valid').write_text('data')
            with self.assertRaises(ValueError):
                self.stage(source, destination, manifest)
            self.assertFalse((destination / 'valid').exists())

    def test_absolute_and_traversal_paths_refuse(self):
        for column in [0, 1]:
            for value in ['../outside', '/absolute', 'a/../outside', './file']:
                with self.subTest(column=column, value=value), tempfile.TemporaryDirectory() as tmp:
                    row = ['file', 'file']; row[column] = value
                    source, destination, manifest = self.fixture(Path(tmp), [row])
                    (source / 'file').write_text('data')
                    with self.assertRaises(ValueError):
                        self.stage(source, destination, manifest)
                    self.assertFalse((destination / 'file').exists())

    def test_duplicate_destination_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            source, destination, manifest = self.fixture(Path(tmp), [('one', 'same'), ('two', 'same')])
            (source / 'one').write_text('one'); (source / 'two').write_text('two')
            with self.assertRaises(ValueError):
                self.stage(source, destination, manifest)
            self.assertFalse((destination / 'same').exists())

    def test_symlinked_source_parent_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, destination, manifest = self.fixture(root, [('link/file', 'file')])
            outside = root / 'outside'; outside.mkdir(); (outside / 'file').write_text('private')
            (source / 'link').symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                self.stage(source, destination, manifest)

    def test_symlinked_destination_parent_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, destination, manifest = self.fixture(root, [('file', 'link/file')])
            (source / 'file').write_text('data')
            outside = root / 'outside'; outside.mkdir(); destination.mkdir()
            (destination / 'link').symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                self.stage(source, destination, manifest)
            self.assertFalse((outside / 'file').exists())

    def test_reviewed_real_inputs_keep_all_303_notices_and_exclude_private_docs(self):
        source = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / 'package'
            self.stage(source, destination, source / 'packaging/binary-files.tsv')
            notices = destination / 'docs/legal/dependencies/third-party-license-texts'
            files = [p for p in notices.rglob('*') if p.is_file()]
            self.assertEqual(len(files), 303)
            self.assertEqual(hashlib.sha256((notices / 'curve25519-dalek-5.0.0/ACKNOWLEDGEMENTS.md').read_bytes()).hexdigest(), '32e1c1a46afc28f996f7c3d83337f6b15669f56bbd4378f6a8942026563214df')
            self.assertEqual(hashlib.sha256((notices / 'uds_windows-1.2.1/THIRDPARTYNOTICES').read_bytes()).hexdigest(), '943312cc53d8eb84176f7b2a62568bf4fa0d9cf9d66713d7b0cafae0b2086f40')
            self.assertFalse((destination / 'docs/legal/OWNER_POLICY.md').exists())
            self.assertFalse((destination / 'docs/development/SYNCHRONIZATION.md').exists())
            self.assertTrue((source / 'tests/operator/prompts/bjarki.operator.v1.system.txt').is_file())

    def test_real_shell_staging_block_has_no_duplicate_copy(self):
        source = Path(__file__).resolve().parents[2]
        script = (source / 'tools/package_bear_dp1.sh').read_text()
        block = script.split('# 3. Stage documented distribution layout', 1)[1].split('cat << EOF > "${STAGING_DIR}/LIMITATIONS.md"', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            core = root / 'synthetic-bear'; init = root / 'synthetic-init'
            core.write_bytes(b'synthetic test fixture, not a release binary')
            init.write_bytes(b'synthetic test fixture, not a release binary')
            destination = root / 'dist/package'
            env = {**os.environ, 'REPO_ROOT': str(source), 'DIST_DIR': str(root / 'dist'),
                   'STAGING_DIR': str(destination), 'CORE_BIN': str(core), 'INIT_BIN': str(init)}
            result = subprocess.run(['bash', '-eu', '-c', block], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((destination / 'bin/bear').read_bytes(), core.read_bytes())
            self.assertTrue((destination / 'tools/recover_safe_mode.py').is_file())
            self.assertFalse((destination / 'docs/legal/OWNER_POLICY.md').exists())
