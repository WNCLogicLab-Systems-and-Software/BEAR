import fcntl
import json
import os
import tempfile
import unittest
from pathlib import Path

from tools.recover_safe_mode import recover


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'state'
        self.root.mkdir(mode=0o700)
        self.state = dict(system_status='INITIALIZING', last_boot_time=1,
                          last_shutdown_time=0, uptime=0, shutdown_reason='',
                          recovery_mode='SAFE_MODE', clean_shutdown=False,
                          consecutive_crashes=3, total_completed_tasks=5,
                          total_failed_tasks=1, grants_issued=0, denied_requests=4)
        self.state_path = self.root / 'runtime_state.json'
        self.config_path = self.root / 'configuration.json'
        self.state_path.write_text(json.dumps(self.state))
        self.config_path.write_text(json.dumps(dict(auto_restart=True, safe_mode=False,
                                                   gpu_limit=90, max_parallel_tasks=8)))
        self.control = self.root / 'workspace_context.json'
        self.control.write_bytes(b'untouched')

    def test_inspection_and_confirmed_reset_preserve_evidence(self):
        before = self.state_path.read_bytes()
        config = self.config_path.read_bytes()
        self.assertEqual(recover(self.root)['status'], 'ELIGIBLE_NO_CHANGES')
        self.assertEqual(self.state_path.read_bytes(), before)
        self.assertEqual(len(list(self.root.iterdir())), 3)
        result = recover(self.root, True)
        backup = self.root / result['backup']
        self.assertEqual(backup.read_bytes(), before)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.state_path.read_bytes()), {**self.state, 'consecutive_crashes': 0})
        self.assertEqual(self.config_path.read_bytes(), config)
        self.assertEqual(self.control.read_bytes(), b'untouched')
        with self.assertRaises(ValueError):
            recover(self.root, True)

    def test_refuses_live_runtime_lock(self):
        fd = os.open(self.root, os.O_DIRECTORY | os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                recover(self.root, True)
        finally:
            os.close(fd)
        self.assertEqual(json.loads(self.state_path.read_bytes()), self.state)

    def test_refuses_operator_configured_safe_mode(self):
        self.config_path.write_text(json.dumps(dict(auto_restart=True, safe_mode=True,
                                                   gpu_limit=90, max_parallel_tasks=8)))
        with self.assertRaisesRegex(ValueError, 'operator-configured'):
            recover(self.root, True)
        self.assertEqual(json.loads(self.state_path.read_bytes()), self.state)

    def test_refuses_clean_or_below_threshold(self):
        for changes in ({'clean_shutdown': True}, {'consecutive_crashes': 2}, {'recovery_mode': 'NORMAL'}):
            with self.subTest(changes=changes):
                self.state_path.write_text(json.dumps({**self.state, **changes}))
                with self.assertRaises(ValueError):
                    recover(self.root, True)
                self.assertEqual(len(list(self.root.iterdir())), 3)

    def test_rejects_symlink_and_invalid_record(self):
        self.state_path.unlink()
        self.state_path.symlink_to(self.control)
        with self.assertRaises(OSError):
            recover(self.root, True)
        self.state_path.unlink()
        self.state_path.write_text('{"consecutive_crashes":3,"consecutive_crashes":4}')
        with self.assertRaises(ValueError):
            recover(self.root, True)
        self.assertEqual(self.control.read_bytes(), b'untouched')

    def test_missing_configuration_preserved(self):
        self.config_path.unlink()
        recover(self.root, True)
        self.assertFalse(self.config_path.exists())

    def test_rejects_relative_path_and_untrusted_root(self):
        with self.assertRaises(ValueError):
            recover(Path('state'), True)
        self.root.chmod(0o777)
        with self.assertRaises(ValueError):
            recover(self.root, True)


if __name__ == '__main__':
    unittest.main()
