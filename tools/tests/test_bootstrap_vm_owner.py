# SPDX-License-Identifier: BSD-3-Clause
"""Host owner policy/actual child tests; no native OpenBSD acceptance."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

TOOLS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('bootstrap_vm_owner', TOOLS / 'lab-supervisor.py')
OWNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OWNER)


class BootstrapVMOwnerTests(unittest.TestCase):
    def test_fixed_expiry_reserves_teardown_without_renewal(self):
        self.assertFalse(OWNER.bootstrap_expired(100, 100))
        self.assertFalse(OWNER.bootstrap_expired(100, 1879.999))
        self.assertTrue(OWNER.bootstrap_expired(100, 1880))
        self.assertTrue(OWNER.bootstrap_expired(100, 1900))
        with self.assertRaises(ValueError):
            OWNER.bootstrap_expired(100, 99)

    def test_actual_unreaped_child_and_kill_before_wait_on_controller_eof(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            record = work / 'owner.json'
            ready = work / 'ready'
            code = ('import signal,time; from pathlib import Path; '
                    'signal.signal(signal.SIGTERM, signal.SIG_IGN); '
                    f'Path({str(ready)!r}).write_text("ready"); time.sleep(60)')
            process = subprocess.Popen([sys.executable, str(TOOLS / 'lab-supervisor.py'),
                str(record), '--bootstrap-bound', '--', sys.executable, '-c', code],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                until = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < until:
                    time.sleep(0.02)
                self.assertTrue(ready.exists())
                start = json.loads(record.with_suffix('.started.json').read_text())
                self.assertTrue(start['bootstrap_bound'])
                self.assertEqual(start['deadline_monotonic'] - start['created_monotonic'], 1800)
                os.kill(start['pid'], 0)
                process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0)
                result = json.loads(record.read_text())
                self.assertEqual(result['returncode'], -9)
                self.assertTrue(result['teardown_verified'])
                self.assertFalse(result['expired'])
                self.assertLess(result['finished_monotonic'], start['deadline_monotonic'])
                with self.assertRaises(ProcessLookupError):
                    os.kill(start['pid'], 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_early_exit_does_not_release_child_before_controller_teardown(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / 'owner.json'
            process = subprocess.Popen([sys.executable, str(TOOLS / 'lab-supervisor.py'),
                str(record), '--bootstrap-bound', '--', sys.executable, '-c', 'pass'],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                until = time.monotonic() + 5
                while not record.with_suffix('.started.json').exists() and time.monotonic() < until:
                    time.sleep(0.02)
                start = json.loads(record.with_suffix('.started.json').read_text())
                time.sleep(0.1)
                self.assertIsNone(process.poll())
                os.kill(start['pid'], 0)
                process.communicate(timeout=10)
                self.assertIn(process.returncode, (0, 1))
                result = json.loads(record.read_text())
                self.assertEqual(result['returncode'], 0)
                self.assertEqual(process.returncode, 1 if result['kill_error'] is not None else 0)
                self.assertTrue(result['teardown_verified'])
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
