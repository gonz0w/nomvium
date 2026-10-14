# SPDX-License-Identifier: BSD-3-Clause
"""Host owner policy/actual child tests; no native OpenBSD acceptance."""
import importlib.util
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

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

    def test_receipt_failure_after_birth_still_kills_and_reaps_child(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            ready = work / 'child-ready'
            record = work / 'missing' / 'receipt.json'
            real_popen = subprocess.Popen
            born = []
            code = ('import time; from pathlib import Path; '
                    f'Path({str(ready)!r}).write_text("ready"); time.sleep(60)')
            def capture(*args, **kwargs):
                child = real_popen(*args, **kwargs)
                born.append(child)
                until = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < until:
                    time.sleep(0.02)
                return child
            previous = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGINT, signal.SIGCHLD)}
            try:
                args = ['lab-supervisor.py', str(record), '--bootstrap-bound', '--',
                        sys.executable, '-c', code]
                with mock.patch.object(sys, 'argv', args), mock.patch.object(OWNER.subprocess, 'Popen', side_effect=capture):
                    with self.assertRaises(FileNotFoundError):
                        OWNER.main()
                self.assertEqual(len(born), 1)
                self.assertEqual(born[0].returncode, -9)
                with self.assertRaises(ProcessLookupError):
                    os.kill(born[0].pid, 0)
            finally:
                for n, handler in previous.items():
                    signal.signal(n, handler)
                for child in born:
                    if child.returncode is None:
                        try:
                            os.killpg(child.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        child.wait(timeout=5)

    def test_inherited_ignored_sigchld_retains_exact_child_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / 'owner.json'
            wrapper = ('import signal,sys,runpy; '
                       'signal.signal(signal.SIGCHLD,signal.SIG_IGN); '
                       'sys.argv=sys.argv[1:]; '
                       'runpy.run_path(sys.argv[0],run_name="__main__")')
            process = subprocess.Popen([sys.executable, '-c', wrapper,
                str(TOOLS / 'lab-supervisor.py'), str(record), '--bootstrap-bound', '--',
                sys.executable, '-c', 'import os;os._exit(37)'],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                until = time.monotonic() + 5
                while not record.with_suffix('.started.json').exists() and time.monotonic() < until:
                    time.sleep(0.02)
                self.assertTrue(record.with_suffix('.started.json').exists())
                # A terminal child must remain waitable even when its parent
                # entered with SIGCHLD ignored. Popen's ECHILD fallback is zero.
                time.sleep(0.15)
                process.communicate(timeout=10)
                result = json.loads(record.read_text())
                self.assertEqual(result['returncode'], 37)
                self.assertTrue(result['teardown_verified'])
                self.assertEqual(process.returncode, 1 if result['kill_error'] is not None else 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_selector_close_failure_still_kills_and_reaps_child(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / 'owner.json'
            wrapper = """import selectors,sys,runpy
base=selectors.DefaultSelector
class BrokenClose(base):
    def close(self):
        super().close()
        raise OSError(5,"selector close fixture")
selectors.DefaultSelector=BrokenClose
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name="__main__")
"""
            process = subprocess.run([sys.executable, '-c', wrapper,
                str(TOOLS / 'lab-supervisor.py'), str(record), '--bootstrap-bound', '--',
                sys.executable, '-c', 'import time;time.sleep(60)'],
                input=b'', capture_output=True, timeout=10)
            self.assertNotEqual(process.returncode, 0)
            self.assertIn(b'selector close fixture', process.stderr)
            result = json.loads(record.read_text())
            self.assertEqual(result['returncode'], -9)
            self.assertTrue(result['teardown_verified'])
            with self.assertRaises(ProcessLookupError):
                os.kill(result['pid'], 0)
