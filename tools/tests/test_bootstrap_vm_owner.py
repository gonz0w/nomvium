# SPDX-License-Identifier: BSD-3-Clause
"""Host owner policy/actual child tests; no native OpenBSD acceptance."""
from fractions import Fraction
import importlib.util
import json
import math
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

    def test_fractional_epoch_keeps_original_deadline_and_cleanup_reserve(self):
        boundary = float(2**17 - 1800)
        epochs = (0.2, boundary + math.ulp(boundary), boundary + 3 * math.ulp(boundary))
        for created in epochs:
            rounded = created + 1800
            with self.subTest(created=created):
                clock = OWNER.BootstrapClock(created)
                self.assertLessEqual(Fraction(clock.deadline) - Fraction(created), 1800)
                self.assertEqual(math.floor(clock.deadline) - math.floor(created), 1800)
                self.assertGreaterEqual(Fraction(clock.deadline) - Fraction(clock.work_deadline), 20)
                self.assertGreater(clock.work_deadline, created)
                start = {"pid": 123, "owner_pid": 124, "controller_pid": 125,
                         "bootstrap_bound": True, "created_monotonic": created,
                         "deadline_monotonic": clock.deadline}
                self.assertTrue(OWNER.bootstrap_start_passed(start, 124, 125, created, created))
                self.assertFalse(OWNER.bootstrap_start_passed(
                    {**start, "deadline_monotonic": math.nextafter(clock.deadline, math.inf)},
                    124, 125, created, created))
                receipt = {"pid": 123, "returncode": -9, "teardown_verified": True,
                           "child_reaped": True, "bootstrap_bound": True, "expired": False,
                           "kill_error": None, "wait_error": None, "clock_error": None,
                           "absence_error": None, "absence_checks": 1, "deadline_met": True,
                           "created_monotonic": created, "deadline_monotonic": clock.deadline,
                           "finished_monotonic": clock.work_deadline}
                self.assertTrue(OWNER.bootstrap_teardown_passed(receipt))
                self.assertFalse(OWNER.bootstrap_teardown_passed(
                    {**receipt, "deadline_monotonic": math.nextafter(clock.deadline, math.inf)}))
                if Fraction(rounded) - Fraction(created) > 1800:
                    self.assertLess(clock.deadline, rounded)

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
                self.assertGreater(start['deadline_monotonic'], start['created_monotonic'])
                self.assertLessEqual(start['deadline_monotonic'] - start['created_monotonic'], 1800)
                os.kill(start['pid'], 0)
                process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0)
                result = json.loads(record.read_text())
                self.assertEqual(result['returncode'], -9)
                self.assertTrue(OWNER.bootstrap_teardown_passed(result))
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


class BootstrapHostEnvelopeTests(unittest.TestCase):
    """Actual host cleanup with injected clock faults; no native timing proof."""

    def test_invalid_or_unrepresentable_epoch_rejected_before_child_birth(self):
        for value in (float('nan'), float('inf'), -float('inf'), -1, 1e30):
            with self.subTest(value=value), mock.patch.object(OWNER.time, 'monotonic', return_value=value), \
                    mock.patch.object(OWNER.subprocess, 'Popen') as born:
                previous = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGINT, signal.SIGCHLD)}
                try:
                    with mock.patch.object(sys, 'argv', ['owner', '/unused', '--bootstrap-bound', '--', 'unused']):
                        with self.assertRaises(ValueError):
                            OWNER.main()
                    born.assert_not_called()
                finally:
                    for number, handler in previous.items():
                        signal.signal(number, handler)

    def test_later_rollback_and_nonfinite_observations_stay_failed(self):
        for invalid in (109, float('nan'), float('inf'), -float('inf')):
            with self.subTest(invalid=invalid):
                clock = OWNER.BootstrapClock(100)
                with mock.patch.object(OWNER.time, 'monotonic', side_effect=[110, invalid, 120, 121]):
                    self.assertEqual(clock.read(), 110)
                    self.assertIsNone(clock.read())
                    original = clock.error
                    self.assertEqual(clock.read(), 120)
                    self.assertEqual(clock.remaining(5, clock.deadline), 0)
                    self.assertEqual(clock.error, original)
                    self.assertEqual(clock.deadline, 1900)

    def test_remaining_clamps_to_original_absolute_bound(self):
        clock = OWNER.BootstrapClock(100)
        with mock.patch.object(OWNER.time, 'monotonic', side_effect=[1879.9, 1899.75, 1900, 1901]):
            self.assertAlmostEqual(clock.remaining(0.2, clock.work_deadline), 0.1)
            self.assertEqual(clock.remaining(5, clock.deadline), 0.25)
            self.assertEqual(clock.remaining(5, clock.deadline), 0)
            self.assertEqual(clock.remaining(5, clock.deadline), 0)
        self.assertEqual(clock.created, 100)
        self.assertEqual(clock.deadline, 1900)

    def actual_owner(self, mode):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            record, ready = work / 'owner.json', work / 'ready'
            created = time.monotonic()
            child = subprocess.Popen([sys.executable, '-c',
                'import time;from pathlib import Path;'
                f'Path({str(ready)!r}).write_text("ready");time.sleep(60)'],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                start_new_session=True)
            until = time.monotonic() + 5
            while not ready.exists() and time.monotonic() < until:
                time.sleep(0.01)
            if not ready.exists():
                os.killpg(child.pid, signal.SIGKILL)
                child.communicate(timeout=5)
                self.fail('host child did not reach its ready marker')
            current = [created + (1780 if mode == 'birth-expired' else 10)]
            timeouts = []
            class FixtureSelector:
                def register(self, *_args):
                    if mode == 'setup-expired':
                        current[0] = created + 1780
                def select(self, timeout):
                    timeouts.append(timeout)
                    if mode == 'rollback':
                        current[0] -= 1
                    elif mode == 'nan':
                        current[0] = float('nan')
                    elif mode == 'clock-error':
                        current[0] = None
                    elif mode == 'short-select':
                        current[0] = created + 1780
                    return [True]
                def close(self):
                    if mode == 'repaired-clock':
                        current[0] = created + 11
            def monotonic():
                if current[0] is None:
                    raise OSError(5, 'clock fixture')
                if mode == 'late-finish' and child.returncode is not None:
                    return created + 1800
                return current[0]
            if mode == 'short-select':
                current[0] = created + 1779.9
            if mode == 'repaired-clock':
                class RepairedSelector(FixtureSelector):
                    def select(self, timeout):
                        timeouts.append(timeout)
                        current[0] -= 1
                        return []
                selector = RepairedSelector
            else:
                selector = FixtureSelector
            try:
                clock = OWNER.BootstrapClock(created)
                with mock.patch.object(OWNER, 'time', SimpleNamespace(monotonic=monotonic, sleep=time.sleep)), \
                        mock.patch.object(OWNER.selectors, 'DefaultSelector', selector), \
                        mock.patch.object(OWNER.os, 'read', return_value=b''):
                    status = OWNER.own_bootstrap(child, record, clock, lambda: False, (os.getpid(), os.getppid()))
                result = json.loads(record.read_text())
                self.assertEqual(child.returncode, -9)
                self.assertTrue(result['child_reaped'])
                self.assertTrue(result['teardown_verified'])
                self.assertEqual(result['created_monotonic'], created)
                self.assertEqual(result['deadline_monotonic'], clock.deadline)
                with self.assertRaises(ProcessLookupError):
                    os.kill(child.pid, 0)
                self.assertIsNone(result['kill_error'])
                self.assertIsNone(result['wait_error'])
                return status, result, timeouts
            finally:
                if child.returncode is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=5)
                child.communicate(timeout=5)

    def test_actual_clock_faults_kill_reap_and_cannot_be_repaired(self):
        for mode in ('rollback', 'nan', 'clock-error', 'repaired-clock'):
            with self.subTest(mode=mode):
                status, result, _ = self.actual_owner(mode)
                self.assertEqual(status, 1)
                self.assertIsNotNone(result['clock_error'])
                self.assertFalse(result['deadline_met'])
                self.assertFalse(result['expired'])

    def test_actual_birth_setup_and_select_charge_original_window(self):
        for mode in ('birth-expired', 'setup-expired', 'short-select'):
            with self.subTest(mode=mode):
                status, result, timeouts = self.actual_owner(mode)
                self.assertEqual(status, 1)
                self.assertTrue(result['expired'])
                self.assertTrue(result['deadline_met'])
                self.assertIsNone(result['clock_error'])
                if mode == 'short-select':
                    self.assertEqual(len(timeouts), 1)
                    self.assertAlmostEqual(timeouts[0], 0.1)
                else:
                    self.assertFalse(timeouts)

    def test_actual_late_final_sample_cannot_pass_cleanup(self):
        status, result, _ = self.actual_owner('late-finish')
        self.assertEqual(status, 1)
        self.assertFalse(result['deadline_met'])
        self.assertIsNone(result['clock_error'])
        self.assertGreaterEqual(result['finished_monotonic'], result['deadline_monotonic'])

    def test_actual_normal_eof_passes_with_original_deadline(self):
        status, result, _ = self.actual_owner('eof')
        self.assertEqual(status, 0)
        self.assertTrue(result['deadline_met'])
        self.assertIsNone(result['clock_error'])
        self.assertFalse(result['expired'])

    def test_wait_and_absence_failures_preserve_uncertainty_without_resignal(self):
        from types import SimpleNamespace
        import errno
        for mode in ('wait-timeout', 'wait-error', 'absence-denied', 'kill-denied', 'deadline-exhausted'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                signals, waits = [], []
                clock = OWNER.BootstrapClock(100)
                child = SimpleNamespace(pid=123, returncode=None)
                def wait(timeout):
                    waits.append(timeout)
                    if mode == 'wait-timeout':
                        raise subprocess.TimeoutExpired('fixture', timeout)
                    if mode == 'wait-error':
                        raise OSError(errno.ECHILD, 'fixture')
                    child.returncode = -9
                child.wait = wait
                def killpg(pid, number):
                    self.assertEqual(pid, 123)
                    signals.append(number)
                    if number == signal.SIGKILL and mode == 'kill-denied':
                        raise PermissionError(errno.EPERM, 'fixture')
                    if number == 0:
                        if mode == 'absence-denied':
                            raise PermissionError(errno.EPERM, 'fixture')
                        raise ProcessLookupError(errno.ESRCH, 'fixture')
                record = Path(temporary) / 'owner.json'
                # Exhaustion is an explicit model premise, not an elapsed host run.
                now = 1900 if mode == 'deadline-exhausted' else 100
                with mock.patch.object(OWNER.time, 'monotonic', return_value=now), \
                        mock.patch.object(OWNER.os, 'killpg', side_effect=killpg):
                    status = OWNER.own_bootstrap(child, record, clock, lambda: True, (os.getpid(), os.getppid()))
                result = json.loads(record.read_text())
                self.assertEqual(status, 1)
                self.assertEqual(signals, [signal.SIGKILL, 0])
                self.assertEqual(waits, [0 if mode == 'deadline-exhausted' else 5])
                self.assertEqual(result['child_reaped'], mode not in ('wait-timeout', 'wait-error'))
                self.assertEqual(result['teardown_verified'], mode not in ('wait-timeout', 'wait-error', 'absence-denied'))
                self.assertEqual(result['deadline_met'], mode != 'deadline-exhausted')
                self.assertEqual(result['absence_checks'], 1)
                self.assertEqual(result['absence_error'], errno.EPERM if mode == 'absence-denied' else None)
                if mode in ('wait-timeout', 'wait-error'):
                    self.assertIsNotNone(result['wait_error'])
                if mode == 'kill-denied':
                    self.assertEqual(result['kill_error'], errno.EPERM)

    def test_current_receipt_rejects_missing_or_contradictory_host_evidence(self):
        import copy
        full = {'pid': 123, 'returncode': -9, 'teardown_verified': True,
                'child_reaped': True, 'bootstrap_bound': True, 'expired': False,
                'kill_error': None, 'wait_error': None, 'clock_error': None,
                'absence_error': None, 'absence_checks': 1,
                'deadline_met': True, 'created_monotonic': 100,
                'deadline_monotonic': 1900, 'finished_monotonic': 101}
        self.assertTrue(OWNER.bootstrap_teardown_passed(full))
        for key in full:
            bad = copy.deepcopy(full)
            del bad[key]
            with self.subTest(missing=key):
                self.assertFalse(OWNER.bootstrap_teardown_passed(bad))
        for key, value in [('pid', False), ('pid', 0), ('pid', -1), ('returncode', -9.0),
                           ('returncode', 0), ('absence_error', 1), ('absence_checks', False),
                           ('absence_checks', 0), ('absence_checks', 201), ('child_reaped', False), ('child_reaped', 1),
                           ('deadline_met', False), ('deadline_met', 1), ('clock_error', 'rollback'),
                           ('wait_error', 'timeout'), ('kill_error', 1), ('expired', True),
                           ('finished_monotonic', 99), ('finished_monotonic', 1900),
                           ('finished_monotonic', 1901), ('created_monotonic', -1),
                           ('deadline_monotonic', 1901)]:
            bad = copy.deepcopy(full)
            bad[key] = value
            with self.subTest(key=key, value=value):
                self.assertFalse(OWNER.bootstrap_teardown_passed(bad))
        for key in ('created_monotonic', 'deadline_monotonic', 'finished_monotonic'):
            for value in (None, False, '100', float('nan'), float('inf'), -float('inf'), 10**400):
                bad = copy.deepcopy(full)
                bad[key] = value
                with self.subTest(key=key, value=value):
                    self.assertFalse(OWNER.bootstrap_teardown_passed(bad))
        for bad in (None, [], False, {}):
            self.assertFalse(OWNER.bootstrap_teardown_passed(bad))

    def test_delayed_receipt_write_invalidates_owner_status_without_rewriting_facts(self):
        from types import SimpleNamespace
        import errno
        current = [100]
        receipt = Path('/model/receipt.json')
        originals = []
        def publish(path, value):
            if path == receipt:
                originals.append(value.copy())
                current[0] = 1900
        child = SimpleNamespace(pid=123, returncode=None)
        def wait(timeout):
            self.assertEqual(timeout, 5)
            child.returncode = -9
        child.wait = wait
        def killpg(_pid, number):
            if number == 0:
                raise ProcessLookupError(errno.ESRCH, 'fixture')
        clock = OWNER.BootstrapClock(100)
        with mock.patch.object(OWNER.time, 'monotonic', side_effect=lambda: current[0]), \
                mock.patch.object(OWNER.os, 'killpg', side_effect=killpg), \
                mock.patch.object(OWNER, 'write_bootstrap_record', side_effect=publish):
            status = OWNER.own_bootstrap(child, receipt, clock, lambda: True, (os.getpid(), os.getppid()))
        self.assertEqual(status, 1)
        # The record cannot self-certify its future publication. Consumers must
        # also require the independently observed owner exit status to be zero.
        self.assertTrue(originals[0]['deadline_met'])
        self.assertEqual(originals[0]['finished_monotonic'], 100)

    def test_stalled_absence_clock_has_a_poll_bound_and_no_signal_after_reap(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            child = SimpleNamespace(pid=123, returncode=None)
            def wait(timeout):
                self.assertEqual(timeout, 5)
                child.returncode = -9
            child.wait = wait
            signals = []
            record = Path(temporary) / 'owner.json'
            clock = OWNER.BootstrapClock(100)
            with mock.patch.object(OWNER.time, 'monotonic', return_value=100), \
                    mock.patch.object(OWNER.time, 'sleep') as sleeps, \
                    mock.patch.object(OWNER.os, 'killpg', side_effect=lambda _pid, number: signals.append(number)):
                self.assertEqual(OWNER.own_bootstrap(child, record, clock, lambda: True, (os.getpid(), os.getppid())), 1)
            result = json.loads(record.read_text())
            self.assertFalse(result['teardown_verified'])
            self.assertTrue(result['child_reaped'])
            self.assertEqual(result['absence_checks'], 200)
            self.assertEqual(signals, [signal.SIGKILL] + [0] * 200)
            self.assertEqual(sleeps.call_count, 200)
