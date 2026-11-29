# SPDX-License-Identifier: BSD-3-Clause
"""Bounded private host records/launch binding; no native authority or timing proof."""
import copy
import errno
import importlib.util
import json
import os
from pathlib import Path
import random
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, TOOLS / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


OWNER = load('lineage_host_owner', 'lab-supervisor.py')
AUTHORITY = load('lineage_authority', 'bootstrap-authority-lab.py')
CONSTRUCTION = load('lineage_construction', 'bootstrap-construction-lab.py')
BOOT = load('lineage_boot', 'bootstrap-image-boot-lab.py')


def start_facts():
    return {'pid': 123, 'owner_pid': 124, 'controller_pid': 125, 'bootstrap_bound': True,
            'created_monotonic': 100.0, 'deadline_monotonic': 1900.0}


def complete_report():
    start = start_facts()
    return {'owner_pid': 124, 'controller_pid': 125, 'owner_returncode': 0,
            'owner_launch_monotonic': 99.0, 'owner_start_observed_monotonic': 101.0,
            'owner_start': start,
            'teardown': {**start, 'finished_monotonic': 102.0, 'child_reaped': True,
                         'teardown_verified': True, 'deadline_met': True, 'returncode': -9,
                         'expired': False, 'kill_error': None, 'clock_error': None,
                         'wait_error': None, 'absence_error': None, 'absence_checks': 1},
            'audit_passed': True, 'baseline_unchanged': True, 'source_unchanged': True,
            'install_status': '0', 'installer_completed': True, 'guest_halted': True,
            'installer_relink_completed': True, 'media_unchanged': True,
            'candidate_unchanged': True, 'firmware_unchanged': True, 'qemu_unchanged': True,
            'origin_passed': True, 'patch_status': '0', 'reboot_observed': True,
            'inputs_unchanged': True, 'aggregate_bound': True, 'disk_sealed': True,
            'aggregate_elapsed_seconds': 10}


class BootstrapLineageTests(unittest.TestCase):
    def test_all_three_controllers_require_held_launch_and_original_start(self):
        checks = (AUTHORITY.campaign_passed, CONSTRUCTION.construction_passed, BOOT.chain_passed)
        original = complete_report()
        for check in checks:
            self.assertTrue(check(original))
        mutations = []
        for key in ('owner_start', 'owner_pid', 'controller_pid', 'owner_launch_monotonic',
                    'owner_start_observed_monotonic'):
            bad = copy.deepcopy(original)
            del bad[key]
            mutations.append((key + '-missing', bad))
        for key, value in [('owner_pid', 126), ('controller_pid', 126), ('owner_pid', True),
                           ('owner_start', None), ('owner_start', []), ('owner_returncode', False),
                           ('owner_launch_monotonic', 101), ('owner_start_observed_monotonic', 99),
                           ('owner_start_observed_monotonic', 1879.999),
                           ('owner_cleanup_error', 'uncertain communication')]:
            bad = copy.deepcopy(original)
            bad[key] = value
            mutations.append((key + '-changed', bad))
        for part in ('owner_start', 'teardown'):
            for key, value in [('pid', 126), ('owner_pid', 126), ('controller_pid', 126),
                               ('created_monotonic', 101.0), ('deadline_monotonic', 1901.0),
                               ('bootstrap_bound', False)]:
                bad = copy.deepcopy(original)
                bad[part][key] = value
                mutations.append((part + '-' + key, bad))
        # A self-consistent final receipt cannot renew the captured original epoch.
        bad = copy.deepcopy(original)
        bad['teardown']['created_monotonic'] += 1
        bad['teardown']['deadline_monotonic'] += 1
        self.assertTrue(OWNER.bootstrap_teardown_passed(bad['teardown']))
        mutations.append(('final-epoch-renewed', bad))
        bad = copy.deepcopy(original)
        bad['teardown']['finished_monotonic'] = 100.5
        mutations.append(('cleanup-before-start-observation', bad))
        for label, bad in mutations:
            for check in checks:
                with self.subTest(mutation=label, controller=check.__module__):
                    self.assertFalse(check(bad))

    def test_start_facts_reject_invalid_types_order_and_instance_aliases(self):
        original = start_facts()
        self.assertTrue(OWNER.bootstrap_start_passed(original, 124, 125, 99, 101))
        for key in original:
            bad = original.copy()
            del bad[key]
            self.assertFalse(OWNER.bootstrap_start_passed(bad, 124, 125, 99, 101))
        for key, value in [('pid', 0), ('pid', True), ('pid', 124), ('pid', 125),
                           ('owner_pid', 125), ('controller_pid', 124), ('bootstrap_bound', 1),
                           ('created_monotonic', 98), ('deadline_monotonic', 1901)]:
            bad = original.copy()
            bad[key] = value
            with self.subTest(key=key, value=value):
                self.assertFalse(OWNER.bootstrap_start_passed(bad, 124, 125, 99, 101))
        for index in (2, 3, 4, 5):
            # Independently expected owner/controller/launch/observation arguments.
            for value in (None, False, -1, float('nan'), float('inf'), 10**400):
                args = [original, 124, 125, 99, 101]
                args[index - 1] = value
                with self.subTest(argument=index, value=value):
                    self.assertFalse(OWNER.bootstrap_start_passed(*args))
        bad = original.copy()
        bad['extra'] = 1
        self.assertFalse(OWNER.bootstrap_start_passed(bad, 124, 125, 99, 101))

    def test_private_record_publication_is_complete_exclusive_and_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'receipt.json'
            OWNER.write_bootstrap_record(path, start_facts())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertFalse(path.with_name(path.name + '.partial').exists())
            before = path.read_bytes()
            self.assertEqual(OWNER.read_bootstrap_record(path), start_facts())
            with self.assertRaises(FileExistsError):
                OWNER.write_bootstrap_record(path, {'replacement': True})
            self.assertEqual(path.read_bytes(), before)
            for bad in ({'too_large': 'x' * 4096}, {'nan': float('nan')}):
                target = path.with_name('bad.json')
                with self.assertRaises(ValueError):
                    OWNER.write_bootstrap_record(target, bad)
                self.assertFalse(target.exists())
            alias = path.with_name('alias')
            alias.symlink_to(path)
            with self.assertRaises(FileExistsError):
                OWNER.write_bootstrap_record(alias, {})
            self.assertEqual(path.read_bytes(), before)

    def test_reader_rejects_aliases_fifo_link_mode_and_changed_route(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'receipt.json'
            OWNER.write_bootstrap_record(path, start_facts())
            alias = root / 'alias'
            alias.symlink_to(path)
            with self.assertRaises(OSError): OWNER.read_bootstrap_record(alias)
            fifo = root / 'fifo'
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError): OWNER.read_bootstrap_record(fifo)
            with self.assertRaises(ValueError): OWNER.read_bootstrap_record(root)
            os.link(path, root / 'link')
            with self.assertRaises(ValueError): OWNER.read_bootstrap_record(path)
            (root / 'link').unlink()
            path.chmod(0o644)
            with self.assertRaises(ValueError): OWNER.read_bootstrap_record(path)
            path.chmod(0o600)
            original = path.read_bytes()
            real_read = os.read
            def replace(fd, count):
                data = real_read(fd, count)
                path.rename(root / 'original')
                OWNER.write_bootstrap_record(path, start_facts())
                return data
            with mock.patch.object(OWNER.os, 'read', side_effect=replace):
                with self.assertRaises(ValueError): OWNER.read_bootstrap_record(path)
            self.assertEqual((root / 'original').read_bytes(), original)

    def test_reader_rejects_oversize_empty_duplicate_nonfinite_and_incomplete_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'receipt.json'
            for data in (b'', b' ' * 4097, b'{', b'[]', b'null', b'\xff',
                         b'{"pid":123,"pid":124}', b'{"x":NaN}', b'{"x":Infinity}', b'{} trailing'):
                path.write_bytes(data)
                path.chmod(0o600)
                with self.subTest(data=data[:40]), self.assertRaises((ValueError, UnicodeError)):
                    OWNER.read_bootstrap_record(path)
            path.write_bytes(b'{}')
            with mock.patch.object(OWNER.os, 'read', return_value=b'{'):
                with self.assertRaises(ValueError): OWNER.read_bootstrap_record(path)

    def test_bounded_deterministic_record_mutations_keep_original_bytes(self):
        rng = random.Random(177200)
        source = json.dumps(start_facts()).encode('ascii')
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'receipt.json'
            for _ in range(512):
                data = bytearray(source)
                for _ in range(rng.randrange(1, 9)):
                    operation = rng.randrange(3)
                    index = rng.randrange(len(data) + 1)
                    if operation == 0 and index < len(data): del data[index]
                    elif operation == 1 and index < len(data): data[index] = rng.randrange(256)
                    else: data[index:index] = bytes([rng.randrange(256)])
                path.write_bytes(data)
                path.chmod(0o600)
                try:
                    value = OWNER.read_bootstrap_record(path)
                except (ValueError, UnicodeError, RecursionError):
                    pass
                else:
                    self.assertIs(type(value), dict)
                    if OWNER.bootstrap_start_passed(value, 124, 125, 99, 101):
                        self.assertEqual(value['owner_pid'], 124)
                        self.assertEqual(value['controller_pid'], 125)
                        self.assertLessEqual(value['deadline_monotonic'] - value['created_monotonic'], 1800)
                self.assertEqual(path.read_bytes(), data)

    def test_capture_rejects_dead_late_rollback_and_partial_without_retry(self):
        owner = SimpleNamespace(pid=124, poll=mock.Mock(return_value=None))
        for mode in ('dead', 'late', 'rollback', 'partial', 'mismatch'):
            with self.subTest(mode=mode):
                owner.poll.reset_mock()
                owner.poll.return_value = 1 if mode == 'dead' else None
                reads = [100, 130 if mode == 'late' else 99 if mode == 'rollback' else 101]
                start = start_facts()
                if mode == 'mismatch': start['owner_pid'] = 126
                with mock.patch.object(OWNER.time, 'monotonic', side_effect=reads), \
                        mock.patch.object(OWNER.os, 'getpid', return_value=125), \
                        mock.patch.object(OWNER, 'read_bootstrap_record', return_value=start) as reader:
                    if mode == 'partial': reader.side_effect = ValueError('partial')
                    with self.assertRaises((RuntimeError, TimeoutError, ValueError)):
                        OWNER.capture_bootstrap_start(owner, Path('/model/receipt.json'), 99, 129)
                    self.assertLessEqual(reader.call_count, 1)
        for until in (99, 130, float('inf'), float('nan')):
            with self.assertRaises(ValueError):
                OWNER.capture_bootstrap_start(owner, Path('/model/receipt.json'), 99, until)

    def test_capture_only_awaits_absence_with_unchanged_deadline_and_poll_cap(self):
        owner = SimpleNamespace(pid=124, poll=mock.Mock(return_value=None))
        with mock.patch.object(OWNER.time, 'monotonic', return_value=100), \
                mock.patch.object(OWNER.time, 'sleep') as sleeps, \
                mock.patch.object(OWNER, 'read_bootstrap_record', side_effect=FileNotFoundError) as reader:
            with self.assertRaises(TimeoutError):
                OWNER.capture_bootstrap_start(owner, Path('/model/receipt.json'), 99, 129)
            self.assertEqual(reader.call_count, 600)
            self.assertEqual(sleeps.call_count, 600)
        with mock.patch.object(OWNER.time, 'monotonic', side_effect=[100, 101, 102]), \
                mock.patch.object(OWNER.time, 'sleep') as sleeps, \
                mock.patch.object(OWNER.os, 'getpid', return_value=125), \
                mock.patch.object(OWNER, 'read_bootstrap_record', side_effect=[FileNotFoundError, start_facts()]) as reader:
            result = OWNER.capture_bootstrap_start(owner, Path('/model/receipt.json'), 99, 129)
            self.assertEqual(result['owner_start_observed_monotonic'], 102)
            self.assertEqual(result['owner_start'], start_facts())
            self.assertEqual(reader.call_count, 2)
            self.assertEqual(sleeps.call_count, 1)

    def test_uncertain_cleanup_and_malformed_final_receipt_stay_failed(self):
        for mode in ('timeout', 'interrupt', 'record', 'both'):
            with self.subTest(mode=mode):
                report = complete_report()
                owner = SimpleNamespace(returncode=None if mode in ('timeout', 'both') else 0,
                                        communicate=mock.Mock())
                if mode in ('timeout', 'both'):
                    owner.communicate.side_effect = subprocess.TimeoutExpired('owner', 25)
                elif mode == 'interrupt': owner.communicate.side_effect = KeyboardInterrupt('fixture')
                with mock.patch.object(OWNER, 'read_bootstrap_record', return_value=report['teardown']) as reader:
                    if mode in ('record', 'both'): reader.side_effect = ValueError('partial')
                    OWNER.collect_bootstrap_teardown(owner, Path('/model/receipt.json'), report)
                    reader.assert_called_once()
                owner.communicate.assert_called_once_with(timeout=25)
                self.assertIn('owner_cleanup_error', report)
                self.assertFalse(OWNER.bootstrap_owner_report_passed(report))
                self.assertTrue(report['teardown']['teardown_verified'])  # Earlier facts never repair failure.

    def test_actual_owner_launch_snapshot_and_teardown_remain_bound(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / 'owner.json'
            launched = time.monotonic()
            owner = subprocess.Popen([sys.executable, str(TOOLS / 'lab-supervisor.py'), str(record),
                '--bootstrap-bound', '--', sys.executable, '-c', 'import time;time.sleep(60)'],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                report = OWNER.capture_bootstrap_start(owner, record, launched, launched + 5)
                original = copy.deepcopy(report['owner_start'])
                self.assertEqual(original['owner_pid'], owner.pid)
                self.assertEqual(original['controller_pid'], os.getpid())
                os.kill(original['pid'], 0)
                # Later route contents do not replace the controller-held snapshot.
                start_path = record.with_suffix('.started.json')
                start_path.unlink()
                OWNER.write_bootstrap_record(start_path, {'replaced': True})
                OWNER.collect_bootstrap_teardown(owner, record, report)
                self.assertEqual(owner.returncode, 0)
                self.assertEqual(report['owner_start'], original)
                self.assertTrue(OWNER.bootstrap_owner_report_passed(report))
                with self.assertRaises(ProcessLookupError): os.kill(original['pid'], 0)
                self.assertEqual(OWNER.read_bootstrap_record(start_path), {'replaced': True})
                self.assertEqual(OWNER.read_bootstrap_record(record), report['teardown'])
            finally:
                if owner.poll() is None:
                    owner.communicate(timeout=10)  # EOF to the actual owner, never a copied child PID.

    def test_disappearing_after_open_is_failed_not_retried_as_unpublished(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'owner.started.json'
            OWNER.write_bootstrap_record(path, start_facts())
            real_read = os.read
            calls = []
            def disappear(fd, count):
                calls.append(count)
                result = real_read(fd, count)
                path.unlink()
                return result
            owner = SimpleNamespace(pid=124, poll=lambda: None)
            with mock.patch.object(OWNER.os, 'read', side_effect=disappear), \
                    mock.patch.object(OWNER.os, 'getpid', return_value=125), \
                    mock.patch.object(OWNER.time, 'monotonic', return_value=101), \
                    mock.patch.object(OWNER.time, 'sleep') as sleeps:
                with self.assertRaises(ValueError):
                    OWNER.capture_bootstrap_start(owner, Path(temporary) / 'owner.json', 99, 129)
                sleeps.assert_not_called()
                self.assertEqual(calls, [4097])

    def test_actual_failed_start_binding_still_tears_down_original_child(self):
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / 'owner.json'
            launched = time.monotonic()
            owner = subprocess.Popen([sys.executable, str(TOOLS / 'lab-supervisor.py'), str(record),
                '--bootstrap-bound', '--', sys.executable, '-c', 'import time;time.sleep(60)'],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                actual = OWNER.capture_bootstrap_start(owner, record, launched, launched + 5)
                corrupt = copy.deepcopy(actual['owner_start'])
                corrupt['owner_pid'] += 1
                with mock.patch.object(OWNER, 'read_bootstrap_record', return_value=corrupt):
                    with self.assertRaises(ValueError):
                        OWNER.capture_bootstrap_start(owner, record, launched, launched + 5)
                report = {'error': 'initial binding rejected'}
                OWNER.collect_bootstrap_teardown(owner, record, report)
                self.assertEqual(owner.returncode, 0)
                self.assertTrue(report['teardown']['teardown_verified'])
                self.assertFalse(OWNER.bootstrap_owner_report_passed(report))
                with self.assertRaises(ProcessLookupError): os.kill(actual['owner_start']['pid'], 0)
            finally:
                if owner.poll() is None: owner.communicate(timeout=10)

    def test_reader_rejects_foreign_owner_and_same_length_content_drift(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'owner.json'
            OWNER.write_bootstrap_record(path, start_facts())
            with mock.patch.object(OWNER.os, 'getuid', return_value=os.getuid() + 1):
                with self.assertRaises(ValueError): OWNER.read_bootstrap_record(path)
            real_read = os.read
            def alter(fd, count):
                original = real_read(fd, count)
                path.write_bytes(original.replace(b'123', b'126', 1))
                return original
            with mock.patch.object(OWNER.os, 'read', side_effect=alter):
                with self.assertRaises(ValueError): OWNER.read_bootstrap_record(path)
            self.assertEqual(json.loads(path.read_bytes())['pid'], 126)
