# SPDX-License-Identifier: BSD-3-Clause
"""Fixed construction transport and honest result aggregation, using real sockets."""
from contextlib import contextmanager
import copy
import importlib.util
import io
import json
from pathlib import Path
import socket
import threading
import tempfile
import time
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('bootstrap_construction_lab', TOOLS / 'bootstrap-construction-lab.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


@contextmanager
def pair():
    left, right = socket.socketpair()
    try:
        yield left, right
    finally:
        left.close()
        right.close()


class ConstructionTests(unittest.TestCase):
    def test_disk_digest_checks_original_deadline_between_fixed_chunks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'disk'
            path.write_bytes(b'x' * (256 << 10))
            calls = []
            def check():
                calls.append(1)
                if len(calls) == 2: raise LAB.ConstructionDeadline('controller')
            with self.assertRaises(LAB.ConstructionDeadline): LAB.digest(path, check)
            self.assertEqual(len(calls), 2)
            self.assertEqual(LAB.digest(path), LAB.hashlib.sha256(path.read_bytes()).hexdigest())

    def test_stage_trace_is_bounded_and_preserves_failed_preparation(self):
        log = io.StringIO()
        trace = LAB.StageTrace(log, 10, 20)
        with patch.object(LAB.time, 'monotonic', side_effect=[12, 14]):
            with self.assertRaisesRegex(OSError, 'fixture'):
                with trace.stage('media-preparation'):
                    raise OSError('fixture')
        rows = [json.loads(line) for line in log.getvalue().splitlines()]
        self.assertEqual(rows, [
            {'sequence': 1, 'stage': 'media-preparation', 'event': 'begin',
             'elapsed_seconds': 2, 'remaining_seconds': 8},
            {'sequence': 1, 'stage': 'media-preparation', 'event': 'failed',
             'elapsed_seconds': 4, 'error_type': 'OSError', 'deadline_limit': None}])
        with self.assertRaises(ValueError):
            with trace.stage('guest supplied\nname'): pass
        with patch.object(LAB.time, 'monotonic', return_value=21):
            for _ in range(63):
                with trace.stage('fixed-stage'): pass
            with self.assertRaises(ValueError):
                with trace.stage('over-bound'): pass
        self.assertEqual(len(log.getvalue().splitlines()), 128)
        self.assertEqual(json.loads(log.getvalue().splitlines()[-2])['remaining_seconds'], 0)

    def test_console_distinguishes_stage_and_original_controller_deadlines(self):
        for deadline, seconds, expected in [(100, 2, 'stage'), (2, 100, 'controller'), (2, 2, 'controller')]:
            with self.subTest(expected=expected), pair() as (left, _):
                serial = LAB.Serial(left, deadline, io.BytesIO())
                # The wait has not received data; reaching either exact boundary fails.
                with patch.object(LAB.time, 'monotonic', side_effect=[0, 0, 2]):
                    with self.assertRaises(LAB.ConstructionDeadline) as caught:
                        serial.expect(b'prompt', seconds=seconds)
                self.assertEqual(caught.exception.limit, expected)

    def test_late_prompt_is_retained_but_cannot_satisfy_original_deadline(self):
        with pair() as (left, right):
            transcript, journal = io.BytesIO(), io.StringIO()
            trace = LAB.StageTrace(journal, 0, 2)
            serial = LAB.Serial(left, 2, transcript, trace)
            right.sendall(b'late prompt')
            with patch.object(LAB.time, 'monotonic', side_effect=[0, 0, 0, 0, 0, 2, 2]):
                with self.assertRaises(LAB.ConstructionDeadline) as caught:
                    serial.expect(b'prompt', seconds=60, stage='patched-reboot')
            self.assertEqual(caught.exception.limit, 'controller')
            self.assertEqual(transcript.getvalue(), b'late prompt')
            self.assertEqual(serial.buffer, b'late prompt')
            rows = [json.loads(line) for line in journal.getvalue().splitlines()]
            self.assertEqual(rows[-1]['deadline_limit'], 'controller')
            self.assertNotIn('late prompt', journal.getvalue())
            self.assertEqual(rows[-1]['stage'], 'patched-reboot')

    def test_buffered_prompt_and_eof_cannot_bypass_deadline_or_failure_receipt(self):
        with pair() as (left, right):
            journal = io.StringIO()
            serial = LAB.Serial(left, 2, io.BytesIO(), LAB.StageTrace(journal, 0, 2))
            serial.buffer = b'prompt'
            with patch.object(LAB.time, 'monotonic', return_value=2):
                with self.assertRaises(LAB.ConstructionDeadline): serial.expect(b'prompt')
            self.assertEqual(serial.buffer, b'prompt')
            self.assertEqual(json.loads(journal.getvalue().splitlines()[-1])['deadline_limit'], 'controller')
            serial.buffer = b''
            right.close()
            with patch.object(LAB.time, 'monotonic', return_value=0):
                with self.assertRaises(EOFError): serial.expect(b'prompt', stage='boot-channel')
            self.assertEqual(json.loads(journal.getvalue().splitlines()[-1])['error_type'], 'EOFError')

    def test_progress_requires_complete_frames_across_every_fragment_boundary(self):
        marker, name = LAB.PROGRESS_MARKERS[0]
        for split in range(1, len(marker)):
            with self.subTest(split=split), pair() as (left, _):
                journal = io.StringIO()
                serial = LAB.Serial(left, 100, io.BytesIO(), LAB.StageTrace(journal, 0, 100))
                # Unframed command echo and repeated frames supply no extra events.
                serial.record_progress(marker.strip() + b' command echo')
                self.assertEqual(journal.getvalue(), '')
                serial.record_progress(marker[:split])
                self.assertEqual(journal.getvalue(), '')
                serial.record_progress(marker[split:])
                serial.record_progress(marker)
                rows = [json.loads(line) for line in journal.getvalue().splitlines()]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]['stage'], name)
                self.assertEqual(rows[0]['event'], 'guest-progress')
                self.assertLess(len(serial.progress_tail), max(len(m) for m, _ in LAB.PROGRESS_MARKERS))

    def test_progress_preserves_stream_order_and_does_not_restart_wait(self):
        with pair() as (left, right):
            journal, transcript = io.StringIO(), io.BytesIO()
            serial = LAB.Serial(left, 2, transcript, LAB.StageTrace(journal, 0, 2))
            # Reverse the declaration order to check actual byte ordering.
            data = LAB.PROGRESS_MARKERS[2][0] + LAB.PROGRESS_MARKERS[0][0] + b'prompt'
            right.sendall(data)
            with patch.object(LAB.time, 'monotonic', side_effect=[0, 0, 0, 0, 0, 1, 1, 2, 2]):
                with self.assertRaises(LAB.ConstructionDeadline):
                    serial.expect(b'prompt', stage='fixed-patch-stage')
            rows = [json.loads(line) for line in journal.getvalue().splitlines()]
            self.assertEqual([r['stage'] for r in rows if r['event'] == 'guest-progress'],
                             ['audit-input-copy-begin', 'patch-inputs-verified'])
            self.assertEqual(rows[-1]['deadline_limit'], 'controller')
            self.assertEqual(transcript.getvalue(), data)

    def test_complete_result_requires_actual_control_and_teardown(self):
        complete = {'install_status': '0', 'installer_completed': True, 'guest_halted': True, 'installer_relink_completed': True,
                    'media_unchanged': True, 'source_unchanged': True, 'firmware_unchanged': True,
                    'qemu_unchanged': True, 'candidate_unchanged': True, 'owner_returncode': 0,
                    'owner_pid': 124, 'controller_pid': 125,
                    'owner_launch_monotonic': 0.5, 'owner_start_observed_monotonic': 1.5,
                    'owner_start': {'pid': 123, 'owner_pid': 124, 'controller_pid': 125,
                                    'bootstrap_bound': True, 'created_monotonic': 1.0,
                                    'deadline_monotonic': 1801.0},
                    'teardown': {'pid': 123, 'owner_pid': 124, 'controller_pid': 125, 'child_reaped': True, 'deadline_met': True,
                                 'wait_error': None, 'clock_error': None, 'absence_error': None, 'absence_checks': 1, 'deadline_monotonic': 1801.0, 'bootstrap_bound': True, 'expired': False, 'kill_error': None,
                                 'returncode': -9, 'teardown_verified': True,
                                 'created_monotonic': 1.0, 'finished_monotonic': 10.0}}
        self.assertTrue(LAB.construction_passed(complete))
        for key, value in [('install_status', '1'), ('install_status', 0), ('installer_completed', False),
                           ('guest_halted', False), ('installer_relink_completed', False), ('media_unchanged', False), ('source_unchanged', False),
                           ('firmware_unchanged', False), ('candidate_unchanged', False), ('qemu_unchanged', False), ('owner_returncode', False),
                           ('owner_returncode', None), ('owner_returncode', 1), ('error', 'cancelled')]:
            failed = copy.deepcopy(complete)
            failed[key] = value
            with self.subTest(key=key, value=value): self.assertFalse(LAB.construction_passed(failed))
        for key, value in [('bootstrap_bound', False), ('expired', True), ('kill_error', 3),
                           ('returncode', 0), ('teardown_verified', False), ('finished_monotonic', 1801.1),
                           ('created_monotonic', 11), ('created_monotonic', False),
                           ('finished_monotonic', float('nan')), ('finished_monotonic', None)]:
            failed = copy.deepcopy(complete)
            failed['teardown'][key] = value
            with self.subTest(key=key): self.assertFalse(LAB.construction_passed(failed))
        for key in ('child_reaped', 'deadline_met', 'clock_error', 'wait_error', 'deadline_monotonic'):
            bad = copy.deepcopy(complete)
            del bad['teardown'][key]
            with self.subTest(missing=key): self.assertFalse(LAB.construction_passed(bad))
        for key, value in [('clock_error', 'rollback'), ('wait_error', 'timeout'),
                           ('child_reaped', False), ('deadline_met', False)]:
            bad = copy.deepcopy(complete)
            bad['teardown'][key] = value
            with self.subTest(key=key): self.assertFalse(LAB.construction_passed(bad))
        self.assertFalse(LAB.construction_passed({}))

    def test_serial_consumes_each_prompt_once_without_matching_command_echo(self):
        with pair() as (left, right):
            log = io.BytesIO()
            serial = LAB.Serial(left, time.monotonic() + 3, log)
            right.sendall(LAB.INSTALL_COMMAND + b'output\r\nNOMVIUM_INSTALL_STATUS:0\r\n# ')
            before = serial.expect(b'\r\nNOMVIUM_INSTALL_STATUS:')
            self.assertIn(LAB.INSTALL_COMMAND, before)
            self.assertEqual(serial.expect(b'\r\n'), b'0')
            serial.expect(b'# ')
            serial.send(b'halt\n')
            self.assertEqual(right.recv(100), b'halt\n')
            self.assertIn(b'output', log.getvalue())
            right.close()
            with self.assertRaises(EOFError): serial.expect(b'missing')

    def test_deadline_output_bound_and_incomplete_channel_fail(self):
        with pair() as (left, right):
            serial = LAB.Serial(left, time.monotonic() - 1, io.BytesIO())
            with self.assertRaises(TimeoutError): serial.send(b'anything')
        with pair() as (left, right):
            serial = LAB.Serial(left, time.monotonic() + 3, io.BytesIO())
            right.sendall(b'x' * 20)
            with patch.object(LAB, 'MAX_CONSOLE_BYTES', 16), self.assertRaises(ValueError):
                serial.expect(b'missing')

    def test_qmp_joins_fragmented_frames_events_and_matches_request_id(self):
        errors = []
        with pair() as (left, right):
            def server():
                try:
                    right.sendall(b'{"QMP":')
                    right.sendall(b'{}}\r\n')
                    with right.makefile('rb') as stream:
                        for name in ('qmp_capabilities', 'query-status'):
                            request = json.loads(stream.readline())
                            self.assertEqual(request['execute'], name)
                            right.sendall(b'{"event":"FIXTURE"}\r\n')
                            right.sendall(json.dumps({'return': {'status': 'paused'}, 'id': request['id']}).encode() + b'\r\n')
                except BaseException as error: errors.append(error)
            thread = threading.Thread(target=server)
            thread.start()
            qmp = LAB.QMP(left, time.monotonic() + 3)
            self.assertEqual(qmp.command('query-status'), {'status': 'paused'})
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors, errors)

    def test_qmp_errors_and_frame_bound_are_not_success(self):
        with pair() as (left, right):
            right.sendall(b'{"QMP":{}}\n{"id":1,"error":{"class":"fixture"}}\n')
            with self.assertRaises(ValueError): LAB.QMP(left, time.monotonic() + 3)
        with pair() as (left, right):
            right.settimeout(2)
            thread = threading.Thread(target=right.sendall, args=(b'x' * 65537,))
            thread.start()
            with self.assertRaises(ValueError): LAB.QMP(left, time.monotonic() + 3)
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())

    def test_fixed_vm_has_no_network_share_or_writable_input(self):
        command = LAB.qemu_command(Path('/fixed/qemu'), Path('/private/work'), Path('/private/socket'))
        self.assertIn('-no-user-config', command)
        self.assertIn('-nodefaults', command)
        self.assertEqual(command[command.index('-nic') + 1], 'none')
        drives = [command[i + 1] for i, item in enumerate(command) if item == '-drive']
        self.assertEqual(len(drives), 3)
        self.assertNotIn('readonly=on', drives[0])
        self.assertTrue(all('readonly=on' in d for d in drives[1:]))
        self.assertFalse(any(term in ' '.join(command) for term in ('hostfwd', 'fsdev', 'virtfs', 'bridge', 'ssh')))
