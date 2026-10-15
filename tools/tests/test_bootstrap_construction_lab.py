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
    def test_complete_result_requires_actual_control_and_teardown(self):
        complete = {'install_status': '0', 'installer_completed': True, 'guest_halted': True, 'installer_relink_completed': True,
                    'media_unchanged': True, 'source_unchanged': True, 'firmware_unchanged': True,
                    'qemu_unchanged': True, 'candidate_unchanged': True, 'owner_returncode': 0,
                    'teardown': {'bootstrap_bound': True, 'expired': False, 'kill_error': None,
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
