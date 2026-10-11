# SPDX-License-Identifier: BSD-3-Clause
"""Actual patched timer/pending bodies and independent full payload vectors."""
import hashlib
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from test_udp_service_patch import additions

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'


def service(event, parent=0, sid=1):
    return (event, 0, 0, sid, 0, 0, 0, 0, parent, 0, 0, 0)


def pending(event, parent=0, reason=0, sid=1, pid=2):
    return (event, 0, reason, sid, pid, 0, 0, 0, parent, 0, 0, 1)


def timer(event, role=2, arm=1, callback=0, parent=0, reason=0, result=0, duration=0, sid=1, pid=2, tid=3):
    return (event, role, reason, sid, pid, tid, arm, callback, parent, result, duration, 1)


def prefix(queued=False):
    records = [service(1), pending(3, reason=int(queued)), timer(10, arm=0)]
    if not queued:
        records += [timer(12, duration=376), timer(13, duration=376)]
    return records


def cleanup(role=2, arm=1, parent=0, sid=1, pid=2, tid=3, result=0):
    return [timer(14, role, arm, parent=parent, sid=sid, pid=pid, tid=tid),
            timer(15, role, arm, parent=parent, sid=sid, pid=pid, tid=tid, result=result),
            timer(11, role, arm, parent=parent, sid=sid, pid=pid, tid=tid),
            pending(4, parent, sid=sid, pid=pid)]


class ResponseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='nv-response-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.patch = (FIXTURES / 'udp-response.patch').read_text()
        for filename, target, marker in [('response-types.inc', 'util/netevent.h', 'TYPES'),
                                         ('response-implementation.inc', 'util/netevent.c', 'IMPLEMENTATION')]:
            text = additions(cls.patch, target)
            text = text.split('/* BEGIN NOMVIUM SERVICE ' + marker + ' */', 1)[1]
            text = text.split('/* END NOMVIUM SERVICE ' + marker + ' */', 1)[0]
            (cls.path / filename).write_text(text)
        cls.binary = cls.path / 'response-test'
        r = subprocess.run(['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-I', str(cls.path), '-I', str(ROOT / 'tools/native'), '-o', str(cls.binary),
                            str(ROOT / 'tools/native/udp-response-test.c')],
                           capture_output=True, timeout=30, check=False)
        if r.returncode or r.stdout or r.stderr:
            raise AssertionError(f'Patched response compilation failed: {r.returncode} {r.stdout!r} {r.stderr!r}')

    def run_fixture(self, mode):
        r = subprocess.run([str(self.binary), mode], capture_output=True, timeout=10, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, b'')
        return r.stdout

    def check_vectors(self, mode, expected):
        data = self.run_fixture(mode)
        self.assertEqual(len(data), 128 * len(expected))
        for i, (event, role, reason, sid, pid, tid, arm, callback, parent, result, duration, attempt) in enumerate(expected):
            r = bytearray(128)
            r[:8] = b'NVUP' + bytes((1, event, role, reason))
            for offset, value in [(8, i + 1), (16, i + 1), (24, sid), (32, pid),
                                  (40, tid), (48, arm), (56, callback), (64, parent)]:
                struct.pack_into('<Q', r, offset, value)
            struct.pack_into('<i', r, 88, -1)
            struct.pack_into('<i', r, 96, result)
            struct.pack_into('<I', r, 100, duration)
            struct.pack_into('<I', r, 104, attempt)
            struct.pack_into('<I', r, 108, 1)
            self.assertEqual(data[i * 128:(i + 1) * 128], bytes(r))

    def test_disabled_untagged_constructor_duration_role_wrap_fault_and_initial_paths(self):
        self.assertEqual(self.run_fixture('--selftest'), b'response timer regression checks passed\n')

    def test_expiry_and_waiting_list_skip_delay_preserve_saved_returns(self):
        records = prefix() + [timer(16, callback=4, result=1),
                              timer(18, callback=5, parent=4, reason=14, result=-2), service(2, parent=5)]
        records += cleanup(parent=5)
        records += [timer(19, callback=5, parent=4, reason=14), timer(17, callback=4, result=1)]
        for mode in ['--expiry', '--waiters']:
            with self.subTest(mode=mode):
                self.check_vectors(mode, records)

    def test_delay_role_rearm_and_cleanup_outlive_freed_service(self):
        records = prefix() + [timer(16, callback=4, result=1),
                              timer(18, callback=5, parent=4, reason=14, result=-2), service(2, parent=5),
                              timer(12, role=3, arm=2, parent=5, duration=500),
                              timer(13, role=3, arm=2, parent=5, duration=500),
                              timer(19, callback=5, parent=4, reason=14), timer(17, callback=4, result=1),
                              timer(16, role=3, arm=2, callback=6, result=1),
                              timer(18, role=3, arm=2, callback=7, parent=6, reason=15)]
        records += cleanup(role=3, arm=2, parent=7)
        records += [timer(19, role=3, arm=2, callback=7, parent=6, reason=15),
                    timer(17, role=3, arm=2, callback=6, result=1)]
        self.check_vectors('--delay', records)

    def test_nullable_interested_callback_after_service_free(self):
        records = prefix() + [service(2), timer(16, callback=4, result=1),
                              timer(18, callback=5, parent=4, reason=14, result=-2)]
        records += cleanup(parent=5)
        records += [timer(19, callback=5, parent=4, reason=14), timer(17, callback=4, result=1)]
        self.check_vectors('--no-interest', records)

    def test_queued_and_packet_copy_failure_retire_never_armed_timer_first(self):
        records = prefix(queued=True) + cleanup(arm=0) + [service(2)]
        for mode in ['--queued', '--copy-failure']:
            with self.subTest(mode=mode):
                self.check_vectors(mode, records)

    def test_actual_failed_library_returns_and_maximum_duration(self):
        records = prefix() + [timer(14), timer(15, result=-7), timer(12, arm=2, duration=60000),
                              timer(13, arm=2, result=-9, duration=60000)]
        records += cleanup(arm=2, result=-7) + [service(2)]
        self.check_vectors('--rearm', records)

    def test_non_timeout_dispatch_preserves_enabled_state_and_skips_callback(self):
        records = prefix() + [timer(16, callback=4, reason=12, result=2), timer(17, callback=4, reason=12, result=2)]
        self.check_vectors('--rejected', records + cleanup() + [service(2)])

    def test_one_millisecond_duration_and_implicit_rearm_cancellation(self):
        records = prefix() + [timer(14), timer(15), timer(12, arm=2, duration=1),
                              timer(13, arm=2, duration=1)]
        self.check_vectors('--minimum', records + cleanup(arm=2) + [service(2)])

    def test_same_pending_and_timer_storage_reused_before_saved_returns(self):
        records = prefix() + [service(2), timer(16, callback=4, result=1),
                              timer(18, callback=5, parent=4, reason=14, result=-2)]
        records += cleanup(parent=5)
        records += [service(1, parent=5, sid=6), pending(3, parent=5, sid=6, pid=7),
                    timer(10, arm=0, parent=5, sid=6, pid=7, tid=8),
                    timer(12, parent=5, duration=376, sid=6, pid=7, tid=8),
                    timer(13, parent=5, duration=376, sid=6, pid=7, tid=8),
                    timer(19, callback=5, parent=4, reason=14), timer(17, callback=4, result=1)]
        records += cleanup(sid=6, pid=7, tid=8) + [service(2, sid=6)]
        self.check_vectors('--reuse', records)

    def test_reviewed_patch_core_excerpt_and_added_whitespace(self):
        m = json.loads((FIXTURES / 'udp-response.json').read_text())
        self.assertEqual(m['scope'], 'partial-response-timers-v1')
        self.assertEqual(hashlib.sha256(self.patch.encode()).hexdigest(), m['patch_sha256'])
        for field, path in [('core_sha256', 'udp-probe-emitter.h'), ('context_sha256', 'udp-response-context.h')]:
            self.assertEqual(hashlib.sha256((ROOT / 'tools/native' / path).read_bytes()).hexdigest(), m[field])
        self.assertEqual(self.patch.count('--- a/'), 6)
        for line in self.patch.splitlines():
            if line.startswith('+') and not line.startswith('+++'):
                self.assertEqual(line[1:].rstrip(' \t'), line[1:])
                self.assertFalse(line[1:].startswith(' \t'))


if __name__ == '__main__':
    unittest.main()
