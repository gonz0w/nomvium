# SPDX-License-Identifier: BSD-3-Clause
"""Actual patched source excerpts and additions, with portable library hooks."""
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


class InitialTimerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='nv-initial-timer-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.patch = (FIXTURES / 'udp-initial-timer.patch').read_text()
        for filename, target, marker in [('timer-types.inc', 'util/netevent.h', 'TYPES'),
                                         ('timer-implementation.inc', 'util/netevent.c', 'IMPLEMENTATION')]:
            text = additions(cls.patch, target)
            text = text.split('/* BEGIN NOMVIUM SERVICE ' + marker + ' */', 1)[1]
            text = text.split('/* END NOMVIUM SERVICE ' + marker + ' */', 1)[0]
            (cls.path / filename).write_text(text)
        cls.binary = cls.path / 'timer-test'
        result = subprocess.run(['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror',
                                 '-I', str(cls.path), '-I', str(ROOT / 'tools/native'),
                                 '-o', str(cls.binary), str(ROOT / 'tools/native/udp-initial-timer-test.c')],
                                capture_output=True, timeout=30, check=False)
        if result.returncode or result.stdout or result.stderr:
            raise AssertionError(f'Patched timer context compilation failed: {result.returncode} '
                                 f'{result.stdout!r} {result.stderr!r}')

    def run_fixture(self, mode):
        result = subprocess.run([str(self.binary), mode], capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        return result.stdout

    def check_vectors(self, data, expected):
        self.assertEqual(len(data), len(expected) * 128)
        # event, timer, arm, callback, parent, role, reason, result, service
        for index, (event, timer, arm, callback, parent, role, reason, result, service) in enumerate(expected):
            r = bytearray(128)
            r[:8] = b'NVUP' + bytes((1, event, role, reason))
            for offset, value in [(8, index + 1), (16, index + 1), (24, service),
                                  (40, timer), (48, arm), (56, callback), (64, parent)]:
                struct.pack_into('<Q', r, offset, value)
            struct.pack_into('<i', r, 88, -1)
            struct.pack_into('<i', r, 96, result)
            struct.pack_into('<I', r, 108, 1)
            self.assertEqual(data[index * 128:(index + 1) * 128], bytes(r))

    def test_disabled_untagged_allocation_never_armed_wrap_and_fault_paths(self):
        self.assertEqual(self.run_fixture('--selftest'), b'initial timer regression checks passed\n')

    def test_normal_initial_send_and_post_dispatch_cleanup(self):
        self.check_vectors(self.run_fixture('--normal'), [
            (1,0,0,0,0,0,0,0,1), (10,2,0,0,0,1,0,0,1),
            (12,2,1,0,0,1,0,0,1), (13,2,1,0,0,1,0,0,1),
            (16,2,1,3,0,1,0,1,1), (18,0,0,4,3,0,13,0,1),
            (19,0,0,4,3,0,13,0,1), (17,2,1,3,0,1,0,1,1),
            (14,2,1,0,0,1,0,0,1), (15,2,1,0,0,1,0,0,1),
            (11,2,1,0,0,1,0,0,1), (2,0,0,0,0,0,0,0,1)])

    def test_callback_deletes_timer_and_query_before_saved_returns(self):
        for mode in ['--deletion', '--send-failure']:
            with self.subTest(mode=mode):
                self.check_vectors(self.run_fixture(mode), [
                    (1,0,0,0,0,0,0,0,1), (10,2,0,0,0,1,0,0,1),
                    (12,2,1,0,0,1,0,0,1), (13,2,1,0,0,1,0,0,1),
                    (16,2,1,3,0,1,0,1,1), (18,0,0,4,3,0,13,0,1),
                    (14,2,1,0,4,1,0,0,1), (15,2,1,0,4,1,0,0,1),
                    (11,2,1,0,4,1,0,0,1), (2,0,0,0,4,0,0,0,1),
                    (19,0,0,4,3,0,13,0,1), (17,2,1,3,0,1,0,1,1)])

    def test_failed_add_delete_returns_and_rearm_generation(self):
        self.check_vectors(self.run_fixture('--rearm'), [
            (1,0,0,0,0,0,0,0,1), (10,2,0,0,0,1,0,0,1),
            (12,2,1,0,0,1,0,0,1), (13,2,1,0,0,1,0,0,1),
            (14,2,1,0,0,1,0,0,1), (15,2,1,0,0,1,0,-7,1),
            (12,2,2,0,0,1,0,0,1), (13,2,2,0,0,1,0,-9,1),
            (14,2,2,0,0,1,0,0,1), (15,2,2,0,0,1,0,-7,1),
            (11,2,2,0,0,1,0,0,1), (2,0,0,0,0,0,0,0,1)])

    def test_non_timeout_dispatch_is_explicit_and_does_not_call_callback(self):
        self.check_vectors(self.run_fixture('--rejected'), [
            (1,0,0,0,0,0,0,0,1), (10,2,0,0,0,1,0,0,1),
            (12,2,1,0,0,1,0,0,1), (13,2,1,0,0,1,0,0,1),
            (16,2,1,3,0,1,12,2,1), (17,2,1,3,0,1,12,2,1),
            (14,2,1,0,0,1,0,0,1), (15,2,1,0,0,1,0,0,1),
            (11,2,1,0,0,1,0,0,1), (2,0,0,0,0,0,0,0,1)])

    def test_same_timer_storage_reuse_keeps_original_dispatch_snapshot(self):
        data = self.run_fixture('--reuse')
        self.assertEqual(len(data), 18 * 128)
        expected = [(1,0,0,0,0,0,0,0,1), (10,2,0,0,0,1,0,0,1),
                    (12,2,1,0,0,1,0,0,1), (13,2,1,0,0,1,0,0,1),
                    (16,2,1,3,0,1,0,1,1), (14,2,1,0,3,1,0,0,1),
                    (15,2,1,0,3,1,0,0,1), (11,2,1,0,3,1,0,0,1),
                    (2,0,0,0,3,0,0,0,1), (1,0,0,0,3,0,0,0,4),
                    (10,5,0,0,3,1,0,0,4), (12,5,1,0,3,1,0,0,4),
                    (13,5,1,0,3,1,0,0,4), (17,2,1,3,0,1,0,1,1),
                    (14,5,1,0,0,1,0,0,4), (15,5,1,0,0,1,0,0,4),
                    (11,5,1,0,0,1,0,0,4), (2,0,0,0,0,0,0,0,4)]
        self.check_vectors(data, expected)

    def test_reviewed_patch_core_and_added_source_whitespace(self):
        m = json.loads((FIXTURES / 'udp-initial-timer.json').read_text())
        self.assertEqual(m['scope'], 'partial-initial-timer-v1')
        self.assertEqual(hashlib.sha256(self.patch.encode()).hexdigest(), m['patch_sha256'])
        self.assertEqual(hashlib.sha256((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()).hexdigest(), m['core_sha256'])
        self.assertEqual(hashlib.sha256((ROOT / 'tools/native/udp-initial-timer-context.h').read_bytes()).hexdigest(), m['context_sha256'])
        self.assertEqual(self.patch.count('--- a/'), 6)
        for line in self.patch.splitlines():
            if line.startswith('+') and not line.startswith('+++'):
                self.assertEqual(line[1:].rstrip(' \t'), line[1:])
                self.assertFalse(line[1:].startswith(' \t'))


if __name__ == '__main__':
    unittest.main()
