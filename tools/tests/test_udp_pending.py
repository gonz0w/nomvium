# SPDX-License-Identifier: BSD-3-Clause
"""Actual cumulative-patch pending bodies with independent portable payloads."""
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


class PendingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='nv-pending-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.patch = (FIXTURES / 'udp-pending.patch').read_text()
        for filename, target, marker in [('pending-types.inc', 'util/netevent.h', 'TYPES'),
                                         ('pending-implementation.inc', 'util/netevent.c', 'IMPLEMENTATION')]:
            text = additions(cls.patch, target)
            text = text.split('/* BEGIN NOMVIUM SERVICE ' + marker + ' */', 1)[1]
            text = text.split('/* END NOMVIUM SERVICE ' + marker + ' */', 1)[0]
            (cls.path / filename).write_text(text)
        text = additions(cls.patch, 'services/outside_network.c')
        start = text.index('\tsq->nv_service = 0;\n')
        end = text.index('\tsq->nv_attempt = 0;\n', start) + len('\tsq->nv_attempt = 0;\n')
        (cls.path / 'pending-service-init.inc').write_text(text[start:end])
        cls.binary = cls.path / 'pending-test'
        r = subprocess.run(['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror',
                            '-I', str(cls.path), '-I', str(ROOT / 'tools/native'), '-o', str(cls.binary),
                            str(ROOT / 'tools/native/udp-pending-test.c')],
                           capture_output=True, timeout=30, check=False)
        if r.returncode or r.stdout or r.stderr:
            raise AssertionError(f'Patched pending compilation failed: {r.returncode} {r.stdout!r} {r.stderr!r}')

    def run_fixture(self, mode):
        r = subprocess.run([str(self.binary), mode], capture_output=True, timeout=10, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, b'')
        return r.stdout

    def check_vectors(self, mode, expected):
        data = self.run_fixture(mode)
        self.assertEqual(len(data), 128 * len(expected))
        for i, fields in enumerate(expected):
            event, pending, attempt, reason = fields[:4]
            callback, parent = fields[4:] if len(fields) == 6 else (0, 0)
            r = bytearray(128)
            r[:8] = b'NVUP' + bytes((1, event, 0, reason))
            for offset, value in [(8, i + 1), (16, i + 1), (24, 1), (32, pending),
                                  (56, callback), (64, parent)]:
                struct.pack_into('<Q', r, offset, value)
            struct.pack_into('<i', r, 88, -1)
            struct.pack_into('<I', r, 104, attempt)
            struct.pack_into('<I', r, 108, 1)
            self.assertEqual(data[i * 128:(i + 1) * 128], bytes(r))

    def test_disabled_untagged_allocations_wrap_duplicate_fault_and_initialization(self):
        self.assertEqual(self.run_fixture('--selftest'), b'pending lifetime regression checks passed\n')

    def test_normal_pending_end_after_service_storage_is_freed(self):
        self.check_vectors('--normal', [(1,0,0,0),(3,2,1,0),(2,0,0,0),(4,2,1,0)])

    def test_queued_packet_copy_and_cleanup_after_service_retirement(self):
        self.check_vectors('--queued', [(1,0,0,0),(3,2,1,1),(2,0,0,0),(4,2,1,0)])

    def test_copy_and_send_failures_retire_pending_without_changing_native_failure(self):
        for mode, reason in [('--copy-failure', 1), ('--send-failure', 0)]:
            with self.subTest(mode=mode):
                self.check_vectors(mode, [(1,0,0,0),(3,2,1,reason),(4,2,1,0),(2,0,0,0)])

    def test_same_storage_reuse_allocates_new_pending_and_attempt(self):
        self.check_vectors('--reuse', [(1,0,0,0),(3,2,1,0),(4,2,1,0),
                                       (3,3,2,0),(4,3,2,0),(2,0,0,0)])

    def test_queue_middle_head_tail_removal_preserves_remaining_links(self):
        self.check_vectors('--queue-removal', [(1,0,0,0),(3,2,1,1),(3,3,2,1),(3,4,3,1),
                                               (4,3,2,0),(4,2,1,0),(4,4,3,0),(2,0,0,0)])

    def test_nested_retirement_retains_callback_ancestry_and_saved_return(self):
        self.check_vectors('--nested', [(1,0,0,0),(18,0,0,17,2,0),(3,3,1,0,0,2),
                                        (2,0,0,0,0,2),(4,3,1,0,0,2),(19,0,0,17,2,0)])

    def test_reviewed_patch_core_excerpt_and_added_whitespace(self):
        m = json.loads((FIXTURES / 'udp-pending.json').read_text())
        self.assertEqual(m['scope'], 'partial-pending-lifetime-v1')
        self.assertEqual(hashlib.sha256(self.patch.encode()).hexdigest(), m['patch_sha256'])
        for field, path in [('core_sha256', 'udp-probe-emitter.h'), ('context_sha256', 'udp-pending-context.h')]:
            self.assertEqual(hashlib.sha256((ROOT / 'tools/native' / path).read_bytes()).hexdigest(), m[field])
        self.assertEqual(self.patch.count('--- a/'), 6)
        for line in self.patch.splitlines():
            if line.startswith('+') and not line.startswith('+++'):
                self.assertEqual(line[1:].rstrip(' \t'), line[1:])
                self.assertFalse(line[1:].startswith(' \t'))


if __name__ == '__main__':
    unittest.main()
