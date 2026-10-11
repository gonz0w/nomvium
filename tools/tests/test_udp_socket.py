# SPDX-License-Identifier: BSD-3-Clause
"""Actual socket-binding bodies; independent complete portable payload vectors."""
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


class SocketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='nv-socket-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.patch = (FIXTURES / 'udp-socket.patch').read_text()
        for filename, target, marker in [('socket-types.inc', 'util/netevent.h', 'TYPES'),
                                         ('socket-implementation.inc', 'util/netevent.c', 'IMPLEMENTATION')]:
            text = additions(cls.patch, target).split('/* BEGIN NOMVIUM SERVICE ' + marker + ' */', 1)[1]
            (cls.path / filename).write_text(text.split('/* END NOMVIUM SERVICE ' + marker + ' */', 1)[0])
        cls.binaries = []
        for explicit in [True, False]:
            binary = cls.path / ('socket-explicit' if explicit else 'socket-implicit')
            flags = [] if explicit else ['-DDISABLE_EXPLICIT_PORT_RANDOMISATION']
            r = subprocess.run(['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror', *flags,
                                '-I', str(cls.path), '-I', str(ROOT / 'tools/native'), '-o', str(binary),
                                str(ROOT / 'tools/native/udp-socket-test.c')],
                               capture_output=True, timeout=30, check=False)
            if r.returncode or r.stdout or r.stderr:
                raise AssertionError(f'Patched socket compilation failed: {r.returncode} {r.stdout!r} {r.stderr!r}')
            cls.binaries.append(binary)

    def run_fixture(self, mode, index=0):
        r = subprocess.run([str(self.binaries[index]), mode], capture_output=True, timeout=10, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, b'')
        return r.stdout

    def check_vectors(self, mode, expected, index=0):
        data = self.run_fixture(mode, index)
        self.assertEqual(len(data), len(expected) * 128)
        for i, (event, socket, fd, case, parent) in enumerate(expected):
            r = bytearray(128)
            r[:8] = b'NVUP' + bytes((1, event, 0, 0))
            for offset, value in [(8, i + 1), (16, i + 1), (64, parent), (80, socket)]:
                struct.pack_into('<Q', r, offset, value)
            struct.pack_into('<i', r, 88, fd)
            struct.pack_into('<I', r, 108, case)
            self.assertEqual(data[i * 128:(i + 1) * 128], bytes(r))

    def test_failure_retry_disabled_untagged_ancestry_wrap_clock_trace_paths(self):
        for index in [0, 1]:
            with self.subTest(index=index):
                self.assertEqual(self.run_fixture('--selftest', index), b'socket binding regression checks passed\n')

    def test_open_and_last_use_close_preserve_exact_binding(self):
        for index in [0, 1]:
            self.check_vectors('--single', [(5, 2, 41, 1, 0), (6, 2, 41, 1, 0)], index)

    def test_reused_same_object_and_fd_receive_fresh_generation(self):
        for index in [0, 1]:
            self.check_vectors('--reuse', [(5, 2, 41, 1, 0), (6, 2, 41, 1, 0),
                                           (5, 3, 41, 1, 0), (6, 3, 41, 1, 0)], index)

    def test_transient_in_use_retries_preserve_native_selection(self):
        for index in [0, 1]:
            self.check_vectors("--retry", [(5, 2, 41, 1, 0), (6, 2, 41, 1, 0)], index)

    def test_actual_fd_zero_is_present_in_socket_records(self):
        for index in [0, 1]:
            self.check_vectors("--zero", [(5, 2, 0, 1, 0), (6, 2, 0, 1, 0)], index)

    def test_shared_socket_retires_only_on_final_use(self):
        self.check_vectors('--shared', [(5, 2, 41, 1, 0), (6, 2, 41, 1, 0)])

    def test_cleanup_uses_no_retired_service_ancestry(self):
        for index in [0, 1]:
            self.check_vectors('--retired', [(5, 2, 41, 1, 0), (6, 2, 41, 1, 0)], index)

    def test_listening_failure_does_not_infer_event_registration(self):
        for index in [0, 1]:
            self.check_vectors('--event-failure', [(5, 2, 41, 1, 0), (6, 2, 41, 1, 0)], index)

    def test_full_shutdown_active_ipv4_ipv6_and_untagged_unused(self):
        for index in [0, 1]:
            self.check_vectors('--shutdown', [(5, 3, 41, 2, 0), (5, 4, 42, 2, 0),
                                              (6, 3, 41, 2, 0), (6, 4, 42, 2, 0)], index)

    def test_nested_callback_parent_is_copied_without_socket_ancestry(self):
        for index in [0, 1]:
            data = self.run_fixture('--nested', index)
            self.assertEqual(len(data), 4 * 128)
            expected = []
            for i, event in enumerate([18, 5, 6, 19]):
                r = bytearray(128)
                r[:8] = b'NVUP' + bytes((1, event, 0, 17 if event in [18, 19] else 0))
                for offset, value in [(8, i + 1), (16, i + 1)]:
                    struct.pack_into('<Q', r, offset, value)
                struct.pack_into('<I', r, 108, 3)
                if event in [18, 19]:
                    struct.pack_into('<Q', r, 24, 77)
                    struct.pack_into('<Q', r, 56, 2)
                    struct.pack_into('<i', r, 88, -1)
                    if event == 19:
                        struct.pack_into('<i', r, 96, 19)
                else:
                    struct.pack_into('<Q', r, 64, 2)
                    struct.pack_into('<Q', r, 80, 3)
                    struct.pack_into('<i', r, 88, 41)
                expected.append(bytes(r))
            self.assertEqual(data, b''.join(expected))

    def test_patch_core_excerpt_identities_and_added_whitespace(self):
        m = json.loads((FIXTURES / 'udp-socket.json').read_text())
        self.assertEqual(m['scope'], 'partial-socket-binding-v1')
        self.assertEqual(hashlib.sha256(self.patch.encode()).hexdigest(), m['patch_sha256'])
        for field, path in [('core_sha256', 'udp-probe-emitter.h'), ('context_sha256', 'udp-socket-context.h')]:
            self.assertEqual(hashlib.sha256((ROOT / 'tools/native' / path).read_bytes()).hexdigest(), m[field])
        self.assertEqual(self.patch.count('--- a/'), 6)
        for line in self.patch.splitlines():
            if line.startswith('+') and not line.startswith('+++'):
                self.assertEqual(line[1:].rstrip(' \t'), line[1:])
                self.assertFalse(line[1:].startswith(' \t'))


if __name__ == '__main__':
    unittest.main()
