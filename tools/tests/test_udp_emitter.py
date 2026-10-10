# SPDX-License-Identifier: BSD-3-Clause
"""Injected C regressions are portable evidence, never native resolver coverage."""
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def packed(*, event, sequence, monotonic, service=1, callback=0, parent=0,
           reason=0, result=0, case=1):
    data = bytearray(128)
    data[:8] = b'NVUP' + bytes((1, event, 0, reason))
    for offset, value in ((8, sequence), (16, monotonic), (24, service),
                          (56, callback), (64, parent)):
        struct.pack_into('<Q', data, offset, value)
    struct.pack_into('<i', data, 88, -1)
    struct.pack_into('<i', data, 96, result)
    struct.pack_into('<I', data, 108, case)
    return bytes(data)


class EmitterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='nv-emitter-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.binary = Path(cls.temp.name) / 'emitter-test'
        # Fixed compiler/flags, no shell or arbitrary environment compiler command.
        result = subprocess.run(
            ['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror', '-o',
             str(cls.binary), str(ROOT / 'tools/native/udp-probe-emitter-test.c')],
            capture_output=True, timeout=30, check=False)
        if result.returncode or result.stdout or result.stderr:
            raise AssertionError(f'C fixture compilation failed: {result.returncode} '
                                 f'{result.stdout!r} {result.stderr!r}')

    def run_fixture(self, mode):
        result = subprocess.run([str(self.binary), mode], capture_output=True,
                                timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        return result.stdout

    def test_faults_generations_callbacks_bounds_and_errno(self):
        self.assertEqual(self.run_fixture('--selftest'),
                         b'emitter regression checks passed\n')

    def test_independent_encoding_boundary_and_signed_values(self):
        data = self.run_fixture('--vectors')
        self.assertEqual(len(data), 512)
        boundary = bytearray(packed(event=8, sequence=0x0102030405060708,
                                   monotonic=0x0807060504030201,
                                   service=2**64-1, result=1, case=4))
        struct.pack_into('<Q', boundary, 32, 2)
        struct.pack_into('<Q', boundary, 80, 3)
        struct.pack_into('<i', boundary, 88, 0)
        struct.pack_into('<H', boundary, 94, 65535)
        struct.pack_into('<I', boundary, 104, 2**32-1)
        self.assertEqual(data[:128], bytes(boundary))
        self.assertEqual(data[128:256], packed(
            event=20, sequence=2**64-1, monotonic=2**64-1, callback=2,
            parent=3, reason=8, result=-2, case=2))
        for offset in range(0, len(data), 128):
            self.assertEqual(data[offset+112:offset+128], b'\0'*16)

    def test_emitted_lifecycle_sequences_and_fresh_monotonic_samples(self):
        data = self.run_fixture('--vectors')
        self.assertEqual(data[256:384], packed(event=1, sequence=1, monotonic=123))
        self.assertEqual(data[384:], packed(event=2, sequence=2, monotonic=124))


if __name__ == '__main__':
    unittest.main()
