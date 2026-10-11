# SPDX-License-Identifier: BSD-3-Clause
"""Compile actual partial-patch additions; no native resolver/support claim."""
import hashlib
import importlib.util
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'


def additions(patch, name):
    section = patch.split('--- a/' + name + '\n', 1)[1].split('--- a/', 1)[0]
    return '\n'.join(line[1:] for line in section.splitlines()
                     if line.startswith('+') and not line.startswith('+++')) + '\n'


class ServicePatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='nv-service-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.patch = (FIXTURES / 'udp-service.patch').read_text()
        for name, source in [('service-types.inc', 'util/netevent.h'),
                             ('service-implementation.inc', 'util/netevent.c')]:
            (cls.path / name).write_text(additions(cls.patch, source))
        call = additions(cls.patch, 'services/outside_network.c')
        call = call[call.index('\t\t{\n'):]
        (cls.path / 'service-delivery.inc').write_text(call)
        cls.binary = cls.path / 'service-test'
        result = subprocess.run(['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror',
                                 '-I', str(cls.path), '-o', str(cls.binary),
                                 str(ROOT / 'tools/native/udp-service-probe-test.c')],
                                capture_output=True, timeout=30, check=False)
        if result.returncode or result.stdout or result.stderr:
            raise AssertionError(f'Actual patch fragment compilation failed: {result.returncode} '
                                 f'{result.stdout!r} {result.stderr!r}')

    def run_fixture(self, mode):
        result = subprocess.run([str(self.binary), mode], capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        return result.stdout

    def test_classifier_disabled_faults_retirement_summary_and_errno(self):
        self.assertEqual(self.run_fixture('--selftest'), b'service placement regression checks passed\n')

    def test_nested_real_call_block_returns_use_saved_values_after_reuse(self):
        data = self.run_fixture('--lifecycle')
        self.assertEqual(len(data), 10 * 128)
        # event, service, callback, parent, reason, result, case
        expected = [(1, 1, 0, 0, 0, 0, 1), (18, 1, 2, 0, 17, 0, 1),
                    (20, 1, 2, 0, 0, 0, 1), (1, 3, 0, 2, 0, 0, 2),
                    (18, 3, 4, 2, 17, -2, 2), (20, 3, 4, 2, 8, -2, 2),
                    (2, 3, 0, 4, 0, 0, 2), (19, 3, 4, 2, 17, -2, 2),
                    (2, 1, 0, 2, 0, 0, 1), (19, 1, 2, 0, 17, -2, 1)]
        for index, (event, service, callback, parent, reason, result, case) in enumerate(expected):
            actual = data[index * 128:(index + 1) * 128]
            wanted = bytearray(128)
            wanted[:8] = b'NVUP' + bytes((1, event, 0, reason))
            for offset, value in [(8, index + 1), (16, index + 1), (24, service),
                                  (56, callback), (64, parent)]:
                struct.pack_into('<Q', wanted, offset, value)
            struct.pack_into('<i', wanted, 88, -1)
            struct.pack_into('<i', wanted, 96, result)
            struct.pack_into('<I', wanted, 108, case)
            self.assertEqual(actual, bytes(wanted))

    def test_bad_header_conversion_is_distinct_from_propagated_error(self):
        data = self.run_fixture('--outcomes')
        self.assertEqual(len(data), 8 * 128)
        for index, callback, reason in [(2, 2, 7), (5, 3, 8)]:
            r = data[index * 128:(index + 1) * 128]
            self.assertEqual((r[5], r[7], struct.unpack_from('<i', r, 96)[0]), (20, reason, -2))
            self.assertEqual(struct.unpack_from('<Q', r, 56)[0], callback)
        self.assertEqual(struct.unpack_from('<i', data, 128 + 96)[0], 0)
        self.assertEqual(struct.unpack_from('<i', data, 4 * 128 + 96)[0], -2)

    def test_reviewed_patch_manifest_and_core_correspondence(self):
        manifest = json.loads((FIXTURES / 'udp-service.json').read_text())
        self.assertEqual(manifest['scope'], 'partial-service-foundation-v1')
        self.assertEqual(hashlib.sha256(self.patch.encode()).hexdigest(), manifest['patch_sha256'])
        self.assertEqual(hashlib.sha256((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()).hexdigest(),
                         manifest['core_sha256'])
        spec = importlib.util.spec_from_file_location('service_generator', ROOT / 'tools/native/udp-service-patch.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        types, implementation = module.fragments()
        self.assertEqual(additions(self.patch, 'util/netevent.h'),
                         '\n/* BEGIN NOMVIUM SERVICE TYPES */\n#include <stdint.h>\n#include <stddef.h>\n' +
                         types + '/* END NOMVIUM SERVICE TYPES */\n')
        self.assertEqual(additions(self.patch, 'util/netevent.c').strip('\n'),
                         ('/* BEGIN NOMVIUM SERVICE IMPLEMENTATION */\n' + implementation +
                          '/* END NOMVIUM SERVICE IMPLEMENTATION */').strip('\n'))
        self.assertEqual(set(manifest['files']), set(module.PREIMAGES))
        for name, identity in manifest['files'].items():
            self.assertEqual(identity['before'], module.PREIMAGES[name])
            self.assertNotEqual(identity['before'], identity['after'])
        # Git's outer diff whitespace exception preserves upstream context. Every
        # newly added source line still satisfies the normal source policy.
        for line in self.patch.splitlines():
            if line.startswith('+') and not line.startswith('+++'):
                source = line[1:]
                self.assertEqual(source.rstrip(' \t'), source)
                self.assertFalse(source.startswith(' \t'))

    def test_placement_keeps_tree_node_and_cleanup_order(self):
        header = self.patch.split('--- a/services/outside_network.h\n')[1].split('--- a/')[0]
        self.assertLess(header.index('rbnode_type node;'), header.index('uint64_t nv_service;'))
        service = self.patch.split('--- a/services/outside_network.c\n')[1].split('--- a/')[0]
        self.assertLess(service.index('comm_timer_delete(sq->timer);'),
                        service.index('nv_research_service_end('))
        self.assertLess(service.index('nv_research_service_end('), service.index('free(sq);'))
        begin = service.index('nv_research_service_begin(')
        self.assertLess(service.index('if(!sq->timer)'), begin)
        self.assertLess(begin, service.index('comm_timer_set(sq->timer, &t)'))
        self.assertLess(service.index('sq->nv_service = 0;'), service.index('sq->node.key = sq;'))
        startup = self.patch.split('--- a/daemon/unbound.c\n')[1]
        self.assertLess(startup.index('nv_research_start('), startup.index('run_daemon(cfgfile'))
        self.assertLess(startup.index('run_daemon(cfgfile'), startup.index('nv_research_summary_write()'))
        self.assertEqual(self.patch.count('--- a/'), 6)


if __name__ == '__main__':
    unittest.main()
