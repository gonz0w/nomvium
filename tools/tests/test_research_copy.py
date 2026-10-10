# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic report/harness regressions do not constitute native evidence."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
def module(name, path):
    spec = importlib.util.spec_from_file_location(name, TOOLS/path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

C = module('copy_report_test', 'research-copy-report.py')
LAB = module('copy_lab_test', 'dns-lab.py')
BINARY = b'synthetic executable fixture'
EXE = hashlib.sha256(BINARY).hexdigest()
STOCK = {b: str(i)*64 for i, b in enumerate(C.BINARIES, 1)}


def fixture():
    lab = '/var/dns-lab-research-copy.aBc12345'
    profile = {'platform': 'OpenBSD 7.9 amd64', 'uid': '0', 'gid': '0', 'parent': '100',
        'lab': lab, 'max-polls': '1000', 'poll-seconds': '0.2', 'max-log-bytes': '4194304',
        'file-limit-blocks': '65536', 'test-timeout': '180s', 'masks': '022,077',
        'executable-before': EXE, 'executable-after': EXE}
    profile.update({f'stock-{phase}-{b}': STOCK[b] for b in C.BINARIES for phase in ('before', 'after')})
    raw = {b: [] for b in C.BLOCKS}
    raw['profile.tsv'] = [k+'\t'+v for k, v in profile.items()]
    for index, mask in enumerate(('022', '077')):
        lines = []
        for parent, children in C.PARENTS.items():
            lines.append('=== RUN   '+parent)
            names = [parent+'/'+child.replace(' ', '_') for child in children]
            lines.extend('=== RUN   '+name for name in names)
            lines.append('--- PASS: '+parent+' (0.01s)')
            lines.extend('    --- PASS: '+name+' (0.01s)' for name in names)
        lines.append('PASS')
        raw['tests-'+mask+'.log'] = lines
        pid = str(200+index)
        raw['owners.tsv'].extend(['OWNER\t'+mask+'\t'+pid+'\t100\t0\t0\t'+lab+'/copy-tests -test.v -test.run=^Test(Prepare|Ownership) -test.timeout=180s',
            'REAP\t'+mask+'\t'+pid, 'TMP\t'+mask+'\tEMPTY'])
        raw['guard.log'].append('RUN\t'+mask+'\t50\t'+str(len(('\n'.join(lines)+'\n').encode()))+'\t0')
    return raw


def text(raw):
    return ('RESULT\tresearch-copy-022\tPASS\nRESULT\tresearch-copy-077\tPASS\n'+
        ''.join('BEGIN\t'+name+'\n'+'\n'.join(raw[name])+'\nEND\t'+name+'\n' for name in C.BLOCKS)+
        'RESULT\tresearch-copy-cleanup\tPASS\n')


class CopyReportTests(unittest.TestCase):
    def analyze(self, value):
        return C.analyze(value, executable=EXE, stock=STOCK)

    def test_complete_two_masks_and_honest_scope(self):
        report = self.analyze(text(fixture()))
        self.assertEqual(report['test_nodes_per_mask'], {'022': 53, '077': 53})
        self.assertEqual(report['test_nodes_total'], 106)
        self.assertFalse(report['authenticated_source_application'])
        self.assertFalse(report['unbound_probe_placement'])

    def test_reject_test_fail_skip_missing_duplicate_unknown_truncated(self):
        good = fixture()['tests-022.log']
        for lines in (good[:-1], good+['PASS'], good+['noise'],
                      good[:-1]+['--- FAIL: TestPrepareNestedSource (0.01s)', 'PASS'],
                      [line for line in good if 'TestPrepareNestedSource' not in line],
                      good[:-1]+[good[0], 'PASS'],
                      ['=== RUN   Unknown']+good,
                      [line.replace('--- PASS:', '--- SKIP:') for line in good]):
            with self.subTest(lines=lines[-2:]), self.assertRaises(ValueError):
                C.test_log(lines)

    def test_reject_profile_and_stock_drift(self):
        for key, value in (('platform', 'OpenBSD 7.8 amd64'), ('uid', '1'), ('parent', '0'),
                ('lab', '/tmp/shared'), ('max-polls', '1001'), ('test-timeout', '181s'),
                ('executable-before', 'e'*64), ('executable-after', 'e'*64),
                ('stock-after-unbound', 'e'*64), ('masks', '022')):
            raw = fixture()
            raw['profile.tsv'] = [key+'\t'+value if line.startswith(key+'\t') else line for line in raw['profile.tsv']]
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.analyze(text(raw))
        raw['profile.tsv'].append(raw['profile.tsv'][0])
        with self.assertRaises(ValueError): self.analyze(text(raw))

    def test_reject_guard_ownership_reap_and_temporary_tree_drift(self):
        for block, index, value in (('owners.tsv', 0, 'OWNER\t022\t200\t999\t0\t0\twrong'),
                ('owners.tsv', 1, 'REAP\t022\t201'), ('owners.tsv', 2, 'TMP\t022\tDIRTY'),
                ('guard.log', 0, 'LIMIT\t022\t1000\t999'),
                ('guard.log', 0, 'RUN\t022\t1001\t999\t0'),
                ('guard.log', 0, 'RUN\t022\t50\t999\t1')):
            raw = fixture(); raw[block][index] = value
            with self.subTest(block=block, value=value), self.assertRaises(ValueError):
                self.analyze(text(raw))

    def test_reject_framing_completion_bounds_and_expected_identity(self):
        good = text(fixture())
        for value in (good.replace('RESULT\tresearch-copy-cleanup\tPASS\n', ''),
                      good+'RESULT\tresearch-copy-cleanup\tPASS\n', good+'unexpected\n',
                      good.replace('END\tguard.log', 'END\twrong'),
                      good+'BEGIN\tguard.log\nEND\tguard.log\n', good+'x'*4097):
            with self.assertRaises(ValueError): self.analyze(value)
        with self.assertRaises(ValueError): C.analyze(good, executable=EXE, stock={})
        with self.assertRaises(ValueError): C.analyze(good, executable='wrong', stock=STOCK)

    def test_host_preserves_native_failure_and_analysis_rejection(self):
        for status in (0, 1):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                raw = fixture(); raw['owners.tsv'][2] = 'TMP\t022\tDIRTY'
                def run(*args, **kwargs):
                    if 'stdout' in kwargs:
                        kwargs['stdout'].write(text(raw).encode())
                        return subprocess.CompletedProcess([], status)
                    Path(directory, 'research-copy-tests').write_bytes(BINARY)
                    return subprocess.CompletedProcess([], 0)
                with patch.object(LAB, 'connection', return_value=subprocess.CompletedProcess([], 0)), \
                        patch.object(LAB.subprocess, 'run', side_effect=run):
                    with self.assertRaises(RuntimeError if status else ValueError):
                        LAB.research_copy_guest(Path(directory)/'config', Path(directory), STOCK)
                self.assertEqual(Path(directory, 'research-copy.log').read_text(), text(raw))
                self.assertEqual(Path(directory, 'research-copy/owners.tsv').read_text(), '\n'.join(raw['owners.tsv'])+'\n')

    def test_failed_transfer_never_executes_guest(self):
        with tempfile.TemporaryDirectory() as directory:
            def build(*args, **kwargs):
                Path(directory, 'research-copy-tests').write_bytes(BINARY)
                return subprocess.CompletedProcess([], 0)
            with patch.object(LAB.subprocess, 'run', side_effect=build) as calls, \
                    patch.object(LAB, 'connection', return_value=subprocess.CompletedProcess([], 1)):
                with self.assertRaises(RuntimeError):
                    LAB.research_copy_guest(Path(directory)/'config', Path(directory), STOCK)
            self.assertEqual(calls.call_count, 1)
