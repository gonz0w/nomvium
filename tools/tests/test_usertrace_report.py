# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic parser regressions are not native capability receipts."""
import base64
import copy
import hashlib
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('usertrace', Path(__file__).resolve().parents[1]/'usertrace-report.py')
U = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(U)
LAB_SPEC = importlib.util.spec_from_file_location('lab', Path(__file__).resolve().parents[1]/'dns-lab.py')
LAB = importlib.util.module_from_spec(LAB_SPEC)
LAB_SPEC.loader.exec_module(LAB)
SOURCE = 'a'*64


def header(t, kind, body):
    return f' 123/456 utrace-probe 100.{t:06d} {kind} {body}'


def payload(data):
    return ['\t'+data[i:i+16].hex(' ') for i in range(0, len(data), 16)]


def fixture():
    raw = {name: [] for name in U.BLOCKS}
    stages = ('before', 'enter', 'checkpoint', 'leave', 'after')
    markers = [f'v1|{i}|{stage}|100.{i:09d}' for i, stage in enumerate(stages, 1)]
    emits = ['EMIT\t'+value+'\t0\t0' for value in markers]
    raw['probe.log'] = [emits[0], 'READY\t123\t604\t604\tstdio\tchroot', *emits[1:4], 'BATCHDONE', emits[4]]
    raw['compiler-version.log'] = ['OpenBSD clang version synthetic; not native evidence']
    lab = '/var/dns-lab-usertrace.aBc12345'
    raw['owner-before.log'] = raw['owner-after.log'] = [f'123 122 _unbound {lab}/utrace-probe {lab}']
    lines = [header(1, 'RET', 'poll 1'), header(2, 'CALL', 'read(0,1234,1)'),
             header(3, 'GIO', 'fd 0 read 1 bytes'), *payload(b'a'), header(4, 'RET', 'read 1'),
             header(5, 'CALL', 'pledge(1234,0)'), header(6, 'RET', 'pledge 0')]
    t = 10
    for marker, emit in zip(markers[1:4], emits[1:4]):
        data = marker.encode()
        lines += [header(t, 'CALL', f'utrace(1234,5678,{len(data)})'),
                  header(t+1, 'USER', f'dns_lab: {len(data)} bytes'), *payload(data),
                  header(t+2, 'RET', 'utrace 0')]
        wire = (emit+'\n').encode()
        lines += [header(t+3, 'CALL', f'write(1,1234,{len(wire)})'),
                  header(t+4, 'GIO', f'fd 1 wrote {len(wire)} bytes'), *payload(wire),
                  header(t+5, 'RET', f'write {len(wire)}')]
        t += 10
    lines += [header(40, 'CALL', 'write(1,1234,10)'), header(41, 'GIO', 'fd 1 wrote 10 bytes'),
              *payload(b'BATCHDONE\n'), header(42, 'RET', 'write 10'), header(43, 'CALL', 'poll(1234,1,5000)')]
    raw['kdump.log'] = lines
    binary = b'synthetic unit-test raw bytes; not native trace'
    p = {key: 'b'*64 for key in ('executable-sha256', 'cc-sha256', 'ktrace-sha256', 'kdump-sha256')}
    p.update({'source-sha256': SOURCE, 'parent': '122', 'pid': '123', 'lab': lab, 'points': 'cui',
              'max-polls': '100', 'max-raw-bytes': '8388608', 'max-text-bytes': '16777216',
              'ktrace-before': '0', 'ktrace-after': '0', 'reaped': '123',
              'raw-bytes': str(len(binary)), 'post-clear-bytes': str(len(binary)),
              'raw-sha256': hashlib.sha256(binary).hexdigest(), 'post-clear-sha256': hashlib.sha256(binary).hexdigest()})
    raw['profile.tsv'] = [k+'\t'+v for k, v in p.items()]
    raw['native.ktrace.b64'] = [base64.b64encode(binary).decode()]
    rehash(raw)
    return raw


def rehash(raw):
    p = U.tsv(raw['profile.tsv'])
    p['text-sha256'] = hashlib.sha256(('\n'.join(raw['kdump.log'])+'\n').encode()).hexdigest()
    raw['profile.tsv'] = [k+'\t'+v for k, v in p.items()]


def text(raw):
    return ''.join('BEGIN\t'+k+'\n'+'\n'.join(v)+('\n' if v else '')+'END\t'+k+'\n' for k, v in raw.items())


def analyze(raw):
    return U.analyze(text(raw), expected_source=SOURCE)


class UsertraceTests(unittest.TestCase):
    def reject_lines(self, transform):
        raw = fixture()
        changed = transform(raw['kdump.log'])
        self.assertNotEqual(changed, raw['kdump.log'])
        raw['kdump.log'] = changed
        rehash(raw)
        with self.assertRaises(ValueError):
            analyze(raw)

    def test_complete_markers_and_io_with_poll_boundaries(self):
        a = analyze(fixture())
        self.assertTrue(a['capability_passed'])
        self.assertEqual([r['sequence'] for r in a['markers']], [2, 3, 4])
        self.assertEqual(a['trace_thread'], 456)
        self.assertEqual((a['initial_poll_returns'], a['terminal_poll_calls']), (1, 1))

    def test_failed_utrace_return_never_counts_even_with_exact_user_payload(self):
        self.reject_lines(lambda lines: [line.replace('RET utrace 0', 'RET utrace -1 errno 1') for line in lines])

    def test_failed_io_return_never_supplies_handshake(self):
        self.reject_lines(lambda lines: [line.replace('RET read 1', 'RET read -1 errno 14') for line in lines])

    def test_missing_marker_return_or_user_is_not_coverage(self):
        self.reject_lines(lambda lines: [line for line in lines if 'RET utrace' not in line])
        self.reject_lines(lambda lines: lines[:7]+lines[13:])
        self.reject_lines(lambda lines: lines[:next(i for i, line in enumerate(lines) if 'USER' in line)+2])

    def test_label_length_and_truncated_display_rejected(self):
        for before, after in (('dns_lab:', 'ld.so:'), ('dns_lab: 24 bytes', 'dns_lab: 25 bytes'),
                              ('utrace(1234,5678,24)', 'utrace(1234,5678,23)')):
            with self.subTest(change=before):
                self.reject_lines(lambda lines: [line.replace(before, after) for line in lines])
        self.reject_lines(lambda lines: [line for i, line in enumerate(lines) if i != 9])

    def test_other_pid_thread_and_headerless_labels_rejected(self):
        self.reject_lines(lambda lines: [line.replace('123/456', '124/456') for line in lines])
        self.reject_lines(lambda lines: [line.replace('123/456', '123/457') if i == 7 else line for i, line in enumerate(lines)])
        self.reject_lines(lambda lines: [line.split(' USER ')[-1] if ' USER ' in line else line for line in lines])

    def test_duplicate_reordered_and_outside_window_payloads_rejected(self):
        raw = fixture()
        block = raw['kdump.log'][7:13]
        self.reject_lines(lambda lines: lines[:13]+block+lines[13:])
        self.reject_lines(lambda lines: [line.replace('76 31 7c 32 7c', '76 31 7c 31 7c') for line in lines])
        raw['probe.log'][2], raw['probe.log'][3] = raw['probe.log'][3], raw['probe.log'][2]
        with self.assertRaises(ValueError):
            analyze(raw)

    def test_trace_and_monotonic_clocks_cannot_go_backwards(self):
        self.reject_lines(lambda lines: [line.replace('100.000011', '99.000011') for line in lines])
        raw = fixture()
        raw['probe.log'][3] = raw['probe.log'][3].replace('100.000000003', '99.000000003')
        with self.assertRaises(ValueError):
            analyze(raw)

    def test_failed_emission_and_pledge_receipts_rejected(self):
        self.reject_lines(lambda lines: [line.replace('RET pledge 0', 'RET pledge -1 errno 1') for line in lines])
        raw = fixture()
        raw['probe.log'][6] = raw['probe.log'][6].removesuffix('\t0\t0')+'\t-1\t1'
        with self.assertRaises(ValueError):
            analyze(raw)

    def test_ownership_integrity_guard_and_clear_are_independent(self):
        good = fixture()
        for name, value in (('owner-after.log', ['123 999 _unbound /other /other']),
                            ('watch.log', ['clear failed']), ('guard.log', ['polls']),
                            ('compiler.log', ['warning']), ('decode.log', ['truncated']),
                            ('native.ktrace.b64', ['YmFk']), ('compiler-version.log', [])):
            with self.subTest(block=name):
                raw = copy.deepcopy(good)
                raw[name] = value
                with self.assertRaises(ValueError):
                    analyze(raw)
        for key, value in (('ktrace-after', 'CU'), ('reaped', '124'), ('post-clear-sha256', 'c'*64),
                           ('post-clear-bytes', '999'), ('source-sha256', 'c'*64)):
            with self.subTest(profile=key):
                raw = copy.deepcopy(good)
                p = U.tsv(raw['profile.tsv']); p[key] = value
                raw['profile.tsv'] = [k+'\t'+v for k, v in p.items()]
                with self.assertRaises(ValueError):
                    analyze(raw)

    def test_duplicate_profiles_blocks_and_wrong_io_descriptor_rejected(self):
        raw = fixture(); raw['profile.tsv'].append(raw['profile.tsv'][0])
        with self.assertRaises(ValueError):
            analyze(raw)
        with self.assertRaises(ValueError):
            U.analyze(text(fixture())+'BEGIN\tprobe.log\nEND\tprobe.log\n', expected_source=SOURCE)
        self.reject_lines(lambda lines: [line.replace('fd 1 wrote', 'fd 2 wrote') for line in lines])

    def test_failed_collection_and_host_rejection_both_retain_raw_evidence(self):
        for native_code in (0, 1):
            with self.subTest(native_exit=native_code), tempfile.TemporaryDirectory() as directory:
                raw = fixture()
                p = U.tsv(raw['profile.tsv'])
                p['source-sha256'] = LAB.digest(LAB.ROOT/'tools/native/usertrace-probe.c')
                raw['profile.tsv'] = [k+'\t'+v for k, v in p.items()]
                raw['kdump.log'] = [line.replace('RET utrace 0', 'RET utrace -1 errno 1') for line in raw['kdump.log']]
                rehash(raw)
                def native_run(*args, **kwargs):
                    kwargs['stdout'].write(text(raw).encode())
                    return subprocess.CompletedProcess([], native_code)
                with patch.object(LAB, 'connection', return_value=subprocess.CompletedProcess([], 0)), \
                        patch.object(LAB.subprocess, 'run', side_effect=native_run):
                    with self.assertRaises(RuntimeError if native_code else ValueError):
                        LAB.usertrace_guest(Path(directory)/'config', Path(directory))
                retained = Path(directory)/'usertrace'
                self.assertEqual(retained.joinpath('native.ktrace').read_bytes(), base64.b64decode(raw['native.ktrace.b64'][0]))
                self.assertEqual(retained.joinpath('kdump.log').read_text(), '\n'.join(raw['kdump.log'])+'\n')
                self.assertEqual(retained.joinpath('probe.log').read_text(), '\n'.join(raw['probe.log'])+'\n')


if __name__ == '__main__':
    unittest.main()
