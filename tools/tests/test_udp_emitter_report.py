# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic admission regressions; no native capability evidence."""
import base64
import copy
import hashlib
import importlib.util
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('emitter', ROOT/'tools/udp-emitter-report.py')
E = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(E)
LAB_SPEC = importlib.util.spec_from_file_location('lab', ROOT/'tools/dns-lab.py')
LAB = importlib.util.module_from_spec(LAB_SPEC)
LAB_SPEC.loader.exec_module(LAB)
SOURCE = 'a'*64
CORE = 'c'*64
STOCK = {name: 'd'*64 for name in E.BINARIES}


def header(pid, t, kind, body):
    return f' {pid}/456 utrace-probe 100.{t:06d} {kind} {body}'


def payload(b):
    return ['\t'+b[i:i+16].hex(' ') for i in range(0, len(b), 16)]


def vector(event, sequence, callback=0, reason=0, result=0):
    # Separate packed fixture layout. Never call the analyzer's expected_record.
    return struct.pack('<4sBBBB10QiHHiIII16s', b'NVUP', 1, event, 0, reason,
                       sequence, 100+sequence, 1, 0, 0, 0, callback, 0, 0, 0,
                       -1, 0, 0, result, 0, 0, 1, b'\0'*16)


def fixture():
    raw = {name: [] for name in E.BLOCKS}
    raw['compiler-version.log'] = ['Synthetic compiler version; no native evidence']
    common = {}
    members = ('probe.c', 'udp-probe-emitter.h', 'utrace-probe')+E.TOOLS+tuple('/usr/sbin/'+n for n in E.BINARIES)
    for member in members:
        digest = SOURCE if member == 'probe.c' else CORE if member == 'udp-probe-emitter.h' else 'd'*64 if member.startswith('/usr/sbin/') else 'b'*64
        common['before:'+member] = common['after:'+member] = digest
    raw['common.tsv'] = [k+'\t'+v for k, v in common.items()]
    for number, arm in enumerate(E.ARMS, 123):
        pid = str(number)
        mode, trace = arm.split('-')
        p = {'parent': '122', 'pid': pid, 'reaped': pid, 'lab': '/var/dns-lab-emitter.aBc12345',
             'mode': mode, 'traced': 'yes' if trace == 'traced' else 'no',
             'executable-sha256': 'b'*64, 'ktrace-before': '0', 'ktrace-after': '0',
             'raw-bytes': '0', 'post-clear-bytes': '0', 'raw-sha256': 'absent',
             'post-clear-sha256': 'absent', 'text-sha256': 'absent'}
        ready = f'READY\t{pid}\t604\t604\t604\t604\t604\t604\t0\tstdio\tchroot\t2048\t20'
        summary = 'SUMMARY\t'+('2\t4\t4' if mode == 'on' else '1\t0\t0')+'\t0'*6
        raw[arm+'.probe.log'] = [ready, summary, 'BATCHDONE']
        owner = f'{pid} 122 _unbound {p["lab"]}/utrace-probe {p["lab"]}'
        raw[arm+'.owner-before.log'] = raw[arm+'.owner-after.log'] = [owner]
        if trace == 'traced':
            lines = [header(pid, 1, 'RET', 'poll 1'), header(pid, 2, 'CALL', 'read(0,1234,1)'),
                     header(pid, 3, 'GIO', 'fd 0 read 1 bytes'), *payload(b'a'), header(pid, 4, 'RET', 'read 1'),
                     header(pid, 5, 'CALL', 'pledge(1234,0)'), header(pid, 6, 'RET', 'pledge 0')]
            if mode == 'on':
                for t, data in zip((10, 20, 30, 40), (vector(1, 1), vector(18, 2, 2, 17),
                                                        vector(2, 3, 2), vector(19, 4, 2, 17, -2))):
                    lines += [header(pid, t, 'CALL', 'utrace(1234,5678,128)'),
                              header(pid, t+1, 'USER', 'nv_udp: 128 bytes'), *payload(data),
                              header(pid, t+2, 'RET', 'utrace 0')]
            wire = (summary+'\nBATCHDONE\n').encode()
            lines += [header(pid, 50, 'CALL', f'write(1,1234,{len(wire)})'),
                      header(pid, 51, 'GIO', f'fd 1 wrote {len(wire)} bytes'), *payload(wire),
                      header(pid, 52, 'RET', f'write {len(wire)}'), header(pid, 53, 'CALL', 'poll(1234,1,5000)')]
            binary = b'synthetic raw trace; never native evidence'
            p.update({'raw-bytes': str(len(binary)), 'post-clear-bytes': str(len(binary)),
                      'raw-sha256': hashlib.sha256(binary).hexdigest(),
                      'post-clear-sha256': hashlib.sha256(binary).hexdigest()})
            raw[arm+'.native.ktrace.b64'] = [base64.b64encode(binary).decode()]
            raw[arm+'.kdump.log'] = lines
        raw[arm+'.profile.tsv'] = [k+'\t'+v for k, v in p.items()]
    rehash(raw)
    return raw


def rehash(raw):
    for arm in E.ARMS:
        if raw[arm+'.kdump.log']:
            p = E.U.tsv(raw[arm+'.profile.tsv'])
            p['text-sha256'] = hashlib.sha256(('\n'.join(raw[arm+'.kdump.log'])+'\n').encode()).hexdigest()
            raw[arm+'.profile.tsv'] = [k+'\t'+v for k, v in p.items()]


def text(raw):
    framed = ''.join('BEGIN\t'+k+'\n'+'\n'.join(v)+('\n' if v else '')+'END\t'+k+'\n' for k, v in raw.items())
    return framed+''.join('RESULT\t'+case+'\tPASS\n' for case in E.CASES)


def analyze(raw):
    return E.analyze(text(raw), source=SOURCE, header=CORE, stock=STOCK)


class NativeEmitterReportTests(unittest.TestCase):
    def test_complete_controls_keep_untraced_success_separate_from_recording(self):
        a = analyze(fixture())
        self.assertTrue(a['default_hooks_passed'])
        self.assertEqual(a['abi_payload_limit'], 2048)
        self.assertEqual(a['arms']['on-traced']['successful_recorded_emissions'], 4)
        self.assertEqual(a['arms']['on-untraced']['successful_recorded_emissions'], 0)
        self.assertEqual(a['arms']['off-traced']['successful_recorded_emissions'], 0)

    def test_missing_duplicate_frames_and_arm(self):
        raw = fixture()
        del raw['off-untraced.profile.tsv']
        with self.assertRaises(ValueError):
            analyze(raw)
        with self.assertRaises(ValueError):
            E.analyze(text(fixture())+text(fixture()), source=SOURCE, header=CORE, stock=STOCK)

    def test_summary_mode_fault_count_and_live_disagreement(self):
        for index in range(1, 10):
            raw = fixture()
            fields = raw['on-traced.probe.log'][1].split('\t')
            fields[index] = str(int(fields[index])+1)
            raw['on-traced.probe.log'][1] = '\t'.join(fields)
            with self.subTest(field=index), self.assertRaises(ValueError):
                analyze(raw)

    def reject_trace(self, transform, arm='on-traced'):
        raw = fixture()
        changed = transform(raw[arm+'.kdump.log'])
        self.assertNotEqual(changed, raw[arm+'.kdump.log'])
        raw[arm+'.kdump.log'] = changed
        rehash(raw)
        with self.assertRaises(ValueError):
            analyze(raw)

    def test_failed_missing_returns_payload_pid_thread_and_handshakes(self):
        for before, after in (('utrace 0', 'utrace -1 errno 1'), ('nv_udp:', 'dns_lab:'),
                              ('nv_udp: 128 bytes', 'nv_udp: 127 bytes'),
                              ('125/456', '126/456'),
                              ('read 1', 'read -1 errno 14'), ('pledge 0', 'pledge -1 errno 1'),
                              ('4e 56 55 50', '4e 56 55 51'),
                              ('4e 56 55 50 01 01 00 00 01', '4e 56 55 50 01 01 00 00 02')):
            with self.subTest(change=before):
                self.reject_trace(lambda lines: [l.replace(before, after) for l in lines])
        self.reject_trace(lambda lines: [l for l in lines if 'RET utrace' not in l])
        self.reject_trace(lambda lines: [l.replace('125/456', '125/457') if i == 8 else l for i, l in enumerate(lines)])
        self.reject_trace(lambda lines: [l.replace('66 00 00 00 00 00 00 00', '64 00 00 00 00 00 00 00') for l in lines])
        self.reject_trace(lambda lines: lines[:-1]+[lines[0]])
        self.reject_trace(lambda lines: [l for l in lines if l != '\t'+'00 '*15+'00'])

    def test_disabled_emission_and_untraced_artifacts(self):
        raw = fixture()
        raw['off-traced.kdump.log'] = [l.replace('125/456', '124/456') for l in raw['on-traced.kdump.log']]
        rehash(raw)
        with self.assertRaises(ValueError):
            analyze(raw)
        for key in ('on-untraced.native.ktrace.b64', 'off-untraced.kdump.log'):
            raw = fixture()
            raw[key] = ['unexpected']
            with self.subTest(key=key), self.assertRaises(ValueError):
                analyze(raw)

    def test_provenance_guards_reaping_and_native_abi(self):
        good = fixture()
        for key, value in (('before:probe.c', 'e'*64), ('after:udp-probe-emitter.h', 'e'*64),
                           ('after:utrace-probe', 'e'*64), ('after:/usr/bin/cc', 'e'*64),
                           ('after:/usr/sbin/unbound', 'e'*64)):
            raw = copy.deepcopy(good)
            p = E.U.tsv(raw['common.tsv']); p[key] = value
            raw['common.tsv'] = [k+'\t'+v for k, v in p.items()]
            with self.subTest(key=key), self.assertRaises(ValueError):
                analyze(raw)
        for key, value in (('mode', 'off'), ('reaped', '999'), ('ktrace-after', 'CUI'),
                           ('raw-bytes', '999'), ('post-clear-sha256', 'e'*64),
                           ('text-sha256', 'e'*64), ('executable-sha256', 'e'*64)):
            raw = fixture(); p = E.U.tsv(raw['on-traced.profile.tsv']); p[key] = value
            raw['on-traced.profile.tsv'] = [k+'\t'+v for k, v in p.items()]
            with self.subTest(key=key), self.assertRaises(ValueError):
                analyze(raw)
        for block in ('compiler.log', 'on-traced.guard.log', 'off-untraced.watch.log', 'on-traced.decode.log'):
            raw = fixture(); raw[block] = ['failure']
            with self.subTest(block=block), self.assertRaises(ValueError):
                analyze(raw)
        for before, after in (('\t604\t604\t604\t', '\t604\t604\t0\t'),
                              ('\t0\tstdio', '\t1\tstdio'), ('\t2048\t20', '\t127\t20')):
            raw = fixture(); raw['on-traced.probe.log'][0] = raw['on-traced.probe.log'][0].replace(before, after)
            with self.subTest(change=before), self.assertRaises(ValueError):
                analyze(raw)

    def test_failed_transfer_never_runs_native_collector(self):
        for failed in (0, 1):
            with tempfile.TemporaryDirectory() as d, self.subTest(failed=failed):
                transfers = [subprocess.CompletedProcess([], 0), subprocess.CompletedProcess([], 0)]
                transfers[failed] = subprocess.CompletedProcess([], 1)
                with patch.object(LAB, 'connection', side_effect=transfers), patch.object(LAB.subprocess, 'run') as run:
                    with self.assertRaises(RuntimeError):
                        LAB.emitter_guest(Path(d)/'ssh', Path(d), STOCK)
                    run.assert_not_called()

    def test_native_failure_and_host_rejection_retain_partial_artifacts(self):
        for code in (1, 0):
            with tempfile.TemporaryDirectory() as d, self.subTest(code=code):
                raw = fixture()
                if code == 0:
                    raw['on-traced.probe.log'][1] = 'SUMMARY\tbroken'
                def run(*args, **kwargs):
                    kwargs['stdout'].write(text(raw).encode())
                    return subprocess.CompletedProcess([], code)
                with patch.object(LAB, 'connection', return_value=subprocess.CompletedProcess([], 0)), patch.object(LAB.subprocess, 'run', side_effect=run):
                    with self.assertRaises(RuntimeError if code else ValueError):
                        LAB.emitter_guest(Path(d)/'ssh', Path(d), STOCK)
                self.assertTrue((Path(d)/'emitter.log').is_file())
                self.assertEqual((Path(d)/'emitter/on-traced.native.ktrace').read_bytes(), b'synthetic raw trace; never native evidence')


if __name__ == '__main__':
    unittest.main()
