# SPDX-License-Identifier: BSD-3-Clause
"""Unchanged patched body emissions joined to the portable Go lifetime checker."""
import hashlib
import json
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from test_udp_service_patch import additions

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'


def rec(event, **fields):
    return dict(event=event, **fields)


def timer(event, tid, role, parent=0, pid=0, attempt=0, arm=1, callback=0, reason=0, result=0, duration=0):
    return rec(event, sid=1, tid=tid, role=role, parent=parent, pid=pid, attempt=attempt,
               arm=arm, callback=callback, reason=reason, result=result, duration=duration)


def query(event, cb, reason, parent=0, pid=0, attempt=0, result=0):
    return rec(event, sid=1, callback=cb, reason=reason, parent=parent, pid=pid, attempt=attempt, result=result)


def request(parent, pid, tid, generation, attempt=1, fd=41, dns=0):
    return [rec(3, sid=1, pid=pid, attempt=attempt, parent=parent),
            timer(10, tid, 2, parent, pid, attempt, arm=0),
            rec(5, socket=generation, fd=fd, parent=parent),
            *[rec(e, sid=1, pid=pid, attempt=attempt, parent=parent, socket=generation,
                  fd=fd, dns=dns, length=39, result=e == 8) for e in [7, 8]],
            *[timer(e, tid, 2, parent, pid, attempt, duration=376) for e in [12, 13]]]


def prefix():
    return [rec(1, sid=1), timer(10, 2, 1, arm=0), timer(12, 2, 1), timer(13, 2, 1),
            timer(16, 2, 1, callback=3, result=1), query(18, 4, 13, 3),
            *request(4, 5, 6, 7), query(19, 4, 13, 3), timer(17, 2, 1, callback=3, result=1)]


def retire_service(parent):
    return [*[timer(e, 2, 1, parent) for e in [14, 15, 11]], rec(2, sid=1, parent=parent)]


def worker(cb, parent, pid, attempt, error=0, bad=False):
    return [query(18, cb, 17, parent, pid, attempt, error),
            query(20, cb, 7 if bad else (8 if error else 0), parent, pid, attempt, -2 if bad else error),
            query(19, cb, 17, parent, pid, attempt)]


def positive(which):
    out = prefix()
    receive = 8
    if which == 3:
        out.append(rec(9, reason=4, receive=8, socket=7, fd=41, dns=1, length=39))
        receive += 1
    cb = receive + 1
    out += [rec(9, reason=6, receive=receive, socket=7, fd=41, length=39, sid=1, pid=5, attempt=1),
            *[timer(e, 6, 2, pid=5, attempt=1) for e in [14, 15]],
            query(18, cb, 16, pid=5, attempt=1), *worker(cb+1, cb, 5, 1, bad=which == 4),
            *retire_service(cb), query(19, cb, 16, pid=5, attempt=1),
            rec(6, socket=7, fd=41), *[timer(e, 6, 2, pid=5, attempt=1) for e in [14, 15, 11]],
            rec(4, sid=1, pid=5, attempt=1)]
    return out


def silent():
    out = prefix()
    for dispatch, expiry, serviced, pid, tid, attempt in [(8, 9, 10, 5, 6, 1), (14, 15, 16, 11, 12, 2)]:
        out += [timer(16, tid, 2, pid=pid, attempt=attempt, callback=dispatch, result=1),
                timer(18, tid, 2, dispatch, pid, attempt, callback=expiry, reason=14, result=-2),
                query(18, serviced, 16, expiry, pid, attempt, -2)]
        if attempt == 1:
            out += [rec(21, sid=1, parent=serviced, reason=9, result=2), *request(serviced, 11, 12, 13, 2, 42, 1)]
        else:
            out += [*worker(17, 16, 11, 2, -2), *retire_service(16)]
        out += [query(19, serviced, 16, expiry, pid, attempt),
                *[timer(e, tid, 3, expiry, pid, attempt, arm=2, duration=200) for e in [12, 13]],
                timer(19, tid, 2, dispatch, pid, attempt, callback=expiry, reason=14),
                timer(17, tid, 2, pid=pid, attempt=attempt, callback=dispatch, result=1)]
    for dispatch, delay, pid, tid, attempt, generation, fd in [(18, 19, 5, 6, 1, 7, 41), (20, 21, 11, 12, 2, 13, 42)]:
        out += [timer(16, tid, 3, pid=pid, attempt=attempt, arm=2, callback=dispatch, result=1),
                timer(18, tid, 3, dispatch, pid, attempt, arm=2, callback=delay, reason=15),
                rec(6, socket=generation, fd=fd, parent=delay),
                *[timer(e, tid, 3, delay, pid, attempt, arm=2) for e in [14, 15, 11]],
                rec(4, sid=1, pid=pid, attempt=attempt, parent=delay),
                timer(19, tid, 3, dispatch, pid, attempt, arm=2, callback=delay, reason=15),
                timer(17, tid, 3, pid=pid, attempt=attempt, arm=2, callback=dispatch, result=1)]
    return out


def packed(expected, case_id):
    data = bytearray()
    for i, values in enumerate(expected):
        r = bytearray(128)
        r[:8] = b'NVUP' + bytes((1, values['event'], values.get('role', 0), values.get('reason', 0)))
        for offset, key in [(24, 'sid'), (32, 'pid'), (40, 'tid'), (48, 'arm'),
                            (56, 'callback'), (64, 'parent'), (72, 'receive'), (80, 'socket')]:
            struct.pack_into('<Q', r, offset, values.get(key, 0))
        struct.pack_into('<QQ', r, 8, i + 1, i + 1)
        struct.pack_into('<iHH', r, 88, values.get('fd', -1), values.get('dns', 0), values.get('length', 0))
        for offset, key in [(96, 'result'), (100, 'duration'), (104, 'attempt')]:
            struct.pack_into('<i' if key == 'result' else '<I', r, offset, values.get(key, 0))
        struct.pack_into('<I', r, 108, case_id)
        data += r
    return bytes(data)


class CompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='nv-composition-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.patch = (FIXTURES / 'udp-callback.patch').read_text()
        for filename, target, marker in [('composition-types.inc', 'util/netevent.h', 'TYPES'),
                                         ('composition-implementation.inc', 'util/netevent.c', 'IMPLEMENTATION')]:
            text = additions(cls.patch, target).split('/* BEGIN NOMVIUM SERVICE ' + marker + ' */', 1)[1]
            (cls.path / filename).write_text(text.split('/* END NOMVIUM SERVICE ' + marker + ' */', 1)[0])
        cls.binaries = []
        for explicit in [True, False]:
            binary = cls.path / ('composition-explicit' if explicit else 'composition-implicit')
            flags = [] if explicit else ['-DDISABLE_EXPLICIT_PORT_RANDOMISATION']
            r = subprocess.run(['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror', *flags,
                                '-I', str(cls.path), '-I', str(ROOT / 'tools/native'), '-o', str(binary),
                                str(ROOT / 'tools/native/udp-composition-test.c')],
                               capture_output=True, timeout=30, check=False)
            if r.returncode or r.stdout or r.stderr:
                raise AssertionError(f'Composition compilation failed: {r.returncode} {r.stdout!r} {r.stderr!r}')
            cls.binaries.append(binary)

    def run_fixture(self, mode, index=0):
        r = subprocess.run([str(self.binaries[index]), mode], capture_output=True, timeout=10, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout, r.stderr

    def test_complete_payloads_and_independent_summary(self):
        for index in range(2):
            for case_id in range(1, 5):
                with self.subTest(index=index, case=case_id):
                    data, summary = self.run_fixture('--'+str(case_id), index)
                    expected = silent() if case_id == 2 else positive(case_id)
                    self.assertEqual(data, packed(expected, case_id))
                    self.assertEqual(summary, f'NV_UDP_SUMMARY 1 2 {len(expected)} {len(expected)} 0 0 0 0 0 0\n'.encode())

    def test_disabled_same_native_paths_zero_probe_work(self):
        for index in range(2):
            for case_id in range(1, 5):
                self.assertEqual(self.run_fixture('--off-'+str(case_id), index),
                                 (b'', b'NV_UDP_SUMMARY 1 1 0 0 0 0 0 0 0 0\n'))

    def test_faults_keep_native_paths_and_honest_summary(self):
        for index in range(2):
            for mode, records, success, faults in [('--clock-fault', 15, 15, '1 0'), ('--trace-fault', 16, 15, '0 1')]:
                data, summary = self.run_fixture(mode, index)
                self.assertEqual(len(data), records * 128)
                self.assertEqual(summary, f'NV_UDP_SUMMARY 1 2 {records} {success} {faults} 0 0 0 5\n'.encode())

    def test_emitted_flows_join_go_decoder_and_lifetime_checker(self):
        with tempfile.TemporaryDirectory(prefix='nv-composition-join-') as directory:
            path = Path(directory)
            for index in range(2):
                for mode in ['--1', '--2', '--3', '--4', '--off-1', '--off-2', '--off-3', '--off-4', '--clock-fault', '--trace-fault']:
                    data, summary = self.run_fixture(mode, index)
                    name = str(index)+'-'+mode[2:]
                    (path/(name+'.bin')).write_bytes(data)
                    (path/(name+'.summary')).write_bytes(summary)
            r = subprocess.run(['sh', 'tools/go.sh', 'test', '-count=1', '-v', '-run', '^TestCompositionNativeBodyEmissions$',
                                './tools/udp-probe-record'], cwd=ROOT, env=dict(os.environ, NOMVIUM_COMPOSITION_FIXTURES=directory),
                               capture_output=True, timeout=90, check=False)
            self.assertEqual(r.returncode, 0, r.stdout+r.stderr)
            self.assertNotIn(b'SKIP', r.stdout)
            self.assertIn(b'20 C emission/summary pairs joined; four complete flows per mode and rejection mutations passed', r.stdout)
            self.assertEqual(r.stderr, b'')
        self.assertFalse(path.exists())

    def test_composition_manifest_context_and_unchanged_patch(self):
        m = json.loads((FIXTURES / 'udp-composition.json').read_text())
        old = json.loads((FIXTURES / 'udp-callback.json').read_text())
        self.assertEqual(m['scope'], 'portable-probe-composition-v1')
        self.assertEqual(m['context_sha256'], '161614758228ee428150ea26786cb544fe7e10b8cbae4c6b80380a6b76be7901')
        for key in ['patch_sha256', 'core_sha256', 'files']:
            self.assertEqual(m[key], old[key])
        self.assertEqual(hashlib.sha256(self.patch.encode()).hexdigest(), m['patch_sha256'])
        self.assertEqual(hashlib.sha256((ROOT / 'tools/native/udp-composition-context.h').read_bytes()).hexdigest(),
                         m['context_sha256'])
        self.assertEqual(hashlib.sha256((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()).hexdigest(), m['core_sha256'])
        for line in (ROOT / 'tools/native/udp-composition-context.h').read_text().splitlines():
            self.assertEqual(line.rstrip(' \t'), line)


if __name__ == '__main__':
    unittest.main()
