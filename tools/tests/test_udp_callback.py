# SPDX-License-Identifier: BSD-3-Clause
"""Actual patched service callback bodies with independent complete portable payload vectors."""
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


def record(event, **values):
    return dict(event=event, **values)


def service(event):
    return record(event, sid=1)


def pending(event, pid=2, attempt=1, queued=False):
    return record(event, sid=1, pid=pid, attempt=attempt, reason=int(queued))


def timer(event, tid=3, pid=2, attempt=1, arm=1, duration=0):
    return record(event, role=2, sid=1, pid=pid, tid=tid, attempt=attempt, arm=arm, duration=duration)


def socket(event, fd=41, generation=4):
    return record(event, socket=generation, fd=fd)


def send(event, result=0, pid=2, attempt=1, fd=41, generation=4, dns=0, length=39):
    return record(event, sid=1, pid=pid, attempt=attempt, socket=generation, fd=fd,
                  dns=dns, length=length, result=result)


def cleanup(pid=2, tid=3, attempt=1, arm=1):
    return [timer(e, tid, pid, attempt, arm) for e in [14, 15, 11]] + [pending(4, pid, attempt)]


def prefix(failed=False, queued=False, fd=41, dns=0, length=39):
    records = [service(1), pending(3, queued=queued), timer(10, arm=0), socket(5, fd),
               send(7, fd=fd, dns=dns, length=length),
               send(8, result=int(not failed), fd=fd, dns=dns, length=length)]
    if not failed:
        records += [timer(12, duration=376), timer(13, duration=376)]
    return records


def lookup(reason, receive=5, fd=41, generation=4, dns=0, length=39, result=0):
    values = dict(receive=receive, socket=generation, fd=fd, dns=dns, length=length, result=result, reason=reason)
    if reason in [5, 6]:
        values.update(sid=1, pid=2, attempt=1)
    return record(9, **values)


def cleanup_reply(fd=41):
    return [timer(14), timer(15), socket(6, fd=fd), timer(14), timer(15), timer(11), pending(4)]



def frame(event, callback, parent=0, reason=16, result=0):
    return record(event, sid=1, pid=2, attempt=1, callback=callback, parent=parent,
                  reason=reason, result=result)


def action(callback, reason, status):
    return record(21, sid=1, parent=callback, reason=reason, result=status)


def delivered(callback, parent, error=0):
    return [frame(18, callback, parent, 17, error),
            frame(20, callback, parent, 8 if error else 0, error),
            frame(19, callback, parent, 17)]


def expected(mode):
    direct = mode in ['--error', '--fragment', '--retry', '--fragment-retry',
                      '--plain-retry', '--exhausted', '--send-failure']
    error = -1 if mode == '--error' else (-2 if direct else 0)
    cb = 5 if direct else 6
    out = prefix()
    if not direct:
        out += [lookup(6)] + [timer(e) for e in [14, 15]]
    out += [frame(18, cb, result=error)]
    udp = mode in ['--fragment', '--retry', '--fragment-retry', '--plain-retry',
                  '--formerr', '--notimpl', '--malformed']
    tcp = mode in ['--tcp-edns', '--tcp-plain']
    if udp or mode == '--send-failure':
        reason = 10 if mode in ['--fragment', '--formerr', '--notimpl', '--malformed'] else 9
        status = 7 if mode == '--fragment' else (5 if reason == 10 else (2 if mode == '--plain-retry' else 1))
        out += [action(cb, reason, status)]
    if udp:
        pid, tid, generation = cb + 1, cb + 2, cb + 3
        retry = [pending(3, pid, 2), timer(10, tid, pid, 2, 0), socket(5, fd=42, generation=generation),
                 send(7, pid=pid, attempt=2, generation=generation, dns=1, fd=42),
                 send(8, 1, pid=pid, attempt=2, generation=generation, dns=1, fd=42),
                 timer(12, tid, pid, 2, duration=376), timer(13, tid, pid, 2, duration=376)]
        out += [dict(r, parent=cb) for r in retry]
    if tcp:
        out += [action(cb, 11, 3 if mode == '--tcp-edns' else 4)]
    if not udp and not tcp:
        worker_error = -1 if mode in ['--error', '--backup-failure', '--caps-missing', '--send-failure'] else (-2 if mode == '--exhausted' else (-3 if mode == '--caps-mismatch' else 0))
        out += delivered(cb + 1, cb, worker_error)
        if mode in ['--multiple', '--backup-failure']:
            out += delivered(cb + 2, cb, worker_error)
        out += [dict(service(2), parent=cb)]
    out += [frame(19, cb)]
    out += [socket(6)] + cleanup()
    if udp:
        out += [socket(6, fd=42, generation=generation)] + cleanup(pid, tid, 2)
    if udp or tcp:
        out += [service(2)]
    return out

class CallbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='nv-callback-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.patch = (FIXTURES / 'udp-callback.patch').read_text()
        for filename, target, marker in [('callback-types.inc', 'util/netevent.h', 'TYPES'),
                                         ('callback-implementation.inc', 'util/netevent.c', 'IMPLEMENTATION')]:
            text = additions(cls.patch, target).split('/* BEGIN NOMVIUM SERVICE ' + marker + ' */', 1)[1]
            (cls.path / filename).write_text(text.split('/* END NOMVIUM SERVICE ' + marker + ' */', 1)[0])
        cls.binaries = []
        for explicit in [True, False]:
            binary = cls.path / ('callback-explicit' if explicit else 'callback-implicit')
            flags = [] if explicit else ['-DDISABLE_EXPLICIT_PORT_RANDOMISATION']
            r = subprocess.run(['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror', *flags,
                                '-I', str(cls.path), '-I', str(ROOT / 'tools/native'), '-o', str(binary),
                                str(ROOT / 'tools/native/udp-callback-test.c')],
                               capture_output=True, timeout=30, check=False)
            if r.returncode or r.stdout or r.stderr:
                raise AssertionError(f'Patched callback compilation failed: {r.returncode} {r.stdout!r} {r.stderr!r}')
            cls.binaries.append(binary)

    def run_fixture(self, mode, index=0):
        r = subprocess.run([str(self.binaries[index]), mode], capture_output=True, timeout=10, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr, b'')
        return r.stdout

    def check_vectors(self, mode, expected, index=0):
        data = self.run_fixture(mode, index)
        self.assertEqual(len(data), len(expected) * 128)
        for i, values in enumerate(expected):
            r = bytearray(128)
            r[:8] = b'NVUP' + bytes((1, values['event'], values.get('role', 0), values.get('reason', 0)))
            for offset, key in [(24, 'sid'), (32, 'pid'), (40, 'tid'), (48, 'arm'),
                                (56, 'callback'), (64, 'parent'), (72, 'receive'), (80, 'socket')]:
                struct.pack_into('<Q', r, offset, values.get(key, 0))
            struct.pack_into('<Q', r, 8, i + 1)
            struct.pack_into('<Q', r, 16, i + 1)
            struct.pack_into('<i', r, 88, values.get('fd', -1))
            struct.pack_into('<HH', r, 92, values.get('dns', 0), values.get('length', 0))
            for offset, key in [(96, 'result'), (100, 'duration'), (104, 'attempt')]:
                struct.pack_into('<i' if key == 'result' else '<I', r, offset, values.get(key, 0))
            struct.pack_into('<I', r, 108, 1)
            self.assertEqual(data[i * 128:(i + 1) * 128], bytes(r), (mode, index, i, values))

    def test_positive_error_and_exhausted_delivery(self):
        for index in range(2):
            for mode in ['--positive', '--error', '--exhausted']:
                with self.subTest(mode=mode, index=index):
                    self.check_vectors(mode, expected(mode), index)

    def test_retry_and_fragment_decisions_with_fresh_attempts(self):
        for index in range(2):
            for mode in ['--fragment', '--retry', '--fragment-retry', '--plain-retry', '--send-failure']:
                with self.subTest(mode=mode, index=index):
                    self.check_vectors(mode, expected(mode), index)

    def test_edns_parser_fallback_and_tcp_decisions(self):
        for index in range(2):
            for mode in ['--formerr', '--notimpl', '--malformed', '--tcp-edns', '--tcp-plain']:
                with self.subTest(mode=mode, index=index):
                    self.check_vectors(mode, expected(mode), index)

    def test_multiple_buffer_restore_backup_failure_and_deregistration(self):
        for index in range(2):
            for mode in ['--multiple', '--backup-failure', '--deregister']:
                with self.subTest(mode=mode, index=index):
                    self.check_vectors(mode, expected(mode), index)

    def test_caps_error_conversion_records_actual_worker_error(self):
        for index in range(2):
            for mode in ['--caps-missing', '--caps-mismatch']:
                with self.subTest(mode=mode, index=index):
                    self.check_vectors(mode, expected(mode), index)

    def test_edns_learning_dnssec_and_rtt_clock_guards(self):
        for index in range(2):
            for mode in ['--edns-negative', '--dnssec-edns', '--edns-positive', '--clock-backward', '--clock-long']:
                with self.subTest(mode=mode, index=index):
                    self.check_vectors(mode, expected(mode), index)

    def test_saved_frame_survives_pending_metadata_free(self):
        for index in range(2):
            self.check_vectors('--saved', [frame(18, 1), action(1, 9, 2), frame(19, 1)], index)

    def test_nested_actual_body_parent_and_worker_ancestry(self):
        for index in range(2):
            outer = record(18, sid=1, callback=2, reason=17)
            out = [service(1), outer]
            for r in expected('--positive')[1:]:
                r = dict(r)
                for key in ['pid', 'tid', 'socket', 'callback', 'receive']:
                    if r.get(key):
                        r[key] += 1
                r['parent'] = r['parent'] + 1 if r.get('parent') else 2
                out.append(r)
            out.append(record(19, sid=1, callback=2, reason=17))
            self.check_vectors('--nested', out, index)

    def test_disabled_untagged_bounds_faults_and_native_cleanup(self):
        for index in range(2):
            self.assertEqual(self.run_fixture('--selftest', index), b'service callback regression checks passed\n')

    def test_patch_core_excerpt_identities_and_added_whitespace(self):
        m = json.loads((FIXTURES / 'udp-callback.json').read_text())
        self.assertEqual(m['scope'], 'partial-service-callback-v1')
        self.assertEqual(hashlib.sha256(self.patch.encode()).hexdigest(), m['patch_sha256'])
        for field, path in [('core_sha256', 'udp-probe-emitter.h'), ('context_sha256', 'udp-callback-context.h')]:
            self.assertEqual(hashlib.sha256((ROOT / 'tools/native' / path).read_bytes()).hexdigest(), m[field])
        self.assertEqual(self.patch.count('--- a/'), 6)
        for line in self.patch.splitlines():
            if line.startswith('+') and not line.startswith('+++'):
                self.assertEqual(line[1:].rstrip(' \t'), line[1:])
                self.assertFalse(line[1:].startswith(' \t'))


if __name__ == '__main__':
    unittest.main()
