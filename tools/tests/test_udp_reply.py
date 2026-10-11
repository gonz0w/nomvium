# SPDX-License-Identifier: BSD-3-Clause
"""Actual patched reply bodies with independent complete portable payload vectors."""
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


class ReplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='nv-reply-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.path = Path(cls.temp.name)
        cls.patch = (FIXTURES / 'udp-reply.patch').read_text()
        for filename, target, marker in [('reply-types.inc', 'util/netevent.h', 'TYPES'),
                                         ('reply-implementation.inc', 'util/netevent.c', 'IMPLEMENTATION')]:
            text = additions(cls.patch, target).split('/* BEGIN NOMVIUM SERVICE ' + marker + ' */', 1)[1]
            (cls.path / filename).write_text(text.split('/* END NOMVIUM SERVICE ' + marker + ' */', 1)[0])
        cls.binaries = []
        for explicit in [True, False]:
            binary = cls.path / ('reply-explicit' if explicit else 'reply-implicit')
            flags = [] if explicit else ['-DDISABLE_EXPLICIT_PORT_RANDOMISATION']
            r = subprocess.run(['cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror', *flags,
                                '-I', str(cls.path), '-I', str(ROOT / 'tools/native'), '-o', str(binary),
                                str(ROOT / 'tools/native/udp-reply-test.c')],
                               capture_output=True, timeout=30, check=False)
            if r.returncode or r.stdout or r.stderr:
                raise AssertionError(f'Patched reply compilation failed: {r.returncode} {r.stdout!r} {r.stderr!r}')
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

    def test_disabled_untagged_metadata_bounds_wrap_and_faults_preserve_original_paths(self):
        for index in [0, 1]:
            self.assertEqual(self.run_fixture('--selftest', index), b'reply lookup regression checks passed\n')

    def test_accepted_ipv6_and_uninterested_preserve_cancel_and_cleanup_order(self):
        records = prefix() + [lookup(6)] + cleanup_reply() + [service(2)]
        for index in [0, 1]:
            for mode in ['--accepted', '--ipv6', '--no-interest']:
                self.check_vectors(mode, records, index)

    def test_wrong_id_and_address_do_not_cancel_or_deliver_pending(self):
        for index in [0, 1]:
            self.check_vectors('--wrong-id', prefix() + [lookup(4, dns=1)] + [socket(6)] + cleanup() + [service(2)], index)
            self.check_vectors('--wrong-address', prefix() + [lookup(4)] + [socket(6)] + cleanup() + [service(2)], index)

    def test_empty_short_and_error_skip_header_and_lookup(self):
        for index in [0, 1]:
            for mode, reason, length, result in [('--empty', 3, 0, 0), ('--short', 3, 11, 0),
                                                 ('--error', 2, 0, -1), ('--error-min', 2, 0, -5)]:
                self.check_vectors(mode, prefix() + [lookup(reason, length=length, result=result)] + [socket(6)] + cleanup() + [service(2)], index)

    def test_threshold_action_preserves_counter_reset_and_return_errno(self):
        for index in [0, 1]:
            self.check_vectors('--threshold', prefix() + [lookup(4, dns=1)] + [socket(6)] + cleanup() + [service(2)], index)

    def test_freed_service_precedes_socket_timer_pending_cleanup(self):
        for index in [0, 1]:
            records = prefix() + [lookup(6)] + [timer(14), timer(15), service(2), socket(6), timer(14), timer(15), timer(11), pending(4)]
            self.check_vectors('--freed-service', records, index)

    def test_zero_fd_and_inclusive_wire_length(self):
        for index in [0, 1]:
            self.check_vectors('--fd-zero', prefix(fd=0) + [lookup(6, fd=0)] + cleanup_reply(fd=0) + [service(2)], index)
            self.check_vectors('--max-length', prefix() + [lookup(6, length=65535)] + cleanup_reply() + [service(2)], index)

    def test_repeated_wrong_then_accepted_receive_ids_are_distinct(self):
        for index in [0, 1]:
            self.check_vectors('--wrong-then-accepted', prefix() + [lookup(4, dns=1), lookup(6, receive=6)] + cleanup_reply() + [service(2)], index)

    def test_wrong_communication_point_preserves_matched_pending_and_receiving_binding(self):
        records = prefix() + [pending(3, pid=5, attempt=2), timer(10, tid=6, pid=5, attempt=2, arm=0), socket(5, fd=42, generation=7),
                              send(7, pid=5, attempt=2, fd=42, generation=7, dns=42), send(8, result=1, pid=5, attempt=2, fd=42, generation=7, dns=42),
                              timer(12, tid=6, pid=5, attempt=2, duration=376), timer(13, tid=6, pid=5, attempt=2, duration=376),
                              lookup(5, receive=8, fd=42, generation=7)]
        records += [socket(6)] + cleanup() + [socket(6, fd=42, generation=7)] + cleanup(pid=5, tid=6, attempt=2) + [service(2)]
        for index in [0, 1]:
            self.check_vectors('--wrong-point', records, index)

    def test_callback_retry_removes_old_tree_key_before_creating_new_attempt(self):
        for index in [0, 1]:
            generation, fd = (4, 41) if index == 0 else (8, 42)
            records = prefix() + [lookup(6), timer(14), timer(15), pending(3, pid=6, attempt=2), timer(10, tid=7, pid=6, attempt=2, arm=0)]
            if index == 1:
                records.append(socket(5, fd=fd, generation=generation))
            records += [send(7, pid=6, attempt=2, generation=generation, fd=fd), send(8, result=1, pid=6, attempt=2, generation=generation, fd=fd),
                        timer(12, tid=7, pid=6, attempt=2, duration=376), timer(13, tid=7, pid=6, attempt=2, duration=376)]
            if index == 1:
                records.append(socket(6))
            records += [timer(14), timer(15), timer(11), pending(4), socket(6, generation=generation, fd=fd)] + cleanup(pid=6, tid=7, attempt=2) + [service(2)]
            self.check_vectors('--retry', records, index)

    def test_nested_parent_is_retained_through_native_reply_cleanup(self):
        records = prefix() + [lookup(6)] + cleanup_reply() + [service(2)]
        for r in records[1:]:
            r['parent'] = 2
            for key in ['pid', 'tid', 'socket', 'receive']:
                if key in r:
                    r[key] += 1
        records.insert(1, record(18, sid=1, callback=2, reason=17))
        records.append(record(19, sid=1, callback=2, reason=17, result=19))
        for index in [0, 1]:
            self.check_vectors('--nested', records, index)

    def test_snapshot_survives_freed_binding_and_maximum_dns_id(self):
        for index in [0, 1]:
            self.check_vectors('--saved', [lookup(4, receive=1, fd=0, dns=65535, length=65535)], index)

    def test_patch_core_excerpt_identities_and_added_whitespace(self):
        m = json.loads((FIXTURES / 'udp-reply.json').read_text())
        self.assertEqual(m['scope'], 'partial-reply-lookup-v1')
        self.assertEqual(hashlib.sha256(self.patch.encode()).hexdigest(), m['patch_sha256'])
        for field, path in [('core_sha256', 'udp-probe-emitter.h'), ('context_sha256', 'udp-reply-context.h')]:
            self.assertEqual(hashlib.sha256((ROOT / 'tools/native' / path).read_bytes()).hexdigest(), m[field])
        self.assertEqual(self.patch.count('--- a/'), 6)
        for line in self.patch.splitlines():
            if line.startswith('+') and not line.startswith('+++'):
                self.assertEqual(line[1:].rstrip(' \t'), line[1:])
                self.assertFalse(line[1:].startswith(' \t'))


if __name__ == '__main__':
    unittest.main()
