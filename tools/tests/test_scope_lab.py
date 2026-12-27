# SPDX-License-Identifier: BSD-3-Clause
import base64
import importlib.util
import json
import struct
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import uuid

SPEC = importlib.util.spec_from_file_location('scope_lab', Path(__file__).resolve().parents[1] / 'scope-lab.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


class ScopeLab(unittest.TestCase):
    def test_access(self):
        path, pin, analyzer, count = LAB.scope_profile({'mode': 'access'})
        self.assertEqual((LAB.digest(path), analyzer, count), (pin, 'scope-access', 24))
        cases = list(LAB.csv.DictReader(path.read_text().splitlines()))
        self.assertEqual([(c['client'], c['rcode']) for c in cases], [
            ('vpn', 'NOERROR'), ('guest', 'REFUSED'), ('wan', 'REFUSED'),
            ('lan', 'NOERROR'), ('lan', 'TLSFAIL'), ('lan', 'NOERROR')])
        self.assertEqual(set(LAB.FAULTS.values()), {'expired', 'wrong-name', 'wrong-ca', 'offline'})
        syn = (bytes(12) + b'\x08\x00\x45\0\0\x28' + bytes(5) + b'\x06\0\0'
               + LAB.SOURCE + LAB.AUTHORITY + struct.pack('!HH', 30100, 18530)
               + bytes(8) + b'\x50\x02' + bytes(6))
        self.assertEqual(LAB.tls_packet(syn), (True, 2))
        for index, value in ((23, 17), (20, 32), (30, 11), (12, 134), (37, 53), (46, 0)):
            bad = bytearray(syn)
            bad[index] = value
            with self.assertRaises(ValueError):
                LAB.tls_packet(bytes(bad))

    def test_tls_records(self):
        hello = b'\x16\x03\x03\x05\xf2' + bytes(1522)
        alert = b'\x17\x03\x03\x00\x13' + bytes(19)
        data = hello + alert
        self.assertEqual(LAB.tls_records(data), ((22, 1522), (23, 19)))
        for bad in (data[:-1], data+b'x', data+b'\x00\x01dns', hello*8, hello+b'\x17\x03\x03\0\0'):
            with self.assertRaises(ValueError):
                LAB.tls_records(bad)

    @staticmethod
    def tls_frame(port, seq, flags, payload=b'', reset=False):
        endpoints = LAB.AUTHORITY + LAB.SOURCE if reset else LAB.SOURCE + LAB.AUTHORITY
        ports = (18530, port) if reset else (port, 18530)
        numbers = (0, seq) if reset else (seq, 0)
        return (bytes(12) + b'\x08\x00\x45\0' + struct.pack('!H', 40+len(payload))
                + bytes(5) + b'\x06\0\0' + endpoints
                + struct.pack('!HHIIBB', *ports, *numbers, 80, flags) + bytes(6) + payload)

    def tls_connection(self, stage, port=31000, crossed=False):
        # Both initial sequence numbers wrap during the exchange.
        frames = []
        seq = [0xffffffff, 0xfffffffe]

        def send(side, flags, payload=b'', repeat=False):
            ack = 0 if flags == 2 else seq[1-side]
            number = (seq[side]-repeat) % 2**32
            frame = bytearray(self.tls_frame(port, 0, flags, payload, reset=bool(side)))
            struct.pack_into('!II', frame, 38, number, ack)
            frames.append(bytes(frame))
            seq[side] = (number+len(payload)+bool(flags & 3)) % 2**32

        send(0, 2)
        send(1, 18)
        send(0, 16)
        send(0, 16, b'part one')
        send(0, 24, b'part two')
        send(1, 16)
        send(1, 24, b'handshake')
        send(0, 16)
        if stage != 'fault':
            send(0, 24, b'finished')
            send(1, 16)
            for i in range(3 if stage == 'before' else 2):
                send(0, 24, b'query')
                send(1, 24, b'answer')
                if i >= 1:
                    send(0, 16)
        send(0, 24, b'alert')
        if crossed:
            send(0, 17)
            send(1, 17)
            # Neither side saw the other FIN before sending its own.
            frames[-1] = frames[-1][:42]+frames[-2][38:42]+frames[-1][46:]
            send(1, 17, repeat=True)
            send(0, 17, repeat=True)
            send(0, 16)
            send(1, 16)
        else:
            send(1, 17)
            send(0, 16)
            send(0, 17)
            send(1, 16)
        return frames

    def test_tls_transport(self):
        rows = [dict(lane='udp6', case=name, mode='expired' if name == 'fault' else 'valid')
                for name in ('vpn', 'guest', 'wan', 'before', 'fault', 'after')]
        opening = self.tls_connection('before')
        failures = [self.tls_connection('fault', 32000+i, crossed=i%2) for i in range(10)]
        recovery = self.tls_connection('after')
        windows = [opening[:-8], [], [], opening[-8:], sum(failures, []), recovery]
        ports = LAB.check_tls_transport(windows, rows)
        self.assertEqual(ports, {('udp6', 'before'): (31000,), ('udp6', 'after'): (31000,),
                                 ('udp6', 'fault'): tuple(range(32000, 32010))})
        # Order by the completed opening, even if a different SYN arrived first.
        interleaved = failures[0][:2]+failures[1]+failures[0][2:]+sum(failures[2:], [])
        changed = LAB.check_tls_transport(windows[:4]+[interleaved, recovery], rows)
        self.assertEqual(changed['udp6', 'fault'][:2], (32001, 32000))
        # Opposite directions of simultaneous closes can interleave differently.
        other = failures[1]
        alternate = other[:-6]+other[-6:-4][::-1]+other[-4:-2][::-1]+other[-2:][::-1]
        LAB.check_tls_transport(windows[:4]+[failures[0]+alternate+sum(failures[2:], []), recovery], rows)
        for i in (0, 3, 4, 5):
            frames = windows[i]
            for j, original in enumerate(frames):
                altered = [[], [original, original]]
                for offset in (35, 41, 45, 47):
                    bad = bytearray(original)
                    bad[offset] ^= 1
                    altered.append([bytes(bad)])
                for replacement in altered:
                    changed = frames[:j]+replacement+frames[j+1:]
                    with self.subTest(i=i, j=j), self.assertRaises(ValueError):
                        LAB.check_tls_transport(windows[:i]+[changed]+windows[i+1:], rows)
        with self.assertRaises(ValueError):
            LAB.check_tls_transport(windows[:3], rows[:3])

    @staticmethod
    def client_hello(names=None, session=bytes(32), extra=b''):
        if names is None:
            names = [b'upstream.test']
        prefix = (b'\x16\x03\x03\x05\xf2\x01\x00\x05\xee\x03\x03' + bytes(32)
                  + b'\x20' + session + b'\x00\x02\x13\x01\x01\x00')
        extensions = b'\x00\x2b\x00\x05\x04\x03\x04\x03\x03'+extra
        for name in names:
            entry = b'\0' + struct.pack('!H', len(name)) + name
            extensions += struct.pack('!HHH', 0, len(entry)+2, len(entry)) + entry
        pad = 1527-len(prefix)-2-len(extensions)-4
        extensions += struct.pack('!HH', 21, pad) + bytes(pad)
        return prefix + struct.pack('!H', len(extensions)) + extensions

    def test_client_hello_name(self):
        hello = self.client_hello()
        LAB.check_client_hello(hello)
        for names in ([], [b'upstream.test']*2, [b'upstream.TEST'], [b'other.test'], [b'']):
            with self.assertRaises(ValueError):
                LAB.check_client_hello(self.client_hello(names))
        # Keep the literal in the padding, outside any server_name extension.
        with self.assertRaises(ValueError):
            LAB.check_client_hello(self.client_hello([])[:-13]+b'upstream.test')
        for i in range(len(hello)):
            with self.assertRaises(ValueError):
                LAB.check_client_hello(hello[:i])
        for i in [0, 4, 5, 8, 10, 43, *range(76, 102), 117, 118]:
            with self.subTest(offset=i), self.assertRaises(ValueError):
                LAB.check_client_hello(hello[:i]+bytes([hello[i] ^ 255])+hello[i+1:])

    @staticmethod
    def server_hello(session=bytes(32)):
        return (bytes.fromhex('16030304ba020004b60303') + bytes(32) + b'\x20' + session
                + bytes.fromhex('130100046e002b0002030400330464') + bytes(1124))

    def test_tls_negotiation(self):
        client, server = self.client_hello(), self.server_hello()
        self.assertEqual(LAB.check_client_hello(client), bytes(32))
        self.assertEqual(LAB.check_server_hello(server), bytes(32))
        for extra in ('00290000', '002a0000', '0023000101'):
            with self.assertRaises(ValueError):
                LAB.check_client_hello(self.client_hello(extra=bytes.fromhex(extra)))
        for i in [0, 4, 5, 8, 10, 43, *range(76, 87), 89, 90]:
            with self.subTest(offset=i), self.assertRaises(ValueError):
                LAB.check_server_hello(server[:i]+bytes([server[i] ^ 255])+server[i+1:])
        for kind in (41, 42, 43):
            with self.assertRaises(ValueError):
                LAB.check_server_hello(server[:87]+struct.pack('!H', kind)+server[89:])
        for i in range(len(server)):
            with self.assertRaises(ValueError):
                LAB.check_server_hello(server[:i])

    def test_hello_pairs(self):
        a, b = bytes(32), bytes(range(32))
        clients = {30001: a, 30002: b}
        seen = set()
        for bad in ({30001: b, 30002: a}, {30001: a}, {30001: a, 30003: b}):
            with self.assertRaises(ValueError):
                LAB.check_hello_pairs(clients, bad, seen)
        repeated = {30001: a, 30002: a}
        with self.assertRaises(ValueError):
            LAB.check_hello_pairs(repeated, repeated, seen)
        LAB.check_hello_pairs(clients, clients, seen)
        LAB.check_hello_pairs({}, {}, seen)
        with self.assertRaises(ValueError):
            LAB.check_hello_pairs({31000: b}, {31000: b}, seen)

    def test_tls_windows(self):
        hello = self.client_hello()
        wrong = hello.replace(b'upstream.test', b'upstream.TEST')
        alert = b'\x17\x03\x03\0\x13' + bytes(19)
        query = b'\x17\x03\x03\0\x93' + bytes(147)
        healthy = hello + b'\x14\x03\x03\0\1\1\x17\x03\x03\0\x35' + bytes(53) + query*2
        frame = self.tls_frame
        syn = frame(30001, 99, 2)
        vpn = [syn, frame(30001, 100, 16, healthy[:107]), frame(30001, 207, 24, healthy[107:])]
        control = [frame(30001, 100+len(healthy), 24, query+alert)]
        after = [syn, frame(30001, 100, 24, healthy+alert)]
        fault = [[frame(port, 99, 2), frame(port, 100, 24, hello+alert)] for port in range(30001, 30011)]
        failures = sum(fault, [])
        active = {}
        for name, packets, count in [('vpn', vpn, 1), ('guest', [], 0), ('wan', [], 0),
                                     ('before', control, 0), ('fault', failures, 10), ('after', after, 1)]:
            mode = 'expired' if name == 'fault' else 'valid'
            observed, offered = LAB.check_tls_window(packets, name, mode, active)
            self.assertEqual((observed, len(offered)), (count, count))

        # Change the name without changing record lengths, then swap whole streams.
        for name, packets in [('after', [syn, frame(30001, 100, 24, wrong+healthy[len(hello):]+alert)]),
                              ('fault', [syn, frame(30001, 100, 24, wrong+alert)]+failures[2:]),
                              ('fault', after+failures[2:]), ('after', fault[0]),
                              ('fault', failures[:-2]), ('fault', failures+fault[0]),
                              ('vpn', vpn[:1]+vpn[2:]), ('before', []), ('before', control*2),
                              ('guest', control), ('wan', [syn]), ('after', after+after)]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                state = {}
                LAB.check_tls_window(vpn, 'vpn', 'valid', state)
                LAB.check_tls_window(packets, name, 'expired' if name == 'fault' else 'valid', state)

    def test_tls_replies(self):
        def record(kind, size, prefix=b''):
            return struct.pack('!BHH', kind, 0x303, size)+prefix+bytes(size-len(prefix))

        handshake = (self.server_hello()+record(20, 1, b'\x01')+
                     record(23, 27)+record(23, 361)+record(23, 96)+record(23, 53))
        answer, key = record(23, 436), record(23, 214)
        healthy = handshake+answer+key

        def inbound(port, seq, payload=b'', flags=24, ack=100):
            raw = bytearray(self.tls_frame(port, ack, flags, payload, reset=True))
            struct.pack_into('!I', raw, 38, seq % 2**32)
            return bytes(raw)

        def opening(port):
            return [self.tls_frame(port, 99, 2), inbound(port, 0xffffffff, flags=18)]

        start = opening(30001)
        vpn = start+[inbound(30001, 0, healthy[:700]), inbound(30001, 700, healthy[700:])]
        control = [inbound(30001, len(healthy), answer), inbound(30001, len(healthy+answer), flags=17)]
        after = vpn+[inbound(30001, len(healthy), flags=17)]
        failures = []
        for port in range(30001, 30011):
            close = inbound(port, len(handshake), flags=17)
            failures.extend(opening(port)+[inbound(port, 0, handshake), close, close])
        state = {}
        for name, packets in [('vpn', vpn), ('guest', []), ('wan', []), ('before', control),
                              ('fault', failures), ('after', after)]:
            echoes = LAB.check_tls_replies(packets, name, state)
            count = {'vpn': 1, 'fault': 10, 'after': 1}.get(name, 0)
            self.assertEqual(echoes, {30001+i: bytes(32) for i in range(count)})
        for name, packets in [
                ('vpn', start+[inbound(30001, 0, healthy[:86]+bytes([3])+healthy[87:])]),
                ('vpn', vpn[:1]+vpn[2:]), ('vpn', start+[inbound(30001, 0, healthy[:-1])]),
                ('vpn', start+[inbound(30001, 0, handshake+key+answer)]),
                ('vpn', vpn[:1]+[inbound(30001, 0xffffffff, flags=18, ack=101)]+vpn[2:]),
                ('vpn', vpn[:3]+[inbound(30001, 701, healthy[700:])]),
                ('vpn', start+[inbound(30002, 0, healthy)]),
                ('vpn', start+[inbound(30001, 0, flags=17), inbound(30001, 0, healthy)]),
                ('vpn', vpn+[inbound(30001, len(healthy)+1, flags=17)]),
                ('after', vpn), ('vpn', after),
                ('after', start+[inbound(30001, 0, healthy.replace(b'\x02\x00\x04', b'\x01\x00\x04', 1)), after[-1]]),
                ('after', start+[inbound(30001, 0, healthy+answer), control[-1]]),
                ('fault', failures[:-2]), ('fault', failures+[inbound(30010, len(handshake), answer)]),
                ('fault', failures[:-2]+[inbound(30010, len(handshake), answer),
                                         inbound(30010, len(handshake+answer), flags=17)]),
                ('fault', failures[:5]*10), ('guest', control), ('wan', control), ('before', []),
                ('before', [inbound(30001, 0, answer)]), ('before', control*2)]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                state = {}
                LAB.check_tls_replies(vpn, 'vpn', state)
                LAB.check_tls_replies(packets, name, state)

    def test_offline_resets(self):
        frames = []
        for port in range(30001, 30011):
            frames.extend([self.tls_frame(port, 0xffffffff, 2), self.tls_frame(port, 0, 20, reset=True)])
        self.assertEqual(LAB.check_tls_window(frames, 'fault', 'offline', {}), (10, {}))
        LAB.check_tls_transport([frames], [dict(case='fault', mode='offline')])
        for bad in (frames[:-1], frames[:-2], frames+[frames[1]], frames[:1]+[frames[3]]+frames[2:],
                    frames[:2]+frames[:-2],
                    [self.tls_frame(0, 0xffffffff, 2), self.tls_frame(0, 0, 20, reset=True)]+frames[2:],
                    [frames[0][:45]+b'X'+frames[0][46:]]+frames[1:],
                    [frames[0], frames[1][:41]+b'X'+frames[1][42:]]+frames[2:],
                    frames[:1]+[self.tls_frame(30001, 1, 20, reset=True)]+frames[2:],
                    [frames[1], frames[0]]+frames[2:]):
            with self.assertRaises(ValueError):
                LAB.check_tls_window(bad, 'fault', 'offline', {})

    def test_access_observers(self):
        first = self.tls_frame(31000, 1, 2)
        second = self.tls_frame(31001, 2, 2)
        reply = self.tls_frame(31000, 2, 20, reset=True)
        row = dict(before=dict(resolver=24, upstream=24), after=dict(resolver=234, upstream=234))
        report = dict(observations=[row], captures={'upstream': dict(resolver_sha256='left', peer_sha256='right')})

        def check(peer, pin='right'):
            def capture(frames, digest):
                return ([(24+i*70, frame) for i, frame in enumerate(frames)], digest, 24+70*len(frames))
            with mock.patch.object(LAB, 'packet_records', side_effect=[
                    capture([first, reply, second], 'left'), capture(peer, pin)]):
                return LAB.access_windows(Path('/synthetic'), report, [], [])

        # The two directions can interleave differently at the other endpoint.
        self.assertEqual(check([first, second, reply]), ([[first, reply, second]], [], [[first, second, reply]]))
        for peer in ([second, first, reply], [first, first, reply], [first, second], [first, second, reply, first]):
            with self.assertRaises(ValueError):
                check(peer)
        with self.assertRaises(ValueError):
            check([first, second, reply], 'changed')
        for side in ('resolver', 'upstream'):
            for pos in (25, 94):
                row['before'][side] = pos
                with self.assertRaises(ValueError):
                    check([first, second, reply])
            row['before'][side] = 24
        # Identical full captures, but the peer assigns one SYN to another case.
        report['observations'] = [
            dict(before=row['before'], after=dict(resolver=94, upstream=164)),
            dict(before=dict(resolver=94, upstream=164), after=row['after'])]
        with self.assertRaises(ValueError):
            check([first, second, reply])

    @staticmethod
    def plain_exchange(lane, number, port=32000):
        query, reply = LAB.plain_messages(lane, number)
        row = dict(lane=lane, number=number, start_ns=number*10, end_ns=number*10+1,
                   query_sha256=LAB.hashlib.sha256(query).hexdigest(),
                   reply_sha256=LAB.hashlib.sha256(reply).hexdigest())
        frames = []
        if lane.startswith('tcp'):
            # Client SYN wraps to zero. The peer starts at 99.
            q, a = len(query), 100+len(reply)
            segments = [(0, 2, 0xffffffff, 0, b''), (1, 18, 99, 0, b''), (0, 16, 0, 100, b''),
                        (0, 24, 0, 100, query), (1, 24, 100, q, reply),
                        (0, 17, q, a, b''), (1, 16, a, q+1, b''), (1, 17, a, q+1, b''),
                        (0, 16, q+1, a+1, b'')]
        else:
            segments = [(0, 0, 0, 0, query), (1, 0, 0, 0, reply)]
        for answer, flags, seq, ack, wire in segments:
            ports = (53, port) if answer else (port, 53)
            if lane.startswith('udp'):
                proto = 17
                data = struct.pack('!HHHH', *ports, 8+len(wire), 0) + wire
            else:
                proto = 6
                data = struct.pack('!HHIIBB6x', *ports, seq, ack, 80, flags) + wire
            hosts = (2, 1) if answer else (1, 2)
            if lane.endswith('4'):
                ip = (b'\x08\x00\x45\0' + struct.pack('!H5xB2x', 20+len(data), proto)
                      + b''.join(bytes([10, 58, 3, h]) for h in hosts))
            else:
                ip = (b'\x86\xdd\x60' + struct.pack('!3xHBx', len(data), proto)
                      + b''.join(struct.pack('!HH10xH', 0xfd58, 3, h) for h in hosts))
            frames.append(bytes(12) + ip + data)
        return row, frames

    def test_plain_collection(self):
        def console(tty, program):
            _, lane, role, number = program.split()
            self.assertEqual(role, 'plain')
            q, a = LAB.plain_messages(lane, int(number))
            return b'QUESTION '+base64.b64encode(q)+b'\nREPLY '+base64.b64encode(a)

        with tempfile.TemporaryDirectory() as directory, mock.patch.object(LAB, 'shell', side_effect=console), \
                mock.patch.object(LAB, 'barriers', return_value={}), mock.patch.object(LAB.time, 'sleep'):
            work = Path(directory)
            (work / 'controls').mkdir()
            report = dict(plaintext=[])
            with mock.patch.object(LAB, 'barrier', side_effect=range(48)):
                for first in (9, 13):
                    LAB.plain_controls(work, LAB.SENSORS, report, first)
            self.assertEqual(report['plaintext'][0]['peer_start'], [0, 2])
            self.assertEqual(report['plaintext'][0]['start_us'], 1)
            self.assertEqual(report['plaintext'][-1]['peer_end'], [45, 47])
            self.assertEqual(report['plaintext'][-1]['end_us'], 46)
            self.assertEqual([r['number'] for r in report['plaintext']], list(range(9, 17)))
            self.assertEqual(len(list((work / 'controls').iterdir())), 16)
            LAB.check_plain_files(work)
            for path in (work / 'controls').iterdir():
                original = path.read_bytes()
                for bad in (original[:-1], original+b'x', original[:-1]+b'x'):
                    path.write_bytes(bad)
                    with self.subTest(name=path.name), self.assertRaises(ValueError):
                        LAB.check_plain_files(work)
                path.write_bytes(original)
            target = work / 'controls/udp4-9.query'
            target.rename(work / 'copy')
            target.symlink_to(work / 'copy')
            with self.assertRaises(ValueError):
                LAB.check_plain_files(work)

    def test_access_sensor_lifecycle(self):
        guests = {'resolver': 'r', 'upstream': 'u'}
        calls = []

        def console(tty, command, seconds=30):
            calls.append((tty, command))
            if 'EXPORT_BEGIN' in command:
                raw = tty.encode()
                return (b'echo\nEXPORT_BEGIN\n0 packets dropped by kernel\nEXPORT_DATA\n'
                        + LAB.hashlib.sha256(raw).hexdigest().encode() + b'\n'
                        + raw.hex().encode() + b'\nEXPORT_END')

        with tempfile.TemporaryDirectory() as directory, mock.patch.object(LAB, 'shell', side_effect=console):
            root = Path(directory)
            for role in guests:
                (root / role).mkdir()
            report = {'mode': 'access'}
            LAB.start_sensors(guests, access=True)
            self.assertEqual(len(calls), 2)
            for (tty, command), (role, interface) in zip(calls, LAB.SENSORS.items(), strict=True):
                self.assertEqual(tty, guests[role])
                self.assertIn(f"-i {interface} -w /var/path.pcap '(udp or tcp) and port 53'", command)
                self.assertIn('kill -0 "$sensor"', command)
                self.assertTrue(command.endswith(
                    f"&& echo SENSOR_READY \"$sensor\" {interface} '(udp or tcp) and port 53'"))
            LAB.stop_sensors(root, guests, report)
            self.assertEqual(len(calls), 6)
            for i, (role, tty) in enumerate(guests.items()):
                self.assertEqual(calls[2+i*2], (tty, 'kill -INT "$sensor" && wait "$sensor"'
                                                     ' && echo SENSOR_STOPPED "$sensor"'))
                self.assertIn('sha256 -q /var/path.pcap', calls[3+i*2][1])
                self.assertEqual((root / role / 'native.pcap').read_bytes(), tty.encode())
                self.assertEqual(report['exports'][role]['pcap'], LAB.digest(root / role / 'native.pcap'))
            calls.clear()
            LAB.start_sensors(guests)
            self.assertEqual(len(calls), 3)
            self.assertIn("vport0 -w /var/client.pcap 'port 15353'", calls[0][1])
            for _, command in calls[1:]:
                self.assertIn("'ip and src host 10.58.3.1 and dst host 10.58.3.2'", command)

    def test_authority_lifecycle(self):
        ok = b'NV80_STATUS:0'
        inputs = {'secure.zone': 'a'*64, 'next.zone': 'b'*64}

        def echo(command):
            return f'# {command}; echo NV80_STATUS:$?'.encode()

        def launch(port, job):
            return [echo(f'nsd -d -c /var/scope/{port}.conf >/var/start{port} 2>&1 </dev/null & '
                         f'pid{port}=$!; sleep 2; kill -0 "$pid{port}" || (cat /var/start{port}; false)'), job, ok]

        def stop(port):
            return [echo(f'kill -TERM "$pid{port}" && wait "$pid{port}"'), ok]

        for mode in ('private', 'patched', 'privacy'):
            rows = []
            lines = [b'[1] 14', ok]+launch(15454, b'[2] 15')
            if mode != 'privacy':
                lines.extend(launch(15455, b'[3] 16'))
            for i, case in enumerate(('open', 'rotated', 'close')):
                if mode == 'privacy' and i < 2:
                    if i:
                        lines.extend(stop(53))
                    zone = ('secure.zone', 'next.zone')[i]
                    lines.extend([echo(f'cp /var/scope/{zone} /var/scope/active.zone && '
                                       'nsd-checkzone secure.test. /var/scope/active.zone && '
                                       'sha256 -q /var/scope/active.zone'),
                                  b'zone secure.test. is ok', inputs[zone].encode(), ok])
                    lines.extend(launch(53, f'[3] {16+i}'.encode()))
                rows.append(dict(case=case, peer_start=[10*i, 10*i+1], peer_end=[30, 31]))
                for stamp in rows[-1]['peer_start']+([30, 31] if case == 'close' else []):
                    lines.extend([echo('/root/client barrier'), f'BARRIER {stamp}'.encode(), ok])
            lines.extend(stop(53)+stop(15454) if mode == 'privacy' else stop(15454)+stop(15455))
            report = dict(mode=mode, observations=rows, inputs=inputs)
            LAB.check_authorities(lines, report)
            for i in range(len(lines)):
                with self.subTest(mode=mode, missing=i), self.assertRaises(ValueError):
                    LAB.check_authorities(lines[:i]+lines[i+1:], report)
            for old, new in [(b'[2] 15', b'[2] 14'), (b'[3] 16', b'[2] 16'), (b'15454.conf', b'53.conf'),
                             (b'BARRIER 10', b'BARRIER 11'), (ok, b'NV80_STATUS:1'),
                             (b'a'*64, b'b'*64), (b'next.zone', b'secure.zone')]:
                changed = [line.replace(old, new) for line in lines]
                if changed != lines:
                    with self.assertRaises(ValueError):
                        LAB.check_authorities(changed, report)
            with self.assertRaises(ValueError):
                LAB.check_authorities(lines+stop(15454), report)

    def test_scope_capture_consoles(self):
        lines = {'resolver': [], 'upstream': []}
        ok = b'NV80_STATUS:0'
        rows = [dict(case='close', start_us=101, end_us=201, peer_start=[100, 102], peer_end=[200, 202])]

        def shell(role, command, seconds=30):
            output = lines[role]
            output.append(f'# {command}; echo NV80_STATUS:$?'.encode())
            if command.startswith('tcpdump'):
                output.extend([b'[1] 14' if 'vport0' in command else b'[2] 15', ok])
            elif command.startswith('kill -INT'):
                output.append(ok)
            else:
                interface = 'vport0' if 'client.log' in command else LAB.SENSORS[role]
                raw = interface.encode()
                export = [b'EXPORT_BEGIN', b'tcpdump: listening on '+raw+b', link-type EN10MB',
                          b'0 packets dropped by kernel', b'EXPORT_DATA', LAB.hashlib.sha256(raw).hexdigest().encode(),
                          raw.hex().encode(), b'EXPORT_END']
                output.extend([*export, ok])
                return b'echo\n'+b'\n'.join(export)

        guests = {role: role for role in lines}
        report = dict(mode='privacy')
        with tempfile.TemporaryDirectory() as d, mock.patch.object(LAB, 'shell', side_effect=shell):
            root = Path(d)
            LAB.start_sensors(guests)
            for role, output in lines.items():
                (root / role).mkdir()
                resolver = role == 'resolver'
                command = b'# '+(b'kill -0 "$pid" && ' if resolver else b'')+b'/root/client barrier; echo NV80_STATUS:$?'
                for t in ([101, 201] if resolver else [100, 102, 200, 202]):
                    output.extend([command, f'BARRIER {t}'.encode(), ok])
            LAB.stop_sensors(root, guests, report)
        exports = report['exports']
        for role, output in lines.items():
            output.append(b'# halt')
            LAB.check_scope_sensor(output, role, rows, exports)
            for i in range(len(output)):
                with self.subTest(role=role, missing=i), self.assertRaises(ValueError):
                    LAB.check_scope_sensor(output[:i]+output[i+1:], role, rows, exports)
            for old, new in [(b'10.58.3.2', b'10.58.3.3'), (ok, b'NV80_STATUS:1'), (b'[2] 15', b'[2] 0'),
                             (b'BARRIER 10', b'BARRIER 11'), (b'path.pcap', b'other.pcap')]:
                with self.assertRaises(ValueError):
                    LAB.check_scope_sensor([line.replace(old, new) for line in output], role, rows, exports)
            with self.assertRaises(ValueError):
                LAB.check_scope_sensor(output, role, rows, {**exports, role: exports['listener']})
        with self.assertRaisesRegex(ValueError, 'capture job'):
            LAB.check_scope_sensor([line.replace(b'[2] 15', b'[2] 14') for line in lines['resolver']],
                                   'resolver', rows, exports)
        command = lines['resolver'][0]
        redraw = command[:78]+b'\r'+command[40:78]+b' '*40+b'<'+b'\x08'*41+command[78:]
        self.assertEqual(LAB.capture_echo(redraw), command)
        for bad in [redraw.replace(b'\r', b'\rx'), redraw.replace(b'<', b'!'), command*8]:
            with self.assertRaises(ValueError):
                LAB.capture_echo(bad)

    def test_scope_client_console(self):
        cases = [dict(case='open', client='allowed'), dict(case='deny-warm', client='denied')]
        rows = [dict(lane='udp4', role='denied', case='deny-warm', client_port=31000)]
        messages = {('udp4', 'deny-warm', 'query'): b'q', ('udp4', 'deny-warm', 'reply'): b'r'}
        lines = [b'# /root/client udp4 denied 2; echo NV80_STATUS:$?',
                 b'ENDPOINT 10.58.2.2:31000 10.58.1.1:15353 udp4 2', b'QUESTION cQ==', b'REPLY cg==',
                 b'NV80_STATUS:0', b'# halt']
        LAB.check_client_console(lines, 'denied', rows, cases, messages, access=False)
        for bad in [lines[:1]+[b'CONTROL REFUSED 10.58.2.2']+lines[1:], lines[:-1], lines+lines,
                    [line.replace(b'31000', b'32000') for line in lines], lines[:2]+lines[2:4][::-1]+lines[4:]]:
            with self.assertRaises(ValueError):
                LAB.check_client_console(bad, 'denied', rows, cases, messages, access=False)
        with self.assertRaises(ValueError):
            LAB.check_client_console(lines, 'denied', rows, cases[::-1], messages, access=False)

    def test_access_capture_commands(self):
        ok = b'NV80_STATUS:0'
        guests = {role: role for role in LAB.SENSORS}
        lines = {role: [] for role in guests}

        def shell(role, command, seconds=30):
            interface = LAB.SENSORS[role]
            data = lines[role]
            data.append(f'# {command}; echo NV80_STATUS:$?'.encode())
            if command.startswith('tcpdump'):
                data.extend([b'[2] 321', f'SENSOR_READY 321 {interface} (udp or tcp) and port 53'.encode(), ok])
            elif command.startswith('kill -INT'):
                data.extend([b'SENSOR_STOPPED 321', ok])
            else:
                export = [b'EXPORT_BEGIN', f'tcpdump: listening on {interface}, link-type EN10MB'.encode(),
                          b'0 packets dropped by kernel', b'EXPORT_DATA',
                          LAB.hashlib.sha256(b'capture').hexdigest().encode(), b'63617074757265', b'EXPORT_END']
                data.extend([*export, ok])
                return b'echo\n'+b'\n'.join(export)

        row = dict(lane='udp4', number=9, client_port=32000, start_us=101, end_us=201)
        report = dict(mode='access', observations=[], plaintext=[row])
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(LAB, 'shell', side_effect=shell):
            root = Path(directory)
            LAB.start_sensors(guests, access=True)
            for role in guests:
                (root / role).mkdir()
                lines[role].extend(LAB.plain_console_block(row))
            LAB.stop_sensors(root, guests, report)
        for role, data in lines.items():
            data.append(b'# halt')

            def check(values):
                bounds = LAB.check_sensor_console(values, role, report['exports'][role])
                LAB.check_access_capture(values, role, report, bounds)

            check(data)
            for i, line in enumerate(data):
                if line.startswith((b'# tcpdump ', b'# kill -INT ', b'# echo EXPORT_BEGIN', b'# halt')):
                    with self.subTest(role=role, missing=i), self.assertRaises(ValueError):
                        check(data[:i]+data[i+1:])
                    with self.assertRaises(ValueError):
                        check(data[:i]+[line]+data[i:])
            for old, new in [(b'port 53', b'port 54'), (b'-s 1600', b'-s 80'), (b'wait "$sensor"', b'true'),
                             (b'/var/path.log', b'/var/other.log'), (b'od -An', b'od -Ax')]:
                changed = [l.replace(old, new, 1) if l.startswith(b'# ') else l for l in data]
                with self.subTest(role=role, old=old), self.assertRaisesRegex(ValueError, 'capture commands'):
                    check(changed)

    def test_sensor_console(self):
        ok = b'NV80_STATUS:0'
        raw = b'capture'
        pin = LAB.hashlib.sha256(raw).hexdigest()
        for role, interface in [('resolver', 'vio2'), ('upstream', 'vio0')]:
            banner = f'tcpdump: listening on {interface}, link-type EN10MB'.encode()
            log = [banner, b'', b'8 packets received by filter', b'0 packets dropped by kernel']
            pins = dict(log=LAB.hashlib.sha256(b'\n'.join(log)+b'\n').hexdigest(), pcap=pin)
            start = [b'[2] 321', f'SENSOR_READY 321 {interface} (udp or tcp) and port 53'.encode(), ok]
            clocks = [b'BARRIER 101', ok, b'BARRIER 205', ok, b'BARRIER 311', ok]
            stop = [b'SENSOR_STOPPED 321', ok]
            export = [b'EXPORT_BEGIN', *log, b'EXPORT_DATA', pin.encode(), raw.hex().encode(), b'EXPORT_END', ok]
            lines = start+clocks+stop+export
            LAB.check_sensor_console(lines, role, pins)
            for i in (0, 1, 2, *range(len(start+clocks), len(lines))):
                with self.subTest(role=role, i=i), self.assertRaises(ValueError):
                    LAB.check_sensor_console(lines[:i]+lines[i+1:], role, pins)
            for bad in (start+lines, lines+stop, lines+export, start+stop+export,
                        clocks[:2]+start+clocks[2:]+stop+export,
                        start+clocks[:-2]+stop+clocks[-2:]+export, start+clocks+export+stop,
                        [b'[1] 322']+lines[1:], [start[0], start[1].replace(b'53', b'54')]+lines[2:],
                        start+clocks+[b'SENSOR_STOPPED 320', ok]+export,
                        start[:2]+[b'NV80_STATUS:1']+lines[3:],
                        start+clocks+stop[:1]+[b'NV80_STATUS:1']+export,
                        lines[:-1]+[b'NV80_STATUS:1']):
                with self.assertRaises(ValueError):
                    LAB.check_sensor_console(bad, role, pins)
            for key in pins:
                with self.assertRaises(ValueError):
                    LAB.check_sensor_console(lines, role, {**pins, key: '0'*64})
            # Even a matching digest cannot justify the wrong listening interface.
            wrong = banner.replace(interface.encode(), b'vio9')
            altered = LAB.hashlib.sha256(b'\n'.join([wrong, *log[1:]])+b'\n').hexdigest()
            with self.assertRaises(ValueError):
                LAB.check_sensor_console([wrong if l == banner else l for l in lines], role,
                                         dict(pins, log=altered))

    def test_plain_sensor_replay(self):
        # Independent guest clocks. Only the relative order on each guest matters.
        rows, expected = [], []
        packets = {role: [] for role in LAB.SENSORS}
        for number, lane in enumerate(LAB.LANES*2, 9):
            row, frames = self.plain_exchange(lane, number)
            rows.append(row)
            expected.append(self.plain_directions(frames))
            for i, role in enumerate(LAB.SENSORS):
                start = (i+1)*1000000 + number*100
                if role == 'resolver':
                    row.update(start_us=start, end_us=start+80)
                else:
                    row.update(peer_start=[start-8, start], peer_end=[start+80, start+88])
                for index, raw in enumerate(frames):
                    frame = bytearray(raw)
                    if lane.endswith('4'):
                        frame[24:26] = b'ip'
                    offset = (34 if lane.endswith('4') else 54) + (6 if lane.startswith('udp') else 16)
                    frame[offset:offset+2] = b'cs'
                    packets[role].append((start+10+index, bytes(frame)))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = {'plaintext': rows, 'exports': {}}

            def write(role, records, drops=0):
                folder = root / role
                folder.mkdir(exist_ok=True)
                data = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 1600, 1)
                for stamp, frame in records:
                    data += struct.pack('<4I', *divmod(stamp, 1000000), len(frame), len(frame)) + frame
                (folder / 'native.pcap').write_bytes(data)
                (folder / 'native.log').write_text(f'{drops} packets dropped by kernel\n')
                report['exports'][role] = {k: LAB.digest(folder / ('native.'+k)) for k in ('log', 'pcap')}

            for role in LAB.SENSORS:
                write(role, packets[role])
            LAB.check_plain_sensors(root, report, expected)
            for role, records in packets.items():
                self.assertEqual(report['sensors'][role]['frames'], 44)
                # Recompute the export pins around a corrupt TCP reply ACK.
                write(role, self.bad_plain_ack(records))
                with self.assertRaisesRegex(ValueError, 'client TCP sequence'):
                    LAB.check_plain_sensors(root, report, expected)
                stamp, first = records[0]
                last, reply = records[-1]
                close = rows[-1]['end_us'] if role == 'resolver' else rows[-1]['peer_end'][0]
                for bad in [records[1:], records[:-1], records+[records[-1]],
                            [(stamp-10, first)]+records[1:], [(stamp-8, first)]+records[1:], records+[(last+100, reply)],
                            records[:-1]+[(close-2, reply)],
                            records[:22]+[(records[21][0]+80, first)]+records[22:],
                            [(stamp, b'X'+first[1:])]+records[1:]]:
                    write(role, bad)
                    with self.assertRaises(ValueError):
                        LAB.check_plain_sensors(root, report, expected)
                write(role, records)
                (root / role / 'native.log').write_bytes(b'changed\n0 packets dropped by kernel\n')
                with self.assertRaisesRegex(ValueError, 'export changed'):
                    LAB.check_plain_sensors(root, report, expected)
                write(role, records, 2)
                with self.assertRaisesRegex(ValueError, 'tcpdump loss'):
                    LAB.check_plain_sensors(root, report, expected)
                write(role, records)
                key = 'start_us' if role == 'resolver' else 'peer_start'
                saved = rows[1][key]
                if role == 'resolver':
                    rows[1][key] = rows[0]['end_us']
                else:
                    edge = rows[0]['peer_end'][0]
                    rows[1][key] = [edge-8, edge]
                with self.assertRaises(ValueError):
                    LAB.check_plain_sensors(root, report, expected)
                rows[1][key] = saved

    @staticmethod
    def plain_directions(frames):
        if len(frames) == 2:
            return [[frames[0]], [frames[1]]]
        return [[frames[i] for i in indexes] for indexes in ((0, 2, 3, 5, 8), (1, 4, 6, 7))]

    @staticmethod
    def bad_plain_ack(records):
        # The opening UDP pair precedes the first TCP/IPv4 exchange.
        index = 2+4
        position, frame = records[index]
        changed = bytearray(frame)
        changed[34+11] ^= 1
        return records[:index]+[(position, bytes(changed))]+records[index+1:]

    def test_plain_controls(self):
        for number, lane in enumerate(LAB.LANES*2, 9):
            row, frames = self.plain_exchange(lane, number)
            self.assertEqual(LAB.check_plain_window(frames, row), self.plain_directions(frames))
            q, a = (3, 4) if lane.startswith('tcp') else (0, 1)
            with self.assertRaises(ValueError):
                LAB.tls_packet(frames[q])
            for bad in ([], frames[:-1], frames[::-1], frames+frames,
                        frames[:a]+[frames[a][:-1]+b'x']+frames[a+1:],
                        frames[:q]+[frames[q][:-1]]+frames[q+1:],
                        frames[:q]+[frames[q][:30]+b'X'+frames[q][31:]]+frames[q+1:],
                        frames[:a]+[self.tls_frame(31000, 1, 2)]+frames[a+1:]):
                with self.subTest(lane=lane, number=number), self.assertRaises(ValueError):
                    LAB.check_plain_window(bad, row)
            with self.assertRaises(ValueError):
                LAB.check_plain_window(frames, dict(row, reply_sha256='wrong'))

    def test_plain_tcp_sequence(self):
        for number, lane in [(10, 'tcp4'), (12, 'tcp6'), (14, 'tcp4'), (16, 'tcp6')]:
            row, frames = self.plain_exchange(lane, number)
            start = 34 if lane == 'tcp4' else 54
            for bad in (frames[3:5], frames[:2]+frames[3:], frames[:5], frames+frames[-1:],
                        frames[:6]+frames[6:8][::-1]+frames[8:]):
                with self.subTest(number=number, count=len(bad)), self.assertRaises(ValueError):
                    LAB.check_plain_window(bad, row)
            for i, frame in enumerate(frames):
                for field in (7, 11, 13):
                    changed = bytearray(frame)
                    changed[start+field] ^= 1
                    with self.subTest(number=number, i=i, field=field), self.assertRaises(ValueError):
                        LAB.check_plain_window(frames[:i]+[bytes(changed)]+frames[i+1:], row)

    def test_plain_schedule_and_observers(self):
        rows, records = [], []
        offset = 24
        for number, lane in enumerate(LAB.LANES*2, 9):
            row, frames = self.plain_exchange(lane, number, 32000+number)
            row['client_port'] = 31000  # Discard an unverified port on replay.
            row['before'] = dict.fromkeys(LAB.SENSORS, offset)
            for frame in frames:
                records.append((offset, frame))
                offset += 16+len(frame)
            row['after'] = dict.fromkeys(LAB.SENSORS, offset)
            rows.append(row)
        edge = rows[3]['after']
        denied = dict(start_ns=122, end_ns=129, before=edge, after=edge)
        report = dict(plaintext=rows, observations=[denied],
                      captures={'upstream': dict(resolver_sha256='r', peer_sha256='p')})

        def replay(peer, local=records):
            with mock.patch.object(LAB, 'packet_records', side_effect=[
                    (local, 'r', offset), (peer, 'p', offset)]):
                return LAB.access_windows(Path('/synthetic'), report, *LAB.control_schedule(report))[0]

        self.assertEqual(replay(records), [[]])
        self.assertEqual([r['client_port'] for r in rows], list(range(32009, 32017)))
        changed = self.bad_plain_ack(records)
        for local, peer in [(records, changed), (changed, records), (changed, changed)]:
            with self.assertRaisesRegex(ValueError, 'client TCP sequence'):
                replay(peer, local)
        # Same DNS payload but different link evidence at the second endpoint.
        with self.assertRaisesRegex(ValueError, 'plaintext observations disagree'):
            replay([(24, b'X'+records[0][1][1:])]+records[1:])
        for bad in ([], rows[:-1], rows[::-1], [rows[1]]+rows[1:],
                    [dict(rows[0], end_ns=101)]+rows[1:], rows[:-1]+[dict(rows[-1], start_ns=128)]):
            with self.assertRaises(ValueError):
                LAB.control_schedule(dict(report, plaintext=bad))
        # A plaintext control cannot be reassigned to the encrypted interval.
        rows[4]['before'] = rows[4]['after']
        denied['after'] = rows[4]['after']
        with self.assertRaises(ValueError):
            replay(records)

    def test_access_deadlines(self):
        for client in ('lan', 'vpn', 'guest', 'wan'):
            limit = (15 if client == 'lan' else 5)*10**9
            row = dict(start_ns=10, end_ns=10+limit)
            LAB.check_access_time(row, client, 10)
            for start, end in [(9, 10), (10, 10), (11, 10), (10, 11+limit), (10, 11.5)]:
                with self.assertRaises(ValueError):
                    LAB.check_access_time(dict(start_ns=start, end_ns=end), client, 10)

    def test_access_control_reset(self):
        def frame(reset, ack=0):
            path = (bytes([10, 58, 1, 2]), bytes([10, 58, 1, 1]))
            ports = (31000, 8953)
            if reset:
                path, ports = path[::-1], ports[::-1]
            return (bytes(12) + b'\x08\x00\x45\0\0\x28' + bytes(5) + b'\x06\0\0'
                    + b''.join(path) + struct.pack('!HHIIBB', *ports, 0xffffffff, ack, 80, 20 if reset else 2)
                    + bytes(6))

        probe = LAB.client_payload(frame(False), 'allowed', True)
        reset = LAB.client_payload(frame(True), 'allowed', True)
        wrong = LAB.client_payload(frame(True, 1), 'allowed', True)
        LAB.check_control_pair(probe, reset, 'udp4', 1)
        for first, second, lane, prefix in [(probe, wrong, 'udp4', 1), (reset, probe, 'udp4', 1),
                                           (probe, reset, 'tcp6', 1), (probe, reset, 'udp4', 4)]:
            with self.assertRaises(ValueError):
                LAB.check_control_pair(first, second, lane, prefix)

    @staticmethod
    def client_tcp_frames(start, subnet):
        def segment(reply, flags, seq, ack, payload=b''):
            client = bytes([10, 58, subnet, 2]) if start == 34 else struct.pack('!HH10xH', 0xfd58, subnet, 2)
            listener = bytes([10, 58, 1, 1]) if start == 34 else struct.pack('!HH10xH', 0xfd58, 1, 1)
            endpoints = listener+client if reply else client+listener
            ports = (15353, 31000) if reply else (31000, 15353)
            tcp = struct.pack('!HHIIBB6x', *ports, seq, ack, 80, flags)+payload
            if start == 34:
                header = b'\x08\x00\x45\0'+struct.pack('!H', 20+len(tcp))+bytes(5)+b'\x06\0\0'
            else:
                header = b'\x86\xdd\x60\0\0\0'+struct.pack('!H', len(tcp))+b'\x06\x40'
            return bytes(12)+header+endpoints+tcp

        frames = [segment(False, 2, 0xffffffff, 0), segment(True, 18, 100, 0),
                  segment(False, 16, 0, 101), segment(False, 24, 0, 101, b'query'),
                  segment(True, 24, 101, 5, b'reply'), segment(False, 17, 5, 106),
                  segment(True, 16, 106, 6), segment(True, 17, 106, 6), segment(False, 16, 6, 107)]
        return frames

    def test_access_client_tcp(self):
        for lane in ('tcp4', 'tcp6'):
            start = 34 if lane == 'tcp4' else 54
            frames = self.client_tcp_frames(start, 4)
            for frame in frames:
                LAB.client_payload(frame, 'allowed', True)
            LAB.check_client_tcp(frames, lane)
            with self.assertRaises(ValueError):
                LAB.check_client_tcp(frames, 'tcp4' if lane == 'tcp6' else 'tcp6')
            for i in range(len(frames)):
                for offset in (-1, 1, 7, 11, 13):
                    # Initial sequences are arbitrary, but later ACKs must agree.
                    changed = bytearray(frames[i])
                    changed[start+offset] ^= 1
                    with self.subTest(lane=lane, i=i, offset=offset), self.assertRaises(ValueError):
                        LAB.check_client_tcp(frames[:i]+[changed]+frames[i+1:], lane)
            for bad in [frames[:-1], frames+frames[:1], frames[:3]+frames[4:5]+frames[3:4]+frames[5:]]:
                with self.assertRaises(ValueError):
                    LAB.check_client_tcp(bad, lane)

    def test_denied_tcp_window(self):
        frames = self.client_tcp_frames(54, 2)
        row = dict(lane='tcp6', case='deny-cold', role='denied', before={'denied': 24})
        report = dict(observations=[row], captures={'denied': dict(peer_sha256='pin')})

        def check(data):
            offset, records = 24, []
            for frame in data:
                LAB.client_payload(frame, 'denied')
                records.append((offset, frame))
                offset += 16+len(frame)
            row['after'] = {'denied': offset}
            with mock.patch.object(LAB, 'packet_records', return_value=(records, 'pin', offset)):
                return LAB.check_client_link(Path('/synthetic'), report, 'denied', records, offset, access=False)

        self.assertEqual(check(frames), {('tcp6', 'deny-cold'): frames})
        # Identical captures on both ends can still record an invalid session.
        ack = bytearray(frames[-1])
        ack[54+11] ^= 1
        for bad in [frames[:-1], frames[:1]+frames, frames[:-1]+[bytes(ack)]]:
            with self.assertRaises(ValueError):
                check(bad)

    def test_tcp_listener_frames(self):
        for lane in ('tcp4', 'tcp6'):
            start = 34 if lane == 'tcp4' else 54
            frames = self.client_tcp_frames(start, 1)
            row = dict(case='close', lane=lane, role='allowed', start_us=10, end_us=40)
            windows = {(lane, 'close'): frames}
            listener = [(20+i, frame) for i, frame in enumerate(frames)]

            def replay(data):
                LAB.check_listener_frames([row], windows, data)

            replay(listener)
            for i, (stamp, frame) in enumerate(listener):
                with self.assertRaises(ValueError):
                    replay(listener[:i]+listener[i+1:])
                for offset in (0, start+13, start+16):
                    changed = bytearray(frame)
                    changed[offset] ^= 1
                    sample = listener[:i]+[(stamp, bytes(changed))]+listener[i+1:]
                    if offset == start+16 and i in (1, 4, 6, 7):
                        replay(sample)
                    else:
                        with self.assertRaises(ValueError):
                            replay(sample)
            for bad in (listener+listener[-1:], [(12, frames[0])]+listener[1:],
                        listener[:-1]+[(38, frames[-1])], listener[:1]+[(21, b'')]+listener[2:]):
                with self.assertRaises(ValueError):
                    replay(bad)

    def test_access_client_link(self):
        row = dict(lane='udp4', case='vpn', role='allowed', before={'allowed': 24}, after={'allowed': 152})
        report = dict(observations=[row], captures={'allowed': dict(peer_sha256='pin')})
        records = [(24+32*i, bytes([i])*16) for i in range(4)]

        def check(peer, pin='pin'):
            with mock.patch.object(LAB, 'packet_records', return_value=(peer, pin, 152)):
                LAB.check_client_link(Path('/synthetic'), report, 'allowed', records, 152, access=True)

        check(records)
        for peer, pin in [(records, 'other'), (records[::-1], 'pin'), (records[:-1], 'pin')]:
            with self.assertRaises(ValueError):
                check(peer, pin)
        for start, end in [(24.0, 152), (25, 152), (24, 151), (56, 152), (24, 120)]:
            row.update(before={'allowed': start}, after={'allowed': end})
            with self.assertRaises(ValueError):
                check(records)

    def test_access_status(self):
        lines = [b'[2] 123', b'version: 1.26.1', b'verbosity: 3', b'threads: 1',
                 b'modules: 2 [ validator iterator ]', b'uptime: 2 seconds',
                 b'options: control(namedpipe)', b'unbound (pid 123) is running...']
        pin = LAB.access_status(lines)
        self.assertEqual(pin, LAB.hashlib.sha256(b'\n'.join(lines)).hexdigest())
        for i, bad in enumerate([b'[1] 124', b'version: 1.26.2', b'verbosity: 0', b'threads: 2',
                                 b'modules: 1 [ iterator ]', b'uptime: -1 seconds',
                                 b'options: control(ssl)', b'unbound (pid 456) is running...']):
            with self.subTest(i=i), self.assertRaises(ValueError):
                LAB.access_status(lines[:i]+[bad]+lines[i+1:])
        records = (lines+[b'NV80_STATUS:0'])*12
        blocks = [[line.replace(b'123', str(pid).encode()) for line in lines] for pid in range(200, 212)]
        console = [line for block in blocks for line in block+[b'NV80_STATUS:0']]
        pids = LAB.check_status_console(console, [LAB.access_status(block) for block in blocks])
        self.assertEqual(pids['udp4', 'before'], b'200')
        self.assertEqual(pids['tcp4', 'fault'], b'204')
        self.assertEqual(pids['tcp6', 'after'], b'211')
        for bad in [records[:-1], records[9:], records+records[:9], records+[b'options: control(ssl)'],
                    records[:-1]+[b'NV80_STATUS:1']]:
            with self.assertRaises(ValueError):
                LAB.check_status_console(bad, [pin]*12)
        with self.assertRaises(ValueError):
            LAB.check_status_console(records, ['0'*64]+[pin]*11)

    def test_access_client_console(self):
        path, _, _, _ = LAB.scope_profile({'mode': 'access'})
        cases = list(LAB.csv.DictReader(path.read_text().splitlines()))
        messages = {('tcp6', 'wan', 'query'): b'q', ('tcp6', 'wan', 'reply'): b'r'}
        rows = [dict(lane='tcp6', role='denied', case='wan', client_port=31000)]
        lines = [b'boot', b'# /root/client tcp6 wan 3; echo NV80_STATUS:$?', b'CONTROL REFUSED fd58:5::2',
                 b'ENDPOINT [fd58:5::2]:31000 [fd58:1::1]:15353 tcp6 3', b'QUESTION cQ==', b'REPLY cg==',
                 b'NV80_STATUS:0', b'# halt', b'halted']

        def check(data):
            LAB.check_client_console(data, 'denied', rows, cases, messages)

        check(lines)
        for i in range(1, 8):
            with self.subTest(i=i), self.assertRaises(ValueError):
                check(lines[:i]+lines[i+1:])
        for bad in [lines[:2]+lines[1:], lines+[lines[4]], lines[:4]+lines[4:6][::-1]+lines[6:],
                    [line.replace(b'31000', b'32000') for line in lines],
                    [line.replace(b'5::2', b'2::2') for line in lines],
                    [line.replace(b'tcp6', b'udp6') for line in lines],
                    lines[:6]+[b'NV80_STATUS:1']+lines[7:]]:
            with self.assertRaises(ValueError):
                check(bad)

    def test_stage_sequence(self):
        lines, cache, controls, rows = [], {}, [], []
        ok = b'NV80_STATUS:0'
        status = [b'# unbound -d -c /var/scope.conf >/var/start 2>&1 </dev/null & pid=$!; '
                  b'sleep 2; kill -0 "$pid" && unbound-control -c /var/scope.conf status || '
                  b'(cat /var/start; false); echo NV80_STATUS:$?',
                  b'[2] 123', b'version: 1.26.1', b'verbosity: 3', b'threads: 1',
                  b'modules: 2 [ validator iterator ]', b'uptime: 2 seconds',
                  b'options: control(namedpipe)', b'unbound (pid 123) is running...', ok]

        peer, logs, peer_logs = [], {}, {}
        files = [b'# echo FILES && sha256 -q /var/scope.conf /var/unbound/scope/anchor /var/peer.pem; '
                 b'echo NV80_STATUS:$?', b'FILES', LAB.RESOLVER_CONFIG_SHA.encode(), b'a'*64, b'b'*64, ok]

        def finish(name):
            lines.extend([b'# kill -TERM "$pid" && wait "$pid"; echo NV80_STATUS:$?', ok])
            lines.extend(files)
            lines.append(b'# echo LOG && cat /var/start; echo NV80_STATUS:$?')
            logs[lane, name] = f'resolver {lane} {name}\ndone'.encode()
            lines.extend([b'LOG', *logs[lane, name].splitlines(), ok])
            if (lane, name) != ('tcp6', 'fault'):
                peer_logs[lane, name] = f'peer {lane} {name}'.encode()
                peer.extend([b'LOG', peer_logs[lane, name], ok])

        def interval(dest, **fields):
            start = len(lines)+1
            first = 1000+len(peer)
            dest.append(dict(fields, start_us=start, end_us=start+1,
                             peer_start=[first, first+1], peer_end=[first+2, first+3]))
            for stamp in range(first, first+4):
                peer.extend([f'BARRIER {stamp}'.encode(), ok])
            for stamp in (start, start+1):
                if dest is controls:
                    lines.append(b'# /root/client barrier; echo NV80_STATUS:$?')
                else:
                    lines.append(b'# kill -0 "$pid" && /root/client barrier; echo NV80_STATUS:$?')
                lines.extend([f'BARRIER {stamp}'.encode(), ok])
                if dest is controls and stamp == start:
                    number = len(controls)+8
                    transport = LAB.LANES[(number-9) % 4]
                    dest[-1].update(lane=transport, number=number, client_port=32000)
                    q, a = LAB.plain_messages(transport, number)
                    endpoints = ('10.58.3.1:32000 10.58.3.2:53' if transport.endswith('4')
                                 else '[fd58:3::1]:32000 [fd58:3::2]:53')
                    lines.extend([f'# /root/client {transport} plain {number}; echo NV80_STATUS:$?'.encode(),
                                  f'ENDPOINT {endpoints} {transport} {number}'.encode(),
                                  b'QUESTION '+base64.b64encode(q), b'REPLY '+base64.b64encode(a), ok])

        def dump(stage):
            value = stage.encode()
            lines.extend([b'# echo CACHE_BEGIN && unbound-control -c /var/scope.conf dump_cache; '
                          b'echo NV80_STATUS:$?', b'CACHE_BEGIN', value, b'EOF', ok])
            cache[f'{lane}-{stage}.cache'] = LAB.hashlib.sha256(value+b'\nEOF').hexdigest()

        for _ in range(4):
            interval(controls)
        for lane in LAB.LANES:
            lines.extend(files+status)
            dump('cold')
            for name in ('vpn', 'guest', 'wan'):
                interval(rows, lane=lane, case=name)
                dump(name)
            interval(rows, lane=lane, case='before')
            finish('before')
            for name, stage in [('fault', 'fault-cold'), ('after', 'recovery-cold')]:
                lines.extend(files+status)
                dump(stage)
                interval(rows, lane=lane, case=name)
                finish(name)
        for _ in range(4):
            interval(controls)
        report = dict(cache=cache, observations=rows, plaintext=controls)
        report.update(inputs={'anchor': 'a'*64}, bundle_sha256='b'*64)
        LAB.check_stage_sequence(lines, report, 'resolver', logs)
        LAB.check_stage_sequence(peer, report, 'upstream', peer_logs)
        sensor = b'[1] 456'
        LAB.check_resolver_commands(lines, report, sensor)
        for collision in (b'[2] 456', b'[1] 123'):
            with self.assertRaisesRegex(ValueError, 'live capture job'):
                LAB.check_resolver_commands(lines, report, collision)
        for i, line in enumerate(lines):
            if line.startswith(b'# ') or line == ok:
                with self.subTest(missing=i), self.assertRaises(ValueError):
                    LAB.check_resolver_commands(lines[:i]+lines[i+1:], report, sensor)
        stop = next(i for i, line in enumerate(lines) if line.startswith(b'# kill -TERM'))
        for bad in (lines[:stop]+lines[stop+2:], lines[:stop]+[b'# extra', ok]+lines[stop:],
                    lines[:stop]+lines[stop:stop+2]+lines[stop:], lines+[b'# extra', ok]):
            LAB.check_stage_sequence(bad, report, 'resolver', logs)
            with self.assertRaises(ValueError):
                LAB.check_resolver_commands(bad, report, sensor)
        for old, new in [(b'kill -0', b'echo'), (b'dump_cache', b'load_cache'), (b'wait "$pid"', b'wait "$other"'),
                         (b'cat /var/start', b'cat /var/other'), (b'control -c', b'control -s')]:
            bad = [line.replace(old, new) for line in lines]
            with self.assertRaises(ValueError):
                LAB.check_resolver_commands(bad, report, sensor)
        for pos, line in enumerate(lines):
            if not line.startswith(b'# /root/client ') or b' plain ' not in line:
                continue
            block = lines[pos:pos+5]
            for extra in (b'client: unexpected error', b'CONTROL REFUSED 10.58.3.1', b'NV80_STATUS:1'):
                for gap in (pos, pos+5, pos+6):
                    with self.subTest(pos=pos, gap=gap, extra=extra), self.assertRaises(ValueError):
                        LAB.check_stage_sequence(lines[:gap]+[extra]+lines[gap:], report, 'resolver', logs)
            for n in range(5):
                with self.subTest(pos=pos, n=n), self.assertRaises(ValueError):
                    LAB.check_stage_sequence(lines[:pos+n]+[block[n]+b'x']+lines[pos+n+1:],
                                             report, 'resolver', logs)
            for bad in (lines[:pos]+lines[pos+5:], lines[:pos]+block+lines[pos:],
                        lines[:pos]+block[1:4]+lines[pos:],
                        lines[:pos-2]+block+lines[pos-2:pos]+lines[pos+5:],
                        lines[:pos]+[block[0], block[1].replace(b'32000', b'31000')]+lines[pos+2:]):
                with self.assertRaises(ValueError):
                    LAB.check_stage_sequence(bad, report, 'resolver', logs)
        k = peer.index(b'LOG')
        for bad in (peer[2:], peer+[b'LOG', b'offline', ok], peer[:2]+peer[:2]+peer[4:],
                    peer[:k]+peer[k+3:], peer[:k]+peer[k+3:k+5]+peer[k:k+3]+peer[k+5:],
                    peer[:k+2]+[b'NV80_STATUS:1']+peer[k+3:], peer[:k+2],
                    peer[:k+1]+[b'wrong peer']+peer[k+2:]):
            with self.assertRaises(ValueError):
                LAB.check_stage_sequence(bad, report, 'upstream', peer_logs)
        j = lines.index(b'FILES')
        k = lines.index(b'LOG')
        i = lines.index(b'fault-cold')
        for bad in (lines[:j]+lines[j+5:], lines[:j+2]+[b'c'*64]+lines[j+3:],
                    lines[:j+4]+[b'NV80_STATUS:1']+lines[j+5:],
                    lines[:k+1]+[b'changed resolver']+lines[k+2:], lines[:-2], lines+lines[-2:], [b'BARRIER 9']+lines[1:],
                    lines[:i]+[b'vpn']+lines[i+1:], lines[:i+2]+[b'NV80_STATUS:1']+lines[i+3:],
                    lines[:i-4]+lines[i-2:i+3]+lines[i-4:i-2]+lines[i+3:],
                    lines[:i-2]+lines[i+3:i+7]+lines[i-2:i+3]+lines[i+7:],
                    lines[:i+1], lines[:i]+[bytes(16385)]+lines[i+1:]):
            with self.assertRaises(ValueError):
                LAB.check_stage_sequence(bad, report, 'resolver', logs)

    def test_stage_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            root = work / 'upstream'
            root.mkdir()
            offline = root / 'tcp6-fault.log'
            for lane in LAB.LANES:
                for stage in ('before', 'fault', 'after'):
                    path = root / f'{lane}-{stage}.log'
                    if path != offline:
                        path.write_bytes(b'log')
            self.assertEqual(len(LAB.stage_logs(work, 'upstream')), 11)
            path.write_bytes(bytes(1 << 20))
            with self.assertRaisesRegex(ValueError, 'exceed console'):
                LAB.stage_logs(work, 'upstream')
            path.write_bytes(b'log')
            offline.write_bytes(b'log')
            with self.assertRaisesRegex(ValueError, 'offline peer'):
                LAB.stage_logs(work, 'upstream')
            path.unlink()
            path.symlink_to(offline)
            with self.assertRaisesRegex(ValueError, 'regular access'):
                LAB.access_evidence_bytes(path)

    def test_access_console_limits(self):
        with self.assertRaises(ValueError):
            LAB.check_access_consoles(Path('/synthetic'), {}, [], {})
        old = dict(console_sha256=dict.fromkeys(('allowed', 'denied', 'resolver'), 'a'*64))
        with self.assertRaisesRegex(ValueError, 'missing access consoles'):
            LAB.check_access_consoles(Path('/synthetic'), old, [], {})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'console.log'
            path.write_bytes(b'one\r\r\ntwo\r\nthree\rfour\n')
            pin = LAB.digest(path)
            self.assertEqual(LAB.access_console(path, pin)[:3], [b'one', b'two', b'three\rfour'])
            for bad in [b'other', b'', bytes(1 << 20)+b'x']:
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    LAB.access_console(path, pin if bad == b'other' else LAB.digest(path))

    def test_access_config_pin(self):
        script = (LAB.ROOT / 'tools/native/scope80.sh').read_bytes()
        base = script.split(b"cat > /var/scope.conf <<'EOF'\n")[1].split(b'stub-zone:')[0]
        extra = script.split(b"cat >> /var/access.conf <<'EOF'\n")[1].split(b'EOF\n')[0]
        self.assertEqual(LAB.hashlib.sha256(base+extra).hexdigest(), LAB.RESOLVER_CONFIG_SHA)

    def test_resolver_files(self):
        report = dict(inputs=dict(anchor='a'*64), bundle_sha256='b'*64)
        pins = [LAB.RESOLVER_CONFIG_SHA, 'a'*64, 'b'*64]
        output = b'command\nFILES\n'+('\n'.join(pins)).encode()
        with mock.patch.object(LAB, 'shell', return_value=output) as shell:
            self.assertEqual(LAB.resolver_files('tty', report), pins)
            self.assertIn('sha256 -q /var/scope.conf /var/unbound/scope/anchor /var/peer.pem',
                          shell.call_args.args[1])
        for bad in [output[:-1], output+b'\nextra', output.replace(b'FILES', b'OTHER'),
                    output.replace(b'a'*64, b'b'*64), output.replace(b'FILES', b'FILES\nFILES')]:
            with mock.patch.object(LAB, 'shell', return_value=bad), self.assertRaises(ValueError):
                LAB.resolver_files('tty', report)
        stages = [dict(lane=lane, case=name, mode=mode, before=pins, after=pins)
                  for lane in LAB.LANES
                  for name, mode in zip(('before', 'fault', 'after'), ('valid', LAB.FAULTS[lane], 'valid'))]
        LAB.check_resolver_stages(stages, report)
        for bad in [stages[:-1], stages[::-1], stages+stages[:1], stages[:2]+stages[:1]+stages[3:]]:
            with self.assertRaises(ValueError):
                LAB.check_resolver_stages(bad, report)
        for edge in ('before', 'after'):
            for i in range(3):
                changed = pins.copy()
                changed[i] = '0'*64
                with self.assertRaises(ValueError):
                    LAB.check_resolver_stages(stages[:-2]+[dict(stages[-2], **{edge: changed}), stages[-1]], report)

    def test_peer_inventory(self):
        certs = {name: name.encode() for name in LAB.PEER_CERTS}
        lines = [b'DER '+name.encode()+b' '+base64.b64encode(raw) for name, raw in certs.items()]
        self.assertEqual(LAB.peer_certificates(lines[::-1]), certs)
        for bad in [lines[:-1], lines+lines[:1], lines[1:]+lines[1:2]]:
            with self.assertRaises(ValueError):
                LAB.peer_certificates(bad)
        prefix = lines[0].rsplit(b' ', 1)[0]+b' '
        for bad in (b'DER ../other YQ==', prefix+b'', prefix+b'YQ=!', prefix+b'YR==',
                    prefix+base64.b64encode(bytes(16385))):
            with self.assertRaises(ValueError):
                LAB.peer_certificates([bad]+lines[1:])

    def test_access_trust_handoff(self):
        ok = b'NV80_STATUS:0'
        runtime = [b'RUNTIME_BEGIN', ok]
        certs = {name: name.encode() for name in LAB.PEER_CERTS}
        pins = {name: LAB.hashlib.sha256(raw).hexdigest() for name, raw in certs.items()}
        pem = b'-----BEGIN CERTIFICATE-----\ndHJ1c3RlZC1jYQ==\n-----END CERTIFICATE-----\n'
        report = dict(peers=dict(der_sha256=pins), bundle_sha256=LAB.hashlib.sha256(pem).hexdigest(),
                      observations=[])

        def echo(cmd):
            return b'# '+cmd+b'; echo NV80_STATUS:$?'

        resolver = runtime.copy()
        for part in pem.splitlines():
            resolver.extend([echo(b"echo '"+part+b"' >> /var/peer.pem"), ok])
        resolver.extend([echo(b'sha256 -q /var/peer.pem'), report['bundle_sha256'].encode(), ok,
                         echo(b'unbound-checkconf /var/scope.conf && sha256 /var/scope.conf'),
                         b'unbound-checkconf: no errors in /var/scope.conf',
                         b'SHA256 (/var/scope.conf) = '+LAB.RESOLVER_CONFIG_SHA.encode(), ok,
                         echo(b'tcpdump ...'), echo(b'echo FILES && sha256 -q /var/scope.conf '
                                                   b'/var/unbound/scope/anchor /var/peer.pem'), b'FILES'])
        with tempfile.TemporaryDirectory() as d:
            public = Path(d)
            (public / 'trusted-ca.der').write_bytes(certs['trusted-ca'])
            LAB.check_access_trust(resolver, 'resolver', report, public, {})
            for i in range(2, len(resolver)-1):
                with self.subTest(resolver=i), self.assertRaises(ValueError):
                    LAB.check_access_trust(resolver[:i]+resolver[i+1:], 'resolver', report, public, {})

        upstream = runtime+[echo(b'/root/client peer prepare')]
        upstream.extend(b'DER '+name.encode()+b' '+base64.b64encode(raw) for name, raw in certs.items())
        upstream.extend([ok, echo(b'nsd -d -c /var/scope/53.conf >/var/plain-start 2>&1 </dev/null & '
                                  b'plain=$!; sleep 2; kill -0 "$plain"'), b'[1] 10', ok])

        def clocks(values):
            for stamp in values:
                upstream.extend([echo(b'/root/client barrier'), f'BARRIER {stamp}'.encode(), ok])

        upstream.extend([echo(b'tcpdump ...'), b'[2] 11', b'SENSOR_READY 11 vio0 (udp or tcp) and port 53', ok])
        report['plaintext'] = [dict(peer_start=[t, t+1], peer_end=[t+2, t+3])
                               for t in (*range(0, 16, 4), *range(112, 128, 4))]
        clocks(range(16))
        upstream.extend([echo(b'nsd -d -c /var/scope/15454.conf >/var/nsd-start 2>&1 </dev/null & '
                              b'nsd=$!; sleep 2; kill -0 "$nsd"'), b'[3] 12', ok])
        logs = {}
        for lane, fault in LAB.FAULTS.items():
            for name in ('vpn', 'guest', 'wan', 'before', 'fault', 'after'):
                mode = fault if name == 'fault' else 'valid'
                stamp = 16+4*len(report['observations'])
                row = dict(lane=lane, case=name, peer_start=[stamp, stamp+1], peer_end=[stamp+2, stamp+3])
                report['observations'].append(row)
                ready = b'READY '+pins.get(mode, '').encode()
                if name in ('vpn', 'fault', 'after') and mode != 'offline':
                    launch = [echo(b'/root/client peer '+mode.encode()+b' >/var/tls 2>&1 </dev/null & '
                                   b'peer=$!; sleep 1; kill -0 "$peer" && cat /var/tls'), b'[4] 13', ready, ok]
                    upstream.extend(launch)
                if mode == 'offline':
                    offline = len(upstream)
                clocks(range(stamp, stamp+4))
                if name in ('before', 'fault', 'after') and mode != 'offline':
                    logs[lane, name] = ready
                    upstream.extend([echo(b'kill -TERM "$peer" && { wait "$peer"; echo LOG; cat /var/tls; }'),
                                     b'Terminated ', b'LOG', ready, ok])
        upstream.extend([echo(b'kill -TERM "$nsd" && wait "$nsd"'), ok])
        clocks(range(112, 128))
        upstream.extend([echo(b'kill -TERM "$plain" && wait "$plain"'), ok, echo(b'kill -INT "$sensor"')])

        def check(lines):
            LAB.check_access_trust(lines, 'upstream', report, None, logs)

        check(upstream)
        for i in range(2, len(upstream)):
            with self.subTest(upstream=i), self.assertRaises(ValueError):
                check(upstream[:i]+upstream[i+1:])
        for old, new in [(b'[4] 13', b'[4] 12'), (b'[4] 13', b'[3] 13'), (b'peer wrong-ca', b'peer valid'),
                         (b'DER valid dmFsaWQ=', b'DER valid YQ=='), (b'READY ', b'READY 0')]:
            with self.assertRaises(ValueError):
                check([line.replace(old, new) for line in upstream])
        with self.assertRaises(ValueError):
            check(upstream[:offline]+launch+upstream[offline:])
        with self.assertRaises(ValueError):
            check(upstream+launch)

    def test_recheck_certificates(self):
        with tempfile.TemporaryDirectory() as directory:
            public = Path(directory)
            ca = public / 'trusted-ca.der'
            ca.write_bytes(b'fixture')
            pin = LAB.digest(ca)
            receipt = dict(der_sha256={'trusted-ca': pin, 'valid': 'leaf'}, start_utc='start', end_utc='end')
            pem = b'-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n'
            bundle = LAB.hashlib.sha256(pem).hexdigest()
            with mock.patch.object(LAB, 'command', return_value=json.dumps(receipt)) as run:
                LAB.recheck_certificates(public, receipt, bundle)
                self.assertEqual(run.call_args.args[-4:], (str(public), pin, 'start', 'end'))
                for bad in [dict(receipt, end_utc='later'), dict(receipt, der_sha256={'trusted-ca': pin})]:
                    with self.assertRaises(ValueError):
                        LAB.recheck_certificates(public, bad, bundle)
                with self.assertRaises(ValueError):
                    LAB.recheck_certificates(public, receipt, '0'*64)
                for raw in [b'other', b'', bytes(16385)]:
                    ca.write_bytes(raw)
                    with self.assertRaises(ValueError):
                        LAB.recheck_certificates(public, receipt, bundle)

    @staticmethod
    def access_path(stage):
        entries = [(98, b'info: DelegationPoint<.>: 0 names (0 missing), 1 addrs (0 result, 1 avail) parentNS'),
                   (98, b'info: adding trusted key secure.test. DNSKEY IN'),
                   (98, b'info: start of service (unbound 1.26.1).'), (99, b'info: control cmd:  status')]

        def exchange(question, key=False):
            validator = b'info: validator operate: query '+question
            targets = b'info: processQueryTargets: '+question
            send = [b'info: sending query: '+question, b'debug: sending to target: <.> 10.58.3.2#18530']
            iterator = b'info: iterator operate: query '+question
            block = [validator, b'info: resolving '+question, targets]
            if stage == 'fault':
                retry = send+[b'debug: outnettcp got tcp error -1']*2+[
                    b'debug: tcp error for address 10.58.3.2 port 18530', iterator, targets]
                return block+retry*5+[b'debug: return error response SERVFAIL', validator]
            block.extend(send+[iterator])
            if not key:
                block.extend([b'info: normalize: removing promiscuous RRset: secure.test. NS IN',
                              b'info: normalize: removing irrelevant RRset: ns.secure.test. A IN'])
            return block+[b'info: response for '+question, b'info: reply from <.> 10.58.3.2#18530',
                          b'info: query response was ANSWER', b'info: finishing processing for '+question, validator]

        numbers = [1, 3] if stage == 'before' else [4 if stage == 'fault' else 5]
        for number in numbers:
            question = f'load0{number}.secure.test. A IN'.encode()
            client = b'10.58.4.2' if number == 1 else b'10.58.1.2'
            block = [b'info: '+client+b' '+question]+exchange(question)
            if number in (1, 5):
                block.append(b'info: prime trust anchor')
                block.extend(exchange(b'secure.test. DNSKEY IN', key=True))
                block.extend([b'info: validate keys with anchor(DS): sec_status_secure',
                              b'info: Successfully primed trust anchor secure.test. DNSKEY IN',
                              b'info: validator operate: query '+question])
            if stage != 'fault':
                block.extend([b'info: validate(positive): sec_status_secure', b'info: validation success '+question])
            entries.extend((106 if number == 3 else 100, line) for line in block)
        n = len(numbers)
        tail = [b'info: service stopped (unbound 1.26.1).',
                (f'info: server stats for thread 0: {n} queries, 0 answers from cache, {n} recursions, '
                 '0 prefetch, 0 rejected by ip ratelimiting').encode(),
                b'info: server stats for thread 0: requestlist max 0 avg 0 exceeded 0 jostled 0',
                (f'info: mesh has 0 recursion states (0 with reply, 0 detached), 0 waiting replies, '
                 f'{n} recursion replies sent, 0 replies dropped, 0 states jostled out').encode(),
                b'info: average recursion processing time 0.05 sec', b'info: histogram of recursion processing times',
                b'info: [25%]=0 median[50%]=0 [75%]=0', b'info: lower(secs) upper(secs) recursions',
                f'info:    0.032768    0.065536 {n}'.encode()]
        return entries+[(107, line) for line in tail]

    def test_access_resolver_path(self):
        for stage in ('before', 'fault', 'after'):
            entries = self.access_path(stage)
            first = dict(case='vpn' if stage == 'before' else stage, lane='udp4',
                         start_us=100000000, end_us=100999999)
            last = dict(first, case=stage, start_us=106000000, end_us=106999999) if stage == 'before' else first

            def check(data):
                LAB.check_access_path(data, first, last)

            check(entries)
            dump = b'info: control cmd:  dump_cache'
            sampled = entries[:4]+[(99, dump)]+entries[4:]
            if stage == 'before':
                start = next(i for i, (t, _) in enumerate(sampled) if t == 106)
                sampled[start:start] = [(101, dump), (103, dump), (105, dump)]
                with self.assertRaises(ValueError):
                    check(sampled[:start]+sampled[start+1:])
            check(sampled)
            with self.assertRaises(ValueError):
                check(sampled[:4]+[(99, dump)]+sampled[4:])
            for i in range(len(entries)):
                with self.subTest(stage=stage, missing=i), self.assertRaises(ValueError):
                    check(entries[:i]+entries[i+1:])
                with self.subTest(stage=stage, extra=i), self.assertRaises(ValueError):
                    check(entries[:i]+entries[i:i+1]+entries[i:])
            for old, new in [(b'#18530', b'#53'), (b'10.58.1.2 ', b'10.58.5.2 '),
                             (b'0 replies dropped', b'1 replies dropped'), (b'0 answers from cache', b'1 answers from cache')]:
                with self.assertRaises(ValueError):
                    check([(stamp, text.replace(old, new)) for stamp, text in entries])
            for old, new in [(99, 101), (100, 101), (107, 99)]+([(106, 100)] if stage == 'before' else []):
                with self.assertRaises(ValueError):
                    check([(new if stamp == old else stamp, text) for stamp, text in entries])

    def test_access_startup_precedes_vpn(self):
        path = LAB.scope_profile({'mode': 'access'})[0]
        cases = list(LAB.csv.DictReader(path.read_text().splitlines()))[:4]
        rows = [dict(lane='udp4', case=case['case'], mode='valid', start_us=t*1000000,
                     end_us=t*1000000+500000, start_ns=t*10, end_ns=t*10+1)
                for case, t in zip(cases, (100, 102, 104, 106), strict=True)]
        report = dict(observations=rows, peers=dict(der_sha256=dict(valid='pin')))
        key = ('udp4', 'before')
        startup = (b'[98] unbound[512:0] notice: init module 0: validator\n'
                   b'[98] unbound[512:0] notice: init module 1: iterator')
        startup += b'\n'+b'\n'.join(f'[{stamp}] unbound[512:0] '.encode()+text
                                    for stamp, text in self.access_path('before'))
        logs = dict(resolver={key: startup}, upstream={key: b'peer'})
        opening = {31000: bytes(32)}
        offers = [(1, opening), (0, {}), (0, {}), (0, {})]
        with mock.patch.object(LAB, 'LANES', ('udp4',)), \
                mock.patch.object(LAB, 'check_tls_replies', side_effect=[opening, {}, {}, {}]*2+[{}]), \
                mock.patch.object(LAB, 'check_tls_window', side_effect=offers*2+offers[:1]), \
                mock.patch.object(LAB, 'check_peer') as peer:
            LAB.check_access_stages(report, cases, [[]]*4, logs, {key: b'512'}, {key: (31000,)})
            peer.assert_called_once_with([b'peer'], 'valid', 'pin', 'before', (31000,))
            logs['resolver'][key] = startup.replace(b'[98]', b'[105]').replace(b'[99]', b'[105]').replace(
                b'[100]', b'[105]')
            with self.assertRaisesRegex(ValueError, 'diagnostic outside'):
                LAB.check_access_stages(report, cases, [[]]*4, logs, {key: b'512'}, {key: (31000,)})
            logs['resolver'][key] = startup
            with self.assertRaisesRegex(ValueError, 'mismatched'):
                LAB.check_access_stages(report, cases, [[]]*4, logs, {key: b'512'}, {key: (31000,)})

    def test_resolver_diagnostics(self):
        start = [b'[98] unbound[512:0] notice: init module 0: validator',
                 b'[98] unbound[512:0] notice: init module 1: iterator']
        prefix = b'[100] unbound[512:0] '
        healthy = start+[prefix+b'info: start of service']
        row = dict(mode='valid', start_us=100500000, end_us=101100000)
        LAB.check_resolver_log(b'\n'.join(healthy), b'512', row, 1)
        for bad in (start[:1], start[::-1], healthy+[prefix+b'error: failure'],
                    healthy+[prefix+b'debug: return error response SERVFAIL']):
            with self.assertRaises(ValueError):
                LAB.check_resolver_log(b'\n'.join(bad), b'512', row, 1)

        for mode, reason in [('wrong-name', b'Hostname mismatch'),
                             ('wrong-ca', b'unable to get local issuer certificate'),
                             ('expired', b'certificate has expired'), ('offline', None)]:
            row['mode'] = mode
            lines = start.copy()
            for i in range(10):
                if reason:
                    lines.extend([prefix+b'error: ssl handshake failed crypto error:14FFF086:SSL routines:'
                                  b'(UNKNOWN)SSL_internal:certificate verify failed',
                                  prefix+b'error: ssl handshake cert error: '+reason,
                                  prefix+b'notice: ssl handshake failed 10.58.3.2 port 18530'])
                else:
                    lines.append(prefix+b'error: SSL_handshake syscall: Broken pipe')
                lines.append(prefix+b'debug: outnettcp got tcp error -1')
                if i % 2:
                    lines.append(prefix+b'debug: tcp error for address 10.58.3.2 port 18530')
            lines.extend([prefix+b'debug: configured stub or forward servers failed -- returning SERVFAIL',
                          b'[101] unbound[512:0] debug: return error response SERVFAIL'])
            raw = b'\n'.join(lines)
            LAB.check_resolver_log(raw, b'512', row, 10)
            for bad in (raw.replace(b'512:0', b'513:0', 1), raw.replace(b'512:0', b'512:1'),
                        raw.replace(b'[100]', b'[99]'), raw.replace(b'[101]', b'[102]'),
                        raw.replace(b'[101]', b'[99]'), raw.replace(b'18530', b'18531', 1),
                        raw.replace(reason or b'Broken pipe', b'unexpected', 1),
                        b'\n'.join(lines[:-1]), b'\n'.join(lines[:3]+lines[2:]),
                        b'\n'.join(lines[:2]+lines[2:4][::-1]+lines[4:])):
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    LAB.check_resolver_log(bad, b'512', row, 10)
            with self.assertRaises(ValueError):
                LAB.check_resolver_log(raw, b'512', row, 9)

    def test_tls_peer_evidence(self):
        accepted = b'ACCEPT 10.58.3.1:31000 10.58.3.2:18530'
        lines = [b'READY pin', accepted, b'SELECT pin sni=expected', b'END remote error: tls: unknown certificate']
        LAB.check_peer(lines, 'wrong-name', 'pin', 'fault', (31000,))
        repeated = lines + [accepted.replace(b'31000', b'31001')]+lines[2:]
        LAB.check_peer(repeated, 'wrong-name', 'pin', 'fault', (31000, 31001))
        for event in (b'SELECT other sni=expected', b'SELECT pin', b'SELECT pin sni=absent',
                      b'SELECT pin sni=other', b'HANDSHAKE 0304 resumed=false', b'ACCEPT'):
            with self.assertRaises(ValueError):
                LAB.check_peer(repeated[:-2]+[event, repeated[-1]], 'wrong-name', 'pin', 'fault', (31000, 31001))
        for bad in (lines[:-1], lines[:2]+lines[3:], lines + [b'FRAME 128'], lines + [b'DNS AAAA'], [b'READY other'] + lines[1:]):
            with self.assertRaises(ValueError):
                LAB.check_peer(bad, 'wrong-name', 'pin', 'fault', (31000,))
        with self.assertRaises(ValueError):
            LAB.check_peer(lines, 'wrong-ca', 'pin', 'fault', (31000,))
        for mode, alert in [('wrong-name', b'unknown certificate'),
                            ('wrong-ca', b'unknown certificate authority'), ('expired', b'expired certificate')]:
            end = b'END remote error: tls: '+alert
            ports = tuple(range(31000, 31010))
            transcript = lines[:1]
            for port in ports:
                transcript.extend([f'ACCEPT 10.58.3.1:{port} 10.58.3.2:18530'.encode(), lines[2], end])
            LAB.check_peer(transcript, mode, 'pin', 'fault', ports)
            for changed in (ports[::-1], ports[:-1], ports[:1]+ports[:-1]):
                with self.assertRaises(ValueError):
                    LAB.check_peer(transcript, mode, 'pin', 'fault', changed)
            for bad in (end+b' extra', b'END remote error: tls: unrelated', end[:-1]):
                with self.assertRaises(ValueError):
                    LAB.check_peer(transcript[:-1]+[bad], mode, 'pin', 'fault', ports)
        healthy = [b'READY pin', accepted, b'SELECT pin sni=expected', b'HANDSHAKE 0304 resumed=false']
        for name, kind in [('load05.secure.test.', 1), ('secure.test.', 48)]:
            data = b'ID' + LAB.padded_question(name, kind)
            self.assertEqual(len(data), 128)
            healthy.extend([b'FRAME 128', b'DNS '+base64.b64encode(data)])
        LAB.check_peer(healthy, 'valid', 'pin', 'after', (31000,))
        for event in (b'ACCEPT', accepted.replace(b'31000', b'31001'), accepted.replace(b'18530', b'53'),
                      accepted.replace(b'3.1:', b'4.1:'), accepted.replace(b'3.2:', b'3.3:')):
            with self.assertRaises(ValueError):
                LAB.check_peer([healthy[0], event]+healthy[2:], 'valid', 'pin', 'after', (31000,))
        for bad in (healthy + [b'FRAME 12'], healthy + [b'END invalid question size'],
                    healthy[:3] + [b'HANDSHAKE 0304 resumed=true'] + healthy[4:],
                    healthy[:3] + [b'HANDSHAKE 0303 resumed=false'] + healthy[4:],
                    healthy[:2] + [b'SELECT pin sni=other'] + healthy[3:],
                    healthy[:2] + [b'SELECT other sni=expected'] + healthy[3:], healthy[:2] + healthy[3:],
                    healthy[:4] + healthy[6:] + healthy[4:6],
                    healthy[:1] + healthy[2:3] + healthy[1:2] + healthy[3:],
                    healthy[:4] + healthy[5:6] + healthy[4:5] + healthy[6:]):
            with self.assertRaises(ValueError):
                LAB.check_peer(bad, 'valid', 'pin', 'after', (31000,))
        healthy[-1] = b'DNS '+base64.b64encode(data[:-1]+b'x')
        with self.assertRaises(ValueError):
            LAB.check_peer(healthy, 'valid', 'pin', 'after', (31000,))

    def test_private_authority(self):
        path, pin, analyzer, count = LAB.scope_profile({'mode': 'private'})
        self.assertEqual((LAB.digest(path), analyzer, count), (pin, 'scope-private', 64))
        cases = {c['case']: c for c in LAB.csv.DictReader(path.read_text().splitlines())}
        self.assertEqual(sum(LAB.expected_questions(c).total() for c in cases.values()), 31)
        self.assertEqual(LAB.expected_questions(cases['signed']).total(), 13)
        self.assertEqual(LAB.expected_questions(cases['denied']).total(), 0)
        for key in ('lease4', 'lease6'):
            self.assertEqual(next(iter(LAB.expected_questions(cases[key])))[:2], struct.pack('!H', 15455))

        case = cases['blocked4']
        question = next(iter(LAB.expected_questions(case)))
        ports = b'\x01\x02' + question[:2]
        query = b'ID' + question[2:]
        reply = b'ID\x85' + query[3:-11] + b'answer'

        def frame(reverse, wire):
            endpoints = LAB.AUTHORITY + LAB.SOURCE if reverse else LAB.SOURCE + LAB.AUTHORITY
            udp = (ports[2:]+ports[:2] if reverse else ports) + struct.pack('!HH', len(wire)+8, 0)
            return (bytes(12) + b'\x08\x00\x45\0' + struct.pack('!H', len(wire)+28)
                    + bytes(4) + b'\x40\x11\0\0' + endpoints + udp + wire)

        rows = [dict(lane=lane, before={'resolver': 24}, after={'resolver': 900}) for lane in LAB.LANES]
        request, response = (24, frame(False, query)), (150, frame(True, reply))
        pair = [request, response]
        self.assertEqual(len(LAB.authority_answers(pair, rows, [case])), 4)
        for bad in (pair[:-1], pair[::-1], pair+[(300, frame(True, reply))],
                    [request, (150, frame(True, b'XX'+reply[2:]))],
                    pair+[(300, request[1]), (450, frame(True, reply+b'x'))]):
            with self.assertRaises(ValueError):
                LAB.authority_answers(bad, rows, [case])

    def test_local_forwarding_replies(self):
        cases = {c['case']: c for c in LAB.csv.DictReader(LAB.MATRIX.read_text().splitlines())}
        for name, kind, flags, body in [
                ('private-ptr', 12, '84000001000100010002',
                 'c00c000c000100000000000e066c6f6164303104686f6d65c021c00e00020001000000000005026e73c00e'
                 'c05100010001000000000004c6336435'),
                ('forward-miss', 1, '84030001000000010001',
                 'c01900060001000000000026026e73c0190a686f73746d6173746572c01978c3d8410000003c0000003c0001518000000000'),
                ('reverse-miss', 12, '84030001000000010001',
                 'c01000060001000000000026026e73c0100a686f73746d6173746572c01078c3d8410000003c0000003c0001518000000000')]:
            case = cases[name]
            wire = bytes.fromhex(flags)+LAB.upstream_question(case['qname'], kind)
            wire += bytes.fromhex(body+'00002904d0000080000000')
            self.assertEqual(LAB.unsigned_private_reply(case, case['qname']), wire)

    def test_scope_dnskey_generations(self):
        def replies(generation, n):
            return [bytes(42)+struct.pack('!H', i)+bytes(10)+LAB.ZONE_KEY+generation for i in range(n)]

        report = dict(mode='privacy', interval=['start', 'end'], inputs={'anchor': 'first', 'next-anchor': 'next'})
        old, new = replies(b'a', 8), replies(b'b', 64)
        windows = [([], old), ([], new)]

        def receipt(*args, data):
            self.assertEqual(data[:2], bytes(2))
            self.assertEqual(args[-2:], ('start', 'end'))
            return LAB.hashlib.sha256(data).hexdigest().encode()+b'\n'

        with mock.patch.object(LAB, 'command', side_effect=receipt) as run:
            result = LAB.verify_dnskeys(Path('.'), report, windows)
            self.assertEqual([v['replies'] for v in result.values()], [8, 64])
            self.assertEqual([c.args[-4:-2] for c in run.call_args_list],
                             [('data/anchor', 'first'), ('data/next-anchor', 'next')])
            self.assertEqual([c.kwargs['data'][-1:] for c in run.call_args_list], [b'a', b'b'])
            for bad in (windows[::-1], windows[:1], [([], old+new[:-1])], [([], old+old*8)]):
                with self.assertRaisesRegex(ValueError, 'inventory'):
                    LAB.verify_dnskeys(Path('.'), report, bad)
            report['mode'] = 'private'
            pairs = [(b'', frame) for frame in old[:4]]
            self.assertEqual(LAB.verify_dnskeys(Path('.'), report, pairs)['anchor']['replies'], 4)
            self.assertEqual(run.call_args.args[-5], 'forward')
        with mock.patch.object(LAB, 'command', return_value=b'wrong'):
            with self.assertRaisesRegex(ValueError, 'receipt'):
                LAB.verify_dnskeys(Path('.'), report, pairs)

    def test_scope_signed_answers(self):
        report = dict(mode='privacy', interval=['start', 'end'], inputs={'anchor': 'first', 'next-anchor': 'next'})
        generations = [{LAB.HOST_A: value, LAB.ZONE_KEY: b'key', LAB.REFERRAL: b'parent'} for value in (b'a', b'b')]
        windows = [([], [bytes(44)+value]*n) for value, n in ((b'a', 8), (b'b', 24))]

        def receipt(*args, data):
            return LAB.hashlib.sha256(data).hexdigest().encode()+b'\n'

        with mock.patch.object(LAB, 'command', side_effect=receipt) as run:
            result = LAB.verify_signed_answers(Path('.'), report, windows, generations)
            self.assertEqual([sum(v['replies_by_sha256'].values()) for v in result.values()], [8, 24])
            self.assertEqual([c.args[-3] for c in run.call_args_list], ['first', 'next'])
            self.assertEqual([c.kwargs['data'] for c in run.call_args_list], [b'\0\0a', b'\0\0b'])
            for bad in (windows[:1], windows+windows, windows[1:]*2):
                with self.assertRaisesRegex(ValueError, 'inventory'):
                    LAB.verify_signed_answers(Path('.'), report, bad, generations)
        with mock.patch.object(LAB, 'command', return_value=b'wrong'):
            with self.assertRaisesRegex(ValueError, 'receipt'):
                LAB.verify_signed_answers(Path('.'), report, windows, generations)

    def test_forward_signed_replies(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            data = work / 'data'
            data.mkdir()
            anchor = 'secure.test. 3600 IN DNSKEY 257 3 15 '+base64.b64encode(bytes(32)).decode()
            (data / 'anchor').write_text(anchor+'\n')
            lines = [anchor]
            records = [('secure.test.', 'DNSKEY'), ('secure.test.', 'SOA'), ('secure.test.', 'NS'),
                       ('ns.secure.test.', 'A'), ('local.secure.test.', 'NSEC')]
            for label, address in [('load01', '192.0.2.1'), ('load02', '192.0.2.2'), ('load03', '192.0.2.3'),
                                   ('local', '10.58.4.9'), ('office', '10.58.4.9')]:
                lines.append(f'{label}.secure.test. 3600 IN A {address}')
                records.append((label+'.secure.test.', 'A'))
            for i, (name, kind) in enumerate(records, 1):
                sig = base64.b64encode(bytes([i])*64).decode()
                lines.append(f'{name} 3600 IN RRSIG {kind} 15 {name.count(".")} 3600 '
                             f'20261227000000 20261224000000 7 secure.test. {sig}')
            (data / 'secure.zone').write_text('\n'.join(lines)+'\n')
            report = dict(mode='patched', inputs={p.name: LAB.digest(p) for p in data.iterdir()})
            fixed = LAB.signed_replies(work, report, forwarding=True)
            self.assertEqual(len(fixed), 4)
            self.assertEqual(fixed[LAB.ZONE_KEY][:10], bytes.fromhex('85000001000200000001'))
            self.assertEqual(fixed[LAB.HOST_A][-75:-11], b'\x04'*64)
            report['mode'] = 'private'
            signed = LAB.signed_replies(work, report, forwarding=True)
            self.assertEqual(len(signed), 6)
            ds = LAB.upstream_question('local.secure.test.', 43)
            self.assertEqual(signed[ds][:10], bytes.fromhex('85000001000000040001'))
            self.assertEqual(signed[ds][-75:-11], b'\x05'*64)
            self.assertIn(bytes.fromhex('0006400000000003'), signed[ds])
            self.assertNotIn(ds, fixed)
            self.assertNotIn(LAB.upstream_question('load02.secure.test.', 1), signed)

        path = LAB.scope_profile({'mode': 'private'})[0]
        case, = [c for c in LAB.csv.DictReader(path.read_text().splitlines()) if c['case'] == 'signed']
        with mock.patch.object(LAB, 'LANES', ('udp4',)):
            requests, rows, _ = self.upstream_records([case])
            requests.insert(2, requests.pop())
            packets = []
            for _, request in requests:
                wire = request[42:44]+signed[request[54:-11]]
                reply = request[:26]+LAB.AUTHORITY+LAB.SOURCE+request[36:38]+request[34:36]
                reply += struct.pack('!HH', len(wire)+8, 0)+wire
                packets.extend([request, reply[:16]+struct.pack('!H', len(reply)-14)+reply[18:]])

            def check(frames):
                records, offset = [], 24
                for frame in frames:
                    records.append((offset, frame))
                    offset += 16+len(frame)
                rows[0]['after']['resolver'] = offset
                LAB.attribute(records, offset, rows, [case], 'resolver')
                return LAB.forward_exchanges(records, rows, [case], 'resolver', signed)

            self.assertEqual(len(check(packets)), 13)
            with self.assertRaisesRegex(ValueError, 'request order'):
                check(packets[:4]+packets[6:]+packets[4:6])
            for i in range(1, len(packets), 2):
                for index in (44, 60, -76, -12, -1):
                    bad = bytearray(packets[i])
                    bad[index] ^= 1
                    with self.assertRaises(ValueError):
                        check(packets[:i]+[bytes(bad)]+packets[i+1:])

    def test_unsigned_private_ipv6(self):
        path = LAB.scope_profile({'mode': 'private'})[0]
        cases = {c['case']: c for c in LAB.csv.DictReader(path.read_text().splitlines())}
        for key, flags, suffix, glue, address in (
                ('split6', '8500', 'c018', 'c051', 'c0000235'),
                ('lease6', '8400', 'c012', 'c049', 'c6336435')):
            case = cases[key]
            name = case['qname']
            expected = bytes.fromhex(flags+'0001000100010002') + LAB.upstream_question(name, 28)
            expected += bytes.fromhex('c00c001c0001000000000010fd580004000000000000000000000009'
                                      +suffix+'00020001000000000005026e73'+suffix
                                      +glue+'00010001000000000004'+address+'00002904d0000080000000')
            self.assertEqual(LAB.unsigned_private_reply(case, name), expected)

    def test_private_alias_replies(self):
        path = LAB.scope_profile({'mode': 'private'})[0]
        case, = [c for c in LAB.csv.DictReader(path.read_text().splitlines()) if c['case'] == 'alias']
        # The primary CNAME includes an A. Two more direct target replies
        # must independently supply the same address before filtering.
        primary = bytes.fromhex('85000001000200010002') + LAB.upstream_question(case['qname'], 1)
        primary += bytes.fromhex('c00c0005000100000000000906746172676574c012c02f000100010000000000040a3a0409'
                                 'c01200020001000000000005026e73c012c05400010001000000000004c0000235')
        target = bytes.fromhex('85000001000100010002') + LAB.upstream_question('target.public.test.', 1)
        target += bytes.fromhex('c00c000100010000000000040a3a0409c01300020001000000000005026e73c013'
                                'c04000010001000000000004c0000235')
        queries, _, _ = self.upstream_records([case])
        frames = []
        for i, answer in enumerate((primary, target, target)):
            request = bytearray(queries[i][1])
            request[42:44] = struct.pack('!H', i)
            wire = request[42:44]+answer+bytes.fromhex('00002904d0000080000000')
            response = request[:26]+LAB.AUTHORITY+LAB.SOURCE+request[36:38]+request[34:36]
            response += struct.pack('!HH', len(wire)+8, 0)+wire
            struct.pack_into('!H', response, 16, len(response)-14)
            frames.extend([bytes(request), bytes(response)])

        def sample(packets, cut=0):
            records, rows, offset = [], [], 24
            for lane in LAB.LANES:
                start = offset
                for frame in packets:
                    records.append((offset, frame))
                    offset += 16+len(frame)
                rows.append(dict(lane=lane, case='alias', role='allowed',
                                 before={'resolver': start}, after={'resolver': offset-cut}))
            return records, rows, offset

        def check(packets, cut=0):
            records, rows, offset = sample(packets, cut)
            LAB.attribute(records, offset, rows, [case], 'resolver')
            return LAB.forward_exchanges(records, rows, [case], 'resolver', {})

        self.assertEqual(len(check(frames)), 12)
        for bad in (frames[:-1], frames+[frames[-1]], frames[2:]+frames[:2],
                    frames[:3]+frames[5:]+frames[4:5]+frames[3:4], frames[1:2]+frames[:1]+frames[2:]):
            with self.assertRaises(ValueError):
                check(bad)
        with self.assertRaises(ValueError):
            check(frames, 1)
        for i in (1, 3, 5):
            for index in (34, 36, 42, 44, 47, 54, -49, -12, -1):
                changed = bytearray(frames[i])
                changed[index] ^= 1
                with self.subTest(reply=i, offset=index), self.assertRaises(ValueError):
                    check(frames[:i]+[bytes(changed)]+frames[i+1:])

        # Each capture still has the same packet multiset when the two
        # complete retries change places. Compare order at the caller.
        records, rows, size = sample(frames)
        swapped, _, _ = sample(frames[:2]+frames[4:]+frames[2:4])
        for row in rows:
            for edge in ('before', 'after'):
                row[edge]['upstream'] = row[edge]['resolver']
        report = dict(mode='private', observations=rows, exports=dict.fromkeys(LAB.SENSORS),
                      captures={'upstream': {'resolver_sha256': 'a', 'peer_sha256': 'b'}})
        native = records[::2]
        first, frame = native[0]
        changed = [(first, bytes([frame[0] ^ 1])+frame[1:])]+native[1:]
        for bad in (changed, swapped[::2], native[:-1], native+native[:1]):
            with self.assertRaisesRegex(ValueError, 'frame sequence'):
                LAB.check_upstream_frames(records, size, bad, rows, 'resolver')
        for edge in ('before', 'after'):
            offset = rows[0][edge]['resolver']
            for bad in (float(offset), offset+1):
                row = {**rows[0], edge: {'resolver': bad}}
                with self.assertRaisesRegex(ValueError, 'record boundary'):
                    LAB.check_upstream_frames(records, size, native, [row], 'resolver')
        for other in (records, swapped):
            with mock.patch.object(LAB, 'verify_signed_answers', return_value={}) as signed_check, \
                    mock.patch.object(LAB, 'verify_dnskeys', return_value={}) as verify, \
                    mock.patch.object(LAB, 'signed_replies', return_value={}), \
                    mock.patch.object(LAB, 'read_sensor', side_effect=[(v[::2], 'pin', 'log')
                                                                      for v in (records, other)]), \
                    mock.patch.object(LAB, 'packet_records', side_effect=[(records, 'a', size), (other, 'b', size)]):
                if other is records:
                    LAB.check_sensors(Path('.'), report, [case])
                    verify.assert_called_once()
                    signed_check.assert_called_once()
                else:
                    with self.assertRaisesRegex(ValueError, 'exchanges disagree'):
                        LAB.check_sensors(Path('.'), report, [case])

    def test_access_clock_order(self):
        for live in (True, False):
            with mock.patch.object(LAB, 'barrier', side_effect=[10, 2, 20]) as read:
                self.assertEqual(LAB.clock_sample('peer', 'resolver', live=live), (2, [10, 20]))
                self.assertEqual(read.call_args_list, [mock.call('peer'), mock.call('resolver', live=live),
                                                       mock.call('peer')])
        self.assertEqual(LAB.clock_bounds(100, 100, 500096), (-2, 499998))

    def test_access_calibration(self):
        interval = ['1970-01-01T00:00:01Z', '1970-01-01T00:00:09Z']
        first = dict(case='vpn', start_ns=1, end_ns=10, drained_ns=200000010,
                     start_us=2000000, peer_start=[2000100, 2000120],
                     end_us=2300000, peer_end=[2300080, 2300110])
        last = dict(start_ns=300000000, end_ns=300000100, drained_ns=1300000100,
                    start_us=2400000, peer_start=[2400080, 2400120],
                    end_us=3500000, peer_end=[3500060, 3500100])
        self.assertEqual(LAB.access_calibration([first, last], interval),
                         dict(samples=4, max_width_us=44, min_offset_us=58, max_offset_us=122))
        for change in [dict(start_us=2300002), dict(peer_start=[2300112, 2400000]),
                       dict(peer_start=[2400080, 2400080]), dict(peer_end=[3500000, 3999997]),
                       dict(end_us=8999998), dict(peer_end=[8999990, 8999998]),
                       dict(drained_ns=1300000099), dict(start_ns=200000009),
                       dict(peer_start=[2400080.0, 2400120]), dict(end_us=2400002)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                LAB.access_calibration([first, dict(last, **change)], interval)
        for change in [dict(start_us=1000002), dict(peer_start=[1000002, 1000100]),
                       dict(drained_ns=200000009), dict(case='fault'), dict(number=9)]:
            with self.assertRaises(ValueError):
                LAB.access_calibration([dict(first, **change), last], interval)

    def test_peer_brackets(self):
        rows = [dict(lane='udp4', case='open', start_us=100, peer_start=[800, 820]),
                dict(lane='udp4', case='close', start_us=200, peer_start=[900, 920],
                     end_us=300, peer_end=[1000, 1020])]
        header = b'case,start_us,end_us\n'
        timing = {'transports': {lane: {'windows_sha256': LAB.hashlib.sha256(
            header + (b'open,100,200\nclose,200,300\n' if lane == 'udp4' else b'')).hexdigest()}
                                 for lane in LAB.LANES}}
        traffic = {('udp4', 'open'): LAB.Counter([b'q']), ('udp4', 'close'): LAB.Counter([b'r'])}
        with mock.patch.object(LAB, 'datagram', side_effect=lambda frame, _: frame):
            def check(a=850, b=950, extra=None):
                return LAB.peer_windows(rows, [(a, b'q'), (b, b'r')] + (extra or []), traffic, timing)
            result = check()
            self.assertEqual((result['matched'], result['min_offset_us'], result['max_offset_us'],
                              result['max_width_us']), (2, 698, 722, 24))
            for a, b in [(822, 950), (898, 950), (900, 950), (950, 960), (850, 998), (850, 1001)]:
                with self.assertRaises(ValueError):
                    check(a, b)
            with self.assertRaises(ValueError):
                check(extra=[(1050, b'extra')])
            for end in ([1000, 999], [920, 940], [1000, 501000]):
                with self.assertRaises(ValueError):
                    rows[-1]['peer_end'] = end
                    check()
            rows[-1]['peer_end'] = [1000, 1020]
            rows[0]['start_us'] += 1
            with self.assertRaisesRegex(ValueError, 'windows differ'):
                check()

    @staticmethod
    def runtime_fixture():
        profile = {'kernel': 'a'*64, 'installed': ['001_ppp', '002_nsd']}
        output = (b'console echo\nRUNTIME_BEGIN\n001_ppp\n002_nsd\nRUNTIME_FILES\nGENERIC.MP#25\n'
                  + b'a'*64 + b'\n5199077c78d1b93453f331bb6f18dcc3d5803fe52847703bfba97caa70290b8f\n'
                  + b'567579d344617da8972748410d1f2e11f8c5c186f318056161f6d5a4490aa421\n'
                  + b'594f732a13ec7e42b06864b23e7e19306ddf56edd3a93b594f1b60c443ed92a9\n'
                  + b'aa66532a0ab201ca55fdd189fdead5647ecd2b6fbf4dc1e8fad809e70df2121f')
        return profile, output

    def test_patched_runtime(self):
        profile, output = self.runtime_fixture()
        self.assertEqual(LAB.check_runtime(output, profile)['kernel'], profile['kernel'])
        for bad in (output[:-1], output.replace(b'002_nsd', b'003_other'),
                    output.replace(b'MP#25', b'MP#84'), output.replace(b'a'*64, b'f'*64),
                    output.replace(b'594f73', b'594f74'), output.replace(b'567579', b'567578'),
                    output.replace(b'519907', b'519908'), output.replace(b'aa6653', b'aa6654')):
            with self.assertRaises(ValueError):
                LAB.check_runtime(bad, profile)

    def test_setup_config_pins(self):
        # Reconstruct only the reviewed here-docs, never execute the guest script.
        script = (LAB.ROOT / 'tools/native/scope80.sh').read_bytes()

        def block(marker, index=1):
            return script.split(marker+b'\n')[index].split(b'EOF\n')[0]

        base = block(b"cat > /var/scope.conf <<'EOF'")
        private = base+block(b"cat >> /var/scope.conf <<'EOF'")
        access = base.split(b'stub-zone:')[0]+block(b"cat >> /var/access.conf <<'EOF'")
        for config, pin in [(base, LAB.SCOPE_FIXED), (private, LAB.SCOPE_PRIVATE), (access, LAB.RESOLVER_CONFIG_SHA)]:
            self.assertEqual(LAB.hashlib.sha256(config).hexdigest(), pin)
        for port, indexes, pin in [(15454, (1,), LAB.NSD_PARENT), (15454, (2,), LAB.NSD_SIGNED),
                                   (15454, (2, 3), LAB.NSD_PUBLIC), (15455, (1,), LAB.NSD_LOCAL),
                                   (53, (1,), LAB.NSD_CHILD), (53, (2,), LAB.NSD_PLAIN)]:
            config = block(b'cat > "$dir.conf" <<EOF').replace(b'$port', str(port).encode())
            config = config.replace(b'$dir', f'/var/scope/{port}'.encode())
            if pin == LAB.NSD_PLAIN:
                config = config.replace(b'    ip-address: 10.58.3.2\n',
                                        b'    ip-address: 10.58.3.2\n    ip-address: fd58:3::2\n    minimal-responses: yes\n')
            for index in indexes:
                config += block(f"cat >> /var/scope/{port}.conf <<'EOF'".encode(), index)
            self.assertEqual(LAB.hashlib.sha256(config).hexdigest(), pin)

    def test_guest_setup(self):
        profile, output = self.runtime_fixture()
        profile.update(manifest=LAB.PATCH_PIN)
        runtime = LAB.check_runtime(output, profile)
        report = dict(patch=profile, runtime=dict.fromkeys(LAB.SCOPE_CONSOLES, runtime),
                      inputs={'client': 'c'*64}, configs=dict(initial='1'*64, expired='2'*64))
        common = [b'SHA256 (/bsd) = '+b'a'*64, b'SHA256 (/usr/sbin/unbound) = '+runtime['unbound'].encode(),
                  b'SHA256 (/usr/sbin/nsd) = '+runtime['nsd'].encode(), b'SHA256 (/mnt2/client) = '+b'c'*64]
        ok = b'NV80_STATUS:0'
        for mode, resolver, ports in [
                ('patched', LAB.SCOPE_FIXED, [(15454, LAB.NSD_SIGNED), (15455, LAB.NSD_LOCAL)]),
                ('private', LAB.SCOPE_PRIVATE, [(15454, LAB.NSD_PUBLIC), (15455, LAB.NSD_LOCAL)]),
                ('privacy', '1'*64, [(15454, LAB.NSD_PARENT), (53, LAB.NSD_CHILD)]),
                ('access', LAB.RESOLVER_CONFIG_SHA, [(15454, LAB.NSD_SIGNED), (15455, LAB.NSD_LOCAL),
                                                     (53, LAB.NSD_PLAIN)])]:
            report['mode'] = mode
            for role in LAB.SCOPE_CONSOLES:
                with mock.patch.object(LAB, 'shell', side_effect=[b'', output]) as shell:
                    LAB.configure(mock.Mock(), role, profile)
                setup, check = [f'# {call.args[1]}; echo NV80_STATUS:$?'.encode() for call in shell.call_args_list]
                lines = [setup, *common]
                if role == 'resolver':
                    if mode == 'privacy':
                        lines.extend([b'SHA256 (/var/initial.conf) = '+b'1'*64, b'SHA256 (/var/expired.conf) = '+b'2'*64])
                    lines.append(f'SHA256 (/var/scope.conf) = {resolver}'.encode())
                if role == 'upstream':
                    lines.extend(f'SHA256 (/var/scope/{port}.conf) = {pin}'.encode() for port, pin in ports)
                lines.extend([ok, check, b'(SHA256) /bsd: OK', *output.splitlines()[1:], ok])
                LAB.check_guest_setup(lines, role, report)
                for i in range(len(lines)):
                    with self.subTest(mode=mode, role=role, missing=i), self.assertRaises(ValueError):
                        LAB.check_guest_setup(lines[:i]+lines[i+1:], role, report)
                for bad in [lines+lines, lines[:1]+common+lines[1:], [l.replace(b'c'*64, b'd'*64) for l in lines],
                            [l.replace(b'scope80.sh ', b'scope80.sh other') for l in lines]]:
                    with self.assertRaises(ValueError):
                        LAB.check_guest_setup(bad, role, report)
        with self.assertRaisesRegex(ValueError, 'runtime drift'):
            LAB.check_guest_setup(lines, role, dict(report, runtime={**report['runtime'], role: {}}))
        with self.assertRaisesRegex(ValueError, 'inventory'):
            LAB.check_patched_setup(Path('/synthetic'), dict(report, runtime={}))

    def test_host_span(self):
        rows = []
        for lane in LAB.LANES:
            for case in ('open', 'deny-warm'):
                start = 2000*len(rows)
                rows.append(dict(case=case, lane=lane, start_ns=start, end_ns=start+1001,
                                 drained_ns=start+1500))
        self.assertEqual(LAB.warm_span(rows), dict.fromkeys(LAB.LANES, 4))
        clients = [dict(row, case='vpn' if row['case'] == 'open' else 'guest') for row in rows]
        self.assertEqual(LAB.warm_span(clients, access=True), dict.fromkeys(LAB.LANES, 4))
        for bad in (clients[1:], clients[:-1], clients[::-1], rows, clients[:1]+clients):
            with self.assertRaises(ValueError):
                LAB.warm_span(bad, access=True)
        for bad in (rows[1:], rows[:-1], rows[::-1]):
            with self.assertRaises(ValueError):
                LAB.warm_span(bad)

    def test_client_bindings(self):
        def frame(reply, port=8000):
            path = (bytes([10, 58, 1, 2]), bytes([10, 58, 1, 1]))
            ports = (port, 15353)
            if reply:
                path, ports = path[::-1], ports[::-1]
            return (bytes(12) + b'\x08\x00\x45\0\0\x1d' + bytes(5) + b'\x11\0\0'
                    + b''.join(path) + struct.pack('!HHHH', *ports, 9, 0)
                    + (b'r' if reply else b'q'))

        def sha(data):
            return LAB.hashlib.sha256(data).hexdigest()

        row = dict(lane='udp4', case='open', role='allowed', query_sha256=sha(b'q'),
                   reply_sha256=sha(b'r'), before=dict(allowed=24, denied=24),
                   after=dict(allowed=142, denied=24))
        wire = dict.fromkeys(LAB.LANES, sha(b''))
        wire['udp4'] = sha(b'\0\0\0\1q\0\0\0\1r')
        report = dict(observations=[row], replay=dict(wire_sha256=wire),
                      captures={role: dict(resolver_sha256='pin') for role in ('allowed', 'denied')})

        def check(records):
            with mock.patch.object(LAB, 'packet_records', side_effect=[
                    (records, 'pin', 201), ([], 'pin', 24)]):
                LAB.check_client_paths(Path('/synthetic'), report)

        pair = [(24, frame(False)), (83, frame(True))]
        check(pair)
        self.assertEqual(row['client_port'], 8000)
        # An offloaded reply may differ in checksum fields only. A
        # query and every frame on the two virtual links must be exact.
        def paired(mode, peer, listener):
            timed = dict(row, case='close', start_us=10, end_us=100)
            captures = {role: dict(resolver_sha256='pin', peer_sha256='peer') for role in ('allowed', 'denied')}
            sample = dict(report, mode=mode, observations=[timed], captures=captures, exports={'listener': {}})
            with mock.patch.object(LAB, 'packet_records', side_effect=[
                    (pair, 'pin', 142), (peer, 'peer', 142), ([], 'pin', 24), ([], 'peer', 24)]), \
                    mock.patch.object(LAB, 'read_sensor', return_value=(listener, 'pin', 'log')):
                LAB.check_client_paths(Path('/synthetic'), sample)

        reply = bytearray(frame(True))
        reply[24:26] = reply[40:42] = b'XX'
        for mode in ('patched', 'private', 'privacy'):
            paired(mode, pair, [pair[0], (83, bytes(reply))])
            for peer, listener in [(pair[::-1], pair), (pair, pair[::-1]), (pair, pair+pair),
                                   (pair, [(24, frame(False)[:40]+b'XXq'), pair[1]]),
                                   (pair, [pair[0], (83, bytes(reply[:-1])+b'x')])]:
                with self.assertRaises(ValueError):
                    paired(mode, peer, listener)
        timed = dict(row, case='close', start_us=10, end_us=100)
        traffic = {('udp4', 'close'): LAB.Counter([b'question'])}
        with mock.patch.object(LAB, 'datagram', return_value=b'question'):
            def timeline(messages, stamp):
                return LAB.timeline([timed], messages, [(stamp, b'frame')], traffic)
            self.assertIn(b'udp4,close,10,24,83,100,', timeline(pair, 45))
            for stamp in (9, 25, 26, 81, 99, 100):
                with self.assertRaises(ValueError):
                    timeline(pair, stamp)
            for bad in (pair[::-1], pair[:-1], pair+pair, [(12, frame(False)), pair[1]],
                        [pair[0], (98, frame(True))], [pair[0], (83, frame(True, 8888))]):
                with self.assertRaises(ValueError):
                    timeline(bad, 45)
        for bad in (pair[:-1], pair[::-1], pair+pair, [pair[0], (83, frame(True, 8888))],
                    [pair[0], (84, frame(True))], [pair[0], (83, frame(True)[:-1]+b'x')]):
            with self.assertRaises(ValueError):
                check(bad)
        with self.assertRaises(ValueError):
            LAB.client_payload(frame(True), 'denied')
        wire['udp4'] = sha(b'')
        with self.assertRaisesRegex(ValueError, 'analyzed messages'):
            check(pair)

    def test_access_cache_collection(self):
        events = []

        def shell(tty, command):
            if command.startswith('/root/client ') and tty in ('allowed', 'denied'):
                events.append(command.split()[2])
                return b'QUESTION '+base64.b64encode(bytes(12))+b'\nREPLY '+base64.b64encode(bytes(12))
            if 'dump_cache' in command:
                events.append('snapshot')
                return b'echo CACHE_BEGIN\nCACHE_BEGIN\ncache'
            return b'echo LOG\nLOG\nlog'

        guests = {role: role for role in ('resolver', 'upstream', 'allowed', 'denied')}
        with tempfile.TemporaryDirectory() as directory, LAB.ExitStack() as stack:
            work = Path(directory)
            for name in ('data', 'resolver', 'upstream'):
                (work / name).mkdir()
            matrix = LAB.scope_profile({'mode': 'access'})[0]
            (work / 'data/cases.csv').write_bytes(matrix.read_bytes())
            for name in ('prepare_peer', 'plain_controls', 'start_sensors', 'stop_sensors',
                         'barriers', 'resolver_files', 'access_status'):
                stack.enter_context(mock.patch.object(LAB, name))
            stack.enter_context(mock.patch.object(LAB.time, 'sleep'))
            stack.enter_context(mock.patch.object(LAB, 'clock_sample', return_value=(1, [1, 2])))
            stack.enter_context(mock.patch.object(LAB, 'shell', side_effect=shell))
            report = {}
            LAB.exercise_access(work, guests, report)
            self.assertEqual(events, ['snapshot', 'vpn', 'snapshot', 'guest', 'snapshot',
                                      'wan', 'snapshot', 'lan', 'snapshot', 'lan', 'snapshot', 'lan']*4)
            self.assertEqual(set(report['cache']), {f'{lane}-{stage}.cache' for lane in LAB.LANES
                                                    for stage in ('cold', 'vpn', 'guest', 'wan',
                                                                  'fault-cold', 'recovery-cold')})
            with mock.patch.object(LAB, 'shell', return_value=b'echo\nCACHE_BEGIN\n'+bytes(16385)):
                with self.assertRaisesRegex(ValueError, 'export size'):
                    LAB.snapshot(work, 'resolver', report, 'udp4', 'extra')
            self.assertFalse((work / 'resolver/udp4-extra.cache').exists())

    @staticmethod
    def opening_cache():
        empty = b'START_RRSET_CACHE\nEND_RRSET_CACHE\nSTART_MSG_CACHE\nEND_MSG_CACHE\nEOF'
        sig = 'IN RRSIG A 15 3 3600 20270101 20260101 7 secure.test. fixture'
        name = 'load01.secure.test.'
        warm = (f'START_RRSET_CACHE\n;rrset 90 1 1 11 5\n{name} 90 IN A 192.0.2.1\n'
                f'{name} 90 {sig}\nEND_RRSET_CACHE\nSTART_MSG_CACHE\n'
                f'msg {name} IN A 33152 1 90 5 1 0 0 -1\n{name} IN A 0\nEND_MSG_CACHE\nEOF').encode()
        return empty, sig, name, warm

    def test_cache_snapshots(self):
        empty, sig, name, warm = self.opening_cache()
        self.assertIsNone(LAB.cache_entry(empty, True, sig.split()))
        self.assertEqual(LAB.cache_entry(warm, False, sig.split()), (90,)*4)
        with self.assertRaises(ValueError):
            LAB.cache_entry(warm, True, sig.split())
        for bad in (empty, warm[:-1], warm.replace(b'90 IN A', b'0 IN A'),
                    warm.replace(b'fixture', b'changed'), warm.replace(b'192.0.2.1', b'192.0.2.2'),
                    warm.replace(b'90 5', b'90 0'), warm.replace(b'msg ', b'msg load02.secure.test. IN A\nmsg ')):
            with self.assertRaises(ValueError):
                LAB.cache_entry(bad, False, sig.split())
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            (work / 'data').mkdir()
            (work / 'resolver').mkdir()
            zone = work / 'data/secure.zone'
            zone.write_text(f'{name} 3600 {sig}\n')
            report = {'inputs': {'secure.zone': LAB.digest(zone)}, 'cache': {}}
            for lane in LAB.LANES:
                for stage in ('cold', 'open', 'deny-warm', 'deny-cold'):
                    path = work / 'resolver' / f'{lane}-{stage}.cache'
                    path.write_bytes(empty if stage == 'cold' else warm)
                    report['cache'][path.name] = LAB.digest(path)
            LAB.verify_cache(work, report)
            path.write_bytes(warm.replace(b'90', b'91'))
            with self.assertRaisesRegex(ValueError, 'export changed'):
                LAB.verify_cache(work, report)
            report['cache'][path.name] = LAB.digest(path)
            with self.assertRaisesRegex(ValueError, 'refreshed'):
                LAB.verify_cache(work, report)

    def signed_cache_fixture(self, work):
        empty, sig, name, opening = self.opening_cache()
        (work / 'data').mkdir()
        (work / 'resolver').mkdir()
        zone = work / 'data/secure.zone'
        key = 'secure.test. 3600 IN DNSKEY 257 3 15 public'
        key_sig = sig.replace('A 15 3', 'DNSKEY 15 2').replace('fixture', 'key-signature')
        anchor = work / 'data/anchor'
        anchor.write_text(key+'\n')
        zone.write_text(f'{name} 3600 {sig}\n{key}\nsecure.test. 3600 {key_sig}\n')
        report = {'inputs': {'secure.zone': LAB.digest(zone), 'anchor': LAB.digest(anchor)}}
        key_rr = (f';rrset 92 1 1 8 0\nsecure.test. 92 IN DNSKEY 257 3 15 public'
                  f' ;{{id = 7 (ksk), size = 256b}}\nsecure.test. 92 {key_sig} ;{{id = 7}}\n').encode()
        key_msg = b'msg secure.test. IN DNSKEY 33152 1 92 0 1 0 0 -1\nsecure.test. IN DNSKEY 0\n'
        warm = opening.replace(b'END_RRSET', key_rr+b'END_RRSET').replace(b'msg ', key_msg+b'msg ')
        return report, empty, opening, warm, key_rr, key_msg

    def test_forward_resolver(self):
        ok = b'NV80_STATUS:0'
        lines = [b'# unbound -d -c /var/scope.conf >/var/start 2>&1 </dev/null & pid=$!; '
                 b'sleep 2; kill -0 "$pid" || (cat /var/start; false); echo NV80_STATUS:$?', b'[3] 91', ok]
        cache = {}

        def snapshot(stage):
            lines.extend([b'CACHE_BEGIN', stage.encode(), b'EOF', ok])
            cache[f'tcp6-{stage}.cache'] = LAB.hashlib.sha256(stage.encode()+b'\nEOF').hexdigest()

        snapshot('cold')
        cases = []
        timing = ['transport,case,start_us,query_us,reply_us,end_us']
        for i, stage in enumerate(('open', 'deny-warm', 'deny-cold', 'close'), 1):
            cases.append(dict(case=stage, client='allowed' if i in (1, 4) else 'denied',
                              qname=f'host{i}.test.', qtype='AAAA'))
            timing.append(f'tcp6,{stage},{i}000000,{i}100000,{i}200000,{i+1}000000')
            lines.extend([f'BARRIER {i}000000'.encode(), ok])
            if i < 4:
                snapshot(stage)
        lines.extend([b'BARRIER 5000000', ok, b'# sleep 1; kill -TERM "$pid" && wait "$pid" && cat /var/start; echo NV80_STATUS:$?'])
        log = [b'notice: init module 0: validator', b'notice: init module 1: iterator',
               b'info: start of service (unbound 1.26.1).', b'info: fd58:1::2 host1.test. AAAA IN',
               b'info: fd58:1::2 host4.test. AAAA IN', b'info: service stopped (unbound 1.26.1).',
               b'info: server stats for thread 0: 2 queries, 0 answers from cache, 2 recursions, '
               b'0 prefetch, 0 rejected by ip ratelimiting',
               b'info: server stats for thread 0: requestlist max 0 avg 0 exceeded 0 jostled 0',
               b'info: average recursion processing time 0.02 sec',
               b'info: histogram of recursion processing times',
               b'info: [25%]=0.01 median[50%]=0.02 [75%]=0.03',
               b'info: lower(secs) upper(secs) recursions', b'info:    0.016    0.032 2']
        for stamp, text in zip([1]*4+[4]+[5]*8, log, strict=True):
            lines.append(f'[{stamp}] unbound[91:0] '.encode()+text)
        lines.append(ok)

        def check(data):
            with mock.patch.object(LAB, 'LANES', ('tcp6',)):
                LAB.check_forward_resolver(data, dict(cache=cache), cases, '\n'.join(timing).encode())

        check(lines)
        for old, new in [(b'[3] 91', b'[3] 92'), (b'host4', b'host3'), (b'[4] unbound', b'[3] unbound'),
                         (b'fd58:1', b'fd58:2'), (b'0 answers', b'1 answers'), (b'0.032 2', b'0.032 1'),
                         (b'deny-warm', b'deny-cold'), (b'AAAA IN', b'A IN'), (b'validator', b'other')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                check([line.replace(old, new) for line in lines])
        for bad in [lines+lines, lines[:-1], lines[:3]+lines[7:], lines[:-2]+[lines[-2]]*2+[ok]]:
            with self.assertRaises(ValueError):
                check(bad)

    def test_forward_cache_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            report, empty, opening, warm, _, _ = self.signed_cache_fixture(work)
            report.update(cache={})
            for lane in LAB.LANES:
                for stage in ('cold', 'open', 'deny-warm', 'deny-cold'):
                    path = work / 'resolver' / f'{lane}-{stage}.cache'
                    path.write_bytes(empty if stage == 'cold' else warm)
                    report['cache'][path.name] = LAB.digest(path)
            for mode in ('private', 'patched'):
                report['mode'] = mode
                LAB.verify_cache(work, report)
                self.assertEqual(report['cache_min_ttl_s']['tcp6']['deny-cold'], 90)
                for bad in (opening, warm.replace(b'public', b'other'), warm.replace(b'92 IN', b'93 IN'),
                            warm.replace(b'key-signature', b'wrong'), warm.replace(b'33152', b'32896')):
                    path.write_bytes(bad)
                    report['cache'][path.name] = LAB.digest(path)
                    with self.assertRaises(ValueError):
                        LAB.verify_cache(work, report)
                path.write_bytes(warm)
                report['cache'][path.name] = LAB.digest(path)

    def test_recursive_cache_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            report, empty, _, signed, _, _ = self.signed_cache_fixture(work)
            parent = (b';rrset 298 1 0 2 0\nsecure.test. 298 IN NS child.test.\n'
                      b';rrset 298 1 0 8 0\nchild.test. 298 IN A 10.58.3.2\n'
                      b';rrset 58 1 0 7 0\ntest. 58 IN SOA ns.test. hostmaster.test. 1 300 300 600 60\n')
            negative = b'msg child.test. IN AAAA 32896 1 58 0 0 1 0 -1\ntest. IN SOA 4\n'
            warm = signed.replace(b'33152', b'32896').replace(b'END_RRSET', parent+b'END_RRSET')
            warm = warm.replace(b'END_MSG', negative+b'END_MSG')
            report.update(mode='privacy', cache={})
            for lane in LAB.LANES:
                for stage in ('cold', 'open', 'deny-warm', 'deny-cold'):
                    path = work / 'resolver' / f'{lane}-{stage}.cache'
                    path.write_bytes(empty if stage == 'cold' else warm)
                    report['cache'][path.name] = LAB.digest(path)
            LAB.verify_cache(work, report)
            self.assertEqual(report['cache_min_ttl_s']['tcp6']['deny-cold'], 90)
            with self.assertRaisesRegex(ValueError, 'inventory'):
                LAB.verify_cache(work, dict(report, cache=dict(report['cache'], extra='')))
            for bad in (warm.replace(parent, b''), warm.replace(negative, negative*2),
                        warm.replace(b'IN NS child', b'IN NS other'), warm.replace(b'10.58.3.2', b'10.58.3.3'),
                        warm.replace(b'public', b'rotated'), warm.replace(b'key-signature', b'other'),
                        warm.replace(b'IN SOA 4', b'IN SOA 0'), warm.replace(b'58 0 0', b'59 0 0'),
                        warm.replace(b'298 1 0 8', b'299 1 0 8'), warm.replace(b'58 IN SOA', b'0 IN SOA'),
                        warm.replace(b'7 0\n', b'7 5\n'), warm.replace(b'AAAA', b'A'),
                        warm.replace(b'32896', b'33152'), warm.replace(b'child.test.', b'load02.secure.test.')):
                path.write_bytes(bad)
                report['cache'][path.name] = LAB.digest(path)
                with self.subTest(change=bad), self.assertRaises(ValueError):
                    LAB.verify_cache(work, report)

    def test_access_cache_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            report, empty, opening, warm, key_rr, key_msg = self.signed_cache_fixture(work)
            anchor = work / 'data/anchor'
            key = anchor.read_text().strip()
            report.update(mode='access', cache={}, replay={'minimum_opening_ttl_s': 90})
            for lane in LAB.LANES:
                for stage in ('cold', 'fault-cold', 'recovery-cold', 'vpn', 'guest', 'wan'):
                    path = work / 'resolver' / f'{lane}-{stage}.cache'
                    path.write_bytes(empty if stage.endswith('cold') else warm)
                    report['cache'][path.name] = LAB.digest(path)
            LAB.verify_cache(work, report)
            sample = work / 'resolver/udp4-guest.cache'
            reordered = opening.replace(b';rrset', key_rr+b';rrset').replace(b'END_MSG', key_msg+b'END_MSG')
            sample.write_bytes(reordered)
            report['cache'][sample.name] = LAB.digest(sample)
            LAB.verify_cache(work, report)
            for bad in (opening, warm.replace(key_msg, b''), warm.replace(key_rr, key_rr*2),
                        warm.replace(b'public', b'other'), warm.replace(b'key-signature', b'wrong'),
                        warm.replace(b'fixture', b'fixture extra'), warm.replace(b'id = 7', b'id = 8'),
                        warm.replace(b'92 1 1 8', b'93 1 1 8'), warm.replace(b'92 0', b'0 0'),
                        warm.replace(b'END_RRSET', b'load03.secure.test. 90 IN A 192.0.2.3\nEND_RRSET'),
                        warm.replace(b'END_MSG', b'msg load05.secure.test. IN A\nEND_MSG')):
                sample.write_bytes(bad)
                report['cache'][sample.name] = LAB.digest(sample)
                with self.subTest(change=bad), self.assertRaises(ValueError):
                    LAB.verify_cache(work, report)
            sample.write_bytes(warm)
            report['cache'][sample.name] = LAB.digest(sample)
            anchor.write_text(key.replace('public', 'different')+'\n')
            report['inputs']['anchor'] = LAB.digest(anchor)
            with self.assertRaises(ValueError):
                LAB.verify_cache(work, report)
            anchor.write_text(key+'\n')
            report['inputs']['anchor'] = LAB.digest(anchor)
            for stage in ('fault-cold', 'recovery-cold'):
                sample = work / 'resolver' / f'udp6-{stage}.cache'
                sample.write_bytes(warm)
                report['cache'][sample.name] = LAB.digest(sample)
                with self.assertRaisesRegex(ValueError, 'nonempty cold'):
                    LAB.verify_cache(work, report)
                sample.write_bytes(empty)
                report['cache'][sample.name] = LAB.digest(sample)
            with self.assertRaisesRegex(ValueError, 'inventory'):
                LAB.verify_cache(work, dict(report, cache=dict(report['cache'], extra='')))
            self.assertEqual(report['cache_min_ttl_s']['tcp6'], dict(vpn=90, guest=90, wan=90))
            report['replay']['minimum_opening_ttl_s'] = 91
            with self.assertRaisesRegex(ValueError, 'lifetime'):
                LAB.verify_cache(work, report)
            report['replay']['minimum_opening_ttl_s'] = 90
            for bad in (empty, warm.replace(b'90', b'91'), warm.replace(b'load01', b'load02')):
                path.write_bytes(bad)
                report['cache'][path.name] = LAB.digest(path)
                with self.assertRaises(ValueError):
                    LAB.verify_cache(work, report)

    def test_sensor_export(self):
        raw = b'pcap\x00'
        output = (b'echo EXPORT_BEGIN\nEXPORT_BEGIN\n0 packets dropped by kernel\nEXPORT_DATA\n'
                  + LAB.hashlib.sha256(raw).hexdigest().encode() + b'\n70 63 61 70 00\nEXPORT_END')
        self.assertEqual(LAB.sensor_export(output), (b'0 packets dropped by kernel\n', raw))
        for bad in (output[:-1], output+output, output.replace(b'70 63', b'70 00')):
            with self.assertRaises(ValueError):
                LAB.sensor_export(bad)

    def upstream_records(self, cases):
        records, rows = [], []
        offset = 24
        for lane in LAB.LANES:
            for case in cases:
                row = dict(lane=lane, case=case['case'], role=case['client'], before={'resolver': offset})
                for expected in LAB.expected_questions(case).elements():
                    wire = b'ID' + expected[2:]
                    ip = (b'\x45\0' + struct.pack('!H', len(wire)+28) + bytes(4) + b'\x40\x11\0\0'
                          + LAB.SOURCE + LAB.AUTHORITY)
                    udp = b'\x01\x02' + expected[:2] + struct.pack('!HH', len(wire)+8, 0)
                    frame = bytes(12) + b'\x08\x00' + ip + udp + wire
                    records.append((offset, frame))
                    offset += 16 + len(frame)
                row['after'] = {'resolver': offset}
                rows.append(row)
        return records, rows, offset

    def test_privacy_trust_replay(self):
        clock = b'20261231135752'
        configs = LAB.privacy_configs(clock)
        self.assertEqual(configs['initial'], 'b57a5c147726532fbf830d52aa36e8336c4891b514bc15accc178e76dc3aeb0b')
        self.assertEqual(configs['expired'], '95244ca8338b9be05eb3374f5aea53fb56a267a4a12be7c6bb8dd3a41a4046ed')
        with self.assertRaises(ValueError):
            LAB.privacy_configs(b'20261231135752\n')
        ok = b'NV80_STATUS:0'
        reload = b'# unbound-control -c /var/scope.conf reload && sleep 1; echo NV80_STATUS:$?'
        failed = b'info: failed to prime trust anchor -- DNSKEY rrset is not secure secure.test. DNSKEY IN'
        resolver, peer, log, rows = [], [], [], []
        for option in ('log-queries', 'log-replies', 'val-permissive-mode', 'qname-minimisation'):
            resolver.extend([f'+ unbound-checkconf -o {option} /var/initial.conf'.encode(),
                             b'+ [ yes = yes ]' if option == 'qname-minimisation' else b'+ [ no = no ]'])
        resolver.append(b'+ sha256 /var/initial.conf /var/expired.conf')
        resolver.extend(f'SHA256 (/var/{name}.conf) = {pin}'.encode() for name, pin in configs.items())
        with tempfile.TemporaryDirectory() as d, mock.patch.object(LAB, 'LANES', ('udp4',)):
            work = Path(d)
            for role in ('resolver', 'upstream', 'data'):
                (work / role).mkdir()
            pins = {'secure.zone': 'a'*64, 'next.zone': 'b'*64}
            zone = b'secure.test. 3600 IN RRSIG DNSKEY 15 2 3600 20261227135752 20261224125752 7 secure.test. sig'
            for name, data in [('clock', clock), ('anchor', b'first'), ('next-anchor', b'second'), ('next.zone', zone)]:
                (work / 'data' / name).write_bytes(data)
                pins[name] = LAB.digest(work / 'data' / name)
            both = LAB.hashlib.sha256(b'firstsecond').hexdigest()
            stages = ['open', 'deny-warm', 'deny-cold', 'overlap', 'rotated', 'retired',
                      'stale', 'restored', 'expired', 'close']
            anchors = [pins['anchor'], None, None, both, both, pins['next-anchor'], pins['anchor'],
                       pins['next-anchor'], pins['next-anchor'], pins['next-anchor']]
            cache = {}

            def snapshot(stage):
                raw = stage.encode()+b'\nEOF'
                resolver.extend([b'# echo CACHE_BEGIN && unbound-control -c /var/scope.conf dump_cache; '
                                 b'echo NV80_STATUS:$?', b'CACHE_BEGIN', *raw.splitlines(), ok])
                cache[f'udp4-{stage}.cache'] = LAB.hashlib.sha256(raw).hexdigest()

            for i, (stage, anchor) in enumerate(zip(stages, anchors, strict=True)):
                row = dict(lane='udp4', case=stage)
                rows.append(row)
                if stage in ('open', 'rotated'):
                    filename = 'secure.zone' if stage == 'open' else 'next.zone'
                    peer.extend([b'zone secure.test. is ok', pins[filename].encode(), ok])
                if anchor:
                    config = configs['expired' if stage == 'expired' else 'initial']
                    row['active'] = [anchor, config]
                    source = {both: '/mnt2/anchor /mnt2/next-anchor', pins['anchor']: '/mnt2/anchor',
                              pins['next-anchor']: '/mnt2/next-anchor'}[anchor]
                    filename = 'expired' if stage == 'expired' else 'initial'
                    resolver.append((f'# (set -e; cat {source} > /var/unbound/scope/anchor; '
                                     f'cp /var/{filename}.conf /var/scope.conf; unbound-checkconf /var/scope.conf; '
                                     'echo ACTIVE; sha256 -q /var/unbound/scope/anchor /var/scope.conf); '
                                     'echo NV80_STATUS:$?').encode())
                    resolver.extend([b'unbound-checkconf: no errors in /var/scope.conf', b'ACTIVE',
                                     anchor.encode(), config.encode(), ok])
                    if stage == 'open':
                        resolver.extend([b'# unbound -d -c /var/scope.conf >/var/start 2>&1 </dev/null & pid=$!; '
                                         b'sleep 2; kill -0 "$pid" || (cat /var/start; false); echo NV80_STATUS:$?',
                                         b'[3] 512', ok])
                    else:
                        resolver.extend([reload, b'ok', ok])
                        log.append(b'notice: Restart of unbound 1.26.1.')
                    log.extend([b'notice: init module 0: validator', b'notice: init module 1: iterator',
                                b'info: start of service (unbound 1.26.1).'])
                    if stage in ('expired', 'stale'):
                        log.extend([failed]*6)
                    log.extend([b'info: service stopped (unbound 1.26.1).',
                                b'info: server stats for thread 0: 1 queries, 0 answers from cache, 1 recursions, '
                                b'0 prefetch, 0 rejected by ip ratelimiting',
                                b'info: server stats for thread 0: requestlist max 0 avg 0 exceeded 0 jostled 0',
                                b'info: average recursion processing time 0.05 sec',
                                b'info: histogram of recursion processing times',
                                b'info: [25%]=0.04 median[50%]=0.05 [75%]=0.06',
                                b'info: lower(secs) upper(secs) recursions', b'info:    0.032768    0.065536 1'])
                if stage == 'open':
                    snapshot('cold')
                for edge in (['start', 'end'] if stage == 'close' else ['start']):
                    t = 100000100+i*10+(5 if edge == 'end' else 0)
                    row[edge+'_us'] = t
                    row['peer_'+edge] = [t-1, t+1]
                    resolver.extend([b'# kill -0 "$pid" && /root/client barrier; echo NV80_STATUS:$?',
                                     f'BARRIER {t}'.encode(), ok])
                    for stamp in (t-1, t+1):
                        peer.extend([b'# /root/client barrier; echo NV80_STATUS:$?', f'BARRIER {stamp}'.encode(), ok])
                if stage in ('open', 'deny-warm', 'deny-cold'):
                    snapshot(stage)
            log = [b'[100] unbound[512:0] '+l for l in log]
            pin = LAB.hashlib.sha256(b'\n'.join(log)+b'\n').hexdigest()
            resolver.extend([b'# sleep 1; kill -TERM "$pid" && wait "$pid" && cat /var/start; echo NV80_STATUS:$?',
                             *log, ok,
                             b"# grep -Ei 'load0[12]|10[.]58[.][12][.]2|fd58:[12]::2' /var/start >/dev/null; "
                             b'test "$?" = 1 && test -s /var/start && sha256 -q /var/start; echo NV80_STATUS:$?',
                             pin.encode(), ok])
            report = dict(inputs=pins, configs=configs, overlap_sha256=both, resolver_logs={'udp4': pin},
                          observations=rows, console_sha256={}, cache=cache)

            def replay(a, b):
                for role, lines in [('resolver', a), ('upstream', b)]:
                    path = work / role / 'console.log'
                    path.write_bytes(b'\r\n'.join(lines))
                    report['console_sha256'][role] = LAB.digest(path)
                LAB.check_privacy_trust(work, report)

            replay(resolver, peer)
            for old, new in [(b'/mnt2/next-anchor', b'/mnt2/anchor'), (b'expired.conf', b'initial.conf'),
                             (b'kill -0 "$pid" ||', b'kill -0 "$other" ||'), (b'dump_cache', b'load_cache'),
                             (b'wait "$pid"', b'wait "$other"'), (b'test -s', b'test -f')]:
                with self.subTest(old=old), self.assertRaises(ValueError):
                    replay([l.replace(old, new) if l.startswith(b'# ') else l for l in resolver], peer)
            with self.assertRaisesRegex(ValueError, 'unexpected privacy resolver command'):
                replay(resolver+[b'# unbound-control -c /var/scope.conf flush_zone .', ok], peer)
            samples = [[100] for _ in LAB.TRUST_ANCHORS]
            self.assertEqual(LAB.privacy_log(log, b'512', samples), pin)
            for altered in (log[:-1], log+[b'[100] unbound[512:0] info: unrelated.example. A IN'],
                            [l.replace(b'1 queries', b'2 queries') for l in log],
                            log[:-1]+[log[-1][:-1]+b'2'], log[:-1]+[log[-1].replace(b'[100]', b'[99]')]):
                with self.assertRaises(ValueError):
                    LAB.privacy_log(altered, b'512', samples)
            for stamps in ([99], [101], [100, 101, 100], []):
                with self.assertRaisesRegex(ValueError, 'outside logged'):
                    LAB.privacy_log(log, b'512', [stamps]+samples[1:])
            swapped = resolver.copy()
            a, b = swapped.index(b'open'), swapped.index(b'deny-warm')
            swapped[a], swapped[b] = swapped[b], swapped[a]
            with self.assertRaisesRegex(ValueError, 'sequence'):
                replay(swapped, peer)
            for value in (b'CACHE_BEGIN', b'EOF', b'cold', reload, b'ok', b'ACTIVE', b'[3] 512', b'+ [ no = no ]', both.encode(), pin.encode(),
                          b'BARRIER 100000150', log[0], b'[100] unbound[512:0] '+failed):
                bad = resolver.copy()
                bad.remove(value)
                with self.subTest(value=value), self.assertRaises(ValueError):
                    replay(bad, peer)
            with self.assertRaises(ValueError):
                replay(resolver, peer[:1]+[pins['next.zone'].encode()]+peer[2:])
            for text in (b'LOAD01', b'10.58.1.2', b'fd58:2::2'):
                with self.assertRaisesRegex(ValueError, 'client data'):
                    LAB.privacy_log(log+[b'[100] unbound[512:0] info: '+text], b'512', samples)
            (work / 'data/next.zone').write_bytes(zone.replace(b'20261227135752', clock))
            pins['next.zone'] = LAB.digest(work / 'data/next.zone')
            with self.assertRaisesRegex(ValueError, 'does not expire'):
                replay(resolver, peer)
            (work / 'data/next.zone').write_bytes(zone)
            pins['next.zone'] = LAB.digest(work / 'data/next.zone')
            rows[6]['active'] = rows[5]['active']
            with self.assertRaisesRegex(ValueError, 'wrong active'):
                replay(resolver, peer)

    def test_privacy_reply_fixtures(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            data = work / 'data'
            data.mkdir()
            report = {'inputs': {}}
            generations = []
            for rotated in (False, True):
                key = base64.b64encode(bytes([1+rotated])*32).decode()
                sig = base64.b64encode(bytes([3+rotated])*64).decode()
                anchor = f'secure.test. 3600 IN DNSKEY 257 3 15 {key}'
                lines = [anchor]
                for name, kind in [('secure.test.', 'DNSKEY'), ('load01.secure.test.', 'A'),
                                   ('secure.test.', 'NS'), ('ns.secure.test.', 'A')]:
                    lines.append(f'{name} 3600 IN RRSIG {kind} 15 {name.count(".")} 3600 '
                                 f'20261227000000 20261224000000 7 secure.test. {sig}')
                for filename, body in [('next-anchor' if rotated else 'anchor', anchor),
                                       ('next.zone' if rotated else 'secure.zone', '\n'.join(lines))]:
                    (data / filename).write_text(body+'\n')
                    report['inputs'][filename] = LAB.digest(data / filename)
                replies = LAB.signed_replies(work, report, rotated)
                generations.append(replies)
                self.assertEqual([len(replies[q])+2 for q in (LAB.REFERRAL, LAB.CHILD_A, LAB.CHILD_AAAA,
                                                              LAB.HOST_A, LAB.ZONE_KEY)], [76, 88, 89, 417, 195])
                self.assertEqual(replies[LAB.ZONE_KEY][43:75], base64.b64decode(key))
                self.assertEqual(replies[LAB.HOST_A][-75:-11], base64.b64decode(sig))
            for q in generations[0]:
                self.assertEqual(generations[0][q] == generations[1][q], q in LAB.PARENT_REPLIES)
            (data / 'next-anchor').write_bytes((data / 'anchor').read_bytes())
            with self.assertRaisesRegex(ValueError, 'changed signed'):
                LAB.signed_replies(work, report, True)
            report['inputs']['next-anchor'] = LAB.digest(data / 'next-anchor')
            with self.assertRaisesRegex(ValueError, 'differs from anchor'):
                LAB.signed_replies(work, report, True)

    def test_privacy_exchange_order(self):
        # Use short stand-ins for the separately tested reply templates.
        questions = (LAB.REFERRAL, LAB.HOST_A, LAB.CHILD_A, LAB.CHILD_AAAA, LAB.ZONE_KEY, LAB.ZONE_KEY)
        generations = [{q: q+(b'' if q in LAB.PARENT_REPLIES else bytes([i])) for q in questions}
                       for i in range(2)]

        def exchange(i, generation=1):
            q = questions[i]
            ports = struct.pack('!HH', 32000+i, 15454 if q in LAB.PARENT_REPLIES else 53)
            prefix = bytes(12)+b'\x08\x00'+bytes(12)
            query = prefix+LAB.SOURCE+LAB.AUTHORITY+ports+bytes(4)+bytes([0, i])+bytes(10)+q+bytes(11)
            reply = prefix+LAB.AUTHORITY+LAB.SOURCE+ports[2:]+ports[:2]+bytes(4)+bytes([0, i])+generations[generation][q]
            return query, reply

        def check(frames, stage='stale', cut=0):
            records, pos = [], 24
            for frame in frames:
                records.append((pos, frame))
                pos += 16+len(frame)
            row = dict(case=stage, before={'resolver': 24}, after={'resolver': pos-cut})
            return LAB.privacy_exchanges(records, [row], 'resolver', generations)

        referral, host, address, ipv6, key, retry = map(exchange, range(6))
        start = [*referral, host[0], *address]
        normal = [*start, host[1], ipv6[0], key[0], ipv6[1], key[1], *retry]
        interleaved = [*start, ipv6[0], host[1], key[0], ipv6[1], key[1], *retry]
        self.assertEqual(check(normal), check(interleaved))
        reordered = [*referral, host[0], address[0], host[1], address[1], *normal[6:]]
        self.assertNotEqual(check(normal), check(reordered))
        for bad in (normal[:-1], normal+[retry[1]], [referral[0], *host, referral[1]],
                    [*referral, host[0], *key, host[1]], [*referral, address[0], *ipv6, address[1]],
                    normal[:-3]+[retry[0], key[1], retry[1]], normal[:-2]+list(key),
                    normal[:-1]+[key[1]], normal[:-1]+[exchange(5, 0)[1]],
                    start+[exchange(1, 0)[1]]+normal[6:]):
            with self.assertRaises(ValueError):
                check(bad)
        with self.assertRaises(ValueError):
            check(normal, cut=1)
        for stage in ('open', 'overlap'):
            check([*referral, *exchange(1, 0), *exchange(4, 0)], stage)
            with self.assertRaises(ValueError):
                check(normal, stage)

    def test_recursive_privacy(self):
        path, pin, analyzer, count = LAB.scope_profile({'mode': 'privacy'})
        self.assertEqual((LAB.digest(path), analyzer, count), (pin, 'scope-privacy', 40))
        cases = list(LAB.csv.DictReader(path.read_text().splitlines()))
        self.assertEqual(sum(LAB.expected_questions(c).total() for c in cases), 50)
        records, rows, offset = self.upstream_records(cases)
        for _, frame in records:
            packet = LAB.datagram(frame, True)
            port = int.from_bytes(packet[2:4], 'big')
            self.assertIn(port, (53, 15454))
            if port == 15454:
                self.assertNotIn(b'load01', packet)
            self.assertTrue(packet.endswith(bytes.fromhex('00002904d0000080000000')))

        def check():
            return LAB.attribute(records, offset, rows, cases, 'resolver')

        self.assertEqual(len(check()), 40)
        for index in (36, 54, -1):
            original = records[0]
            changed = bytearray(original[1])
            changed[index] ^= 1
            records[0] = (original[0], bytes(changed))
            with self.assertRaisesRegex(ValueError, 'unexpected upstream'):
                check()
            records[0] = original
        records.pop()
        with self.assertRaises(ValueError):
            check()

    def test_upstream_windows(self):
        cases = list(LAB.csv.DictReader(LAB.MATRIX.read_text().splitlines()))
        records, rows, offset = self.upstream_records(cases)

        def check():
            return LAB.attribute(records, offset, rows, cases, 'resolver')
        self.assertEqual(sum(c.total() for c in check().values()), 36)
        self.compare_sensors(rows, records, cases)
        records.append((offset, records[0][1]))
        with self.assertRaisesRegex(ValueError, 'outside case'):
            LAB.attribute(records, offset+16+len(records[0][1]), rows, cases, 'resolver')
        records.pop()
        start, first = records[0]
        for index in (12, 20, 23, 26, 36, 38, 44, 55):
            changed = bytearray(first)
            changed[index] ^= 1
            records[0] = (start, bytes(changed))
            with self.assertRaises(ValueError):
                check()
        records[0] = (start, first)
        rows[0]['after']['resolver'] -= 1
        with self.assertRaises(ValueError):
            check()
        rows[0]['after']['resolver'] += 1
        rows[1]['after']['resolver'] = rows[3]['after']['resolver']
        with self.assertRaises(ValueError):
            check()

    def compare_sensors(self, rows, records, cases):
        def pcap(snap, frames):
            header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, snap, 1)
            return header + b''.join(struct.pack('<4I', 1, 0, len(f), len(f)) + f for _, f in frames)

        for row in rows:
            for field in ('before', 'after'):
                row[field]['upstream'] = row[field]['resolver']
        report = {'observations': rows, 'exports': {}, 'captures': {'upstream': {}}}
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            good = b'0 packets dropped by kernel\n'
            for role, field in [('resolver', 'resolver_sha256'), ('upstream', 'peer_sha256')]:
                root = work / role
                root.mkdir()
                link, capture, log = root / 'upstream.pcap', root / 'native.pcap', root / 'native.log'
                link.write_bytes(pcap(65536, records))
                report['captures']['upstream'][field] = LAB.digest(link)
                capture.write_bytes(pcap(1600, records))
                log.write_bytes(good)
                report['exports'][role] = {'pcap': LAB.digest(capture), 'log': LAB.digest(log)}
            LAB.check_sensors(work, report, cases)
            self.assertEqual(report['sensors']['upstream']['datagrams'], 36)
            for bad in (b'', good+good, b'1 packet dropped by kernel\n', good+b'2 packets dropped by kernel\n'):
                log.write_bytes(bad)
                with self.assertRaisesRegex(ValueError, 'tcpdump loss'):
                    LAB.check_sensors(work, report, cases)
            log.write_bytes(good)
            capture.write_bytes(pcap(1600, records[:-1]))
            with self.assertRaisesRegex(ValueError, 'export changed'):
                LAB.check_sensors(work, report, cases)
            report['exports']['upstream']['pcap'] = LAB.digest(capture)
            with self.assertRaisesRegex(ValueError, 'unmatched native'):
                LAB.check_sensors(work, report, cases)

    def test_staging_only_after_teardown(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            for subdir in ('data', 'media'):
                (work / subdir).mkdir()
            media, binary, keep = work / 'media/install.iso', work / 'data/client', work / 'disk.raw'
            for path in (media, binary, keep):
                path.write_bytes(b'x')
            report = {'guests': {'resolver': {}}}
            LAB.finish(work, report)
            self.assertTrue(media.exists() and binary.exists())
            self.assertGreater(report['free_bytes'], 0)
            self.assertGreater(report['allocated_output_bytes'], 0)
            with mock.patch.object(LAB.LAB.OWNER, 'bootstrap_owner_report_passed', return_value=True):
                LAB.finish(work, report)
                self.assertFalse(media.exists() or binary.exists())
                binary.symlink_to(keep)
                with self.assertRaises(ValueError):
                    LAB.finish(work, report)
                self.assertTrue(keep.exists() and binary.is_symlink())

    def test_link_multiplicity_and_truncation(self):
        header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65536, 1)
        record = struct.pack('<4I', 0, 0, 14, 14) + b'x'*14
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            (work / 'resolver').mkdir()
            for peer in LAB.PEERS:
                (work / peer).mkdir()
                for end in ('resolver', peer):
                    path = work / end / (peer+'.pcap')
                    path.write_bytes(header + record*2)
            self.assertEqual(LAB.paired_captures(work)['allowed']['frames'], 2)
            for bad in (header, header+record, header+record*2+b'x', header+record[:-1],
                        header+record*4097, header+record*2+b' '*4194304,
                        header+record+record[:-1]+b'y'):
                path.write_bytes(bad)
                with self.assertRaises(ValueError):
                    LAB.paired_captures(work)

    def test_vm_boundaries(self):
        work, sockets = Path('/work'), Path('/short')
        args = LAB.install_args(work, sockets)
        self.assertEqual(args[args.index('-nic')+1], 'none')
        self.assertNotIn('-netdev', args)
        for role in ('resolver', *LAB.PEERS):
            args = LAB.scope_args(work, sockets, role, Path('/sealed'))
            self.assertIn('-nodefaults', args)
            self.assertIn('-no-user-config', args)
            self.assertNotIn('-nic', args)
            drives = [args[i+1] for i, arg in enumerate(args) if arg == '-drive']
            self.assertEqual(len(drives), 2)
            self.assertIn('file=/sealed,format=raw,if=none,id=target,snapshot=on', drives)
            self.assertIn('readonly=on', drives[1])
            links = [args[i+1] for i, arg in enumerate(args) if arg == '-netdev']
            server = role == 'resolver'
            peers = LAB.PEERS if server else (role,)
            self.assertEqual(len(links), len(peers))
            for peer in peers:
                n = LAB.PEERS.index(peer)+1
                flag = 'on' if server else 'off'
                self.assertIn(f'stream,id=n{n},server={flag},addr.type=unix,addr.path=/short/link{n}', links)
                self.assertIn(f'filter-dump,id=d{n},netdev=n{n},file=/work/{role}/{peer}.pcap', args)

    def test_sealed_base(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(LAB, 'RUNS', Path(d)), \
                mock.patch.object(LAB.LAB, 'DISK_BYTES', 4):
            run = str(uuid.uuid4())
            root = Path(d) / run
            root.mkdir()
            disk = root / 'disk.raw'
            disk.write_bytes(b'base')
            expected = LAB.digest(disk)
            record = {'mode': 'install', 'passed': True, 'installer': {}, 'disk_sha256': expected}
            (root / 'report.json').write_text(json.dumps(record))
            disk.chmod(0o400)
            with self.assertRaises(ValueError):
                LAB.base_image(run, expected)
            with mock.patch.object(LAB.LAB.OWNER, 'bootstrap_owner_report_passed', return_value=True):
                self.assertEqual(LAB.base_image(run, expected), disk)
                with self.assertRaises(ValueError):
                    LAB.base_image(run, expected, patched=True)
                patched = dict(record, mode='patch', installed=['001_ppp'], manifest=LAB.PATCH_PIN, kernel='a'*64)
                (root / 'report.json').write_text(json.dumps(patched))
                with self.assertRaises(ValueError):
                    LAB.base_image(run, expected)
                with mock.patch.object(LAB, 'patch_files', return_value=([], ['001_ppp'])):
                    self.assertEqual(LAB.base_image(run, expected, patched=True)[0], disk)
                    patched['installed'] = []
                    (root / 'report.json').write_text(json.dumps(patched))
                    with self.assertRaises(ValueError):
                        LAB.base_image(run, expected, patched=True)
                (root / 'report.json').write_text(json.dumps(record))
                for name, pin in [('../'+run, expected), (run, ''), (run, '0'*64)]:
                    with self.assertRaises(ValueError):
                        LAB.base_image(name, pin)
                disk.chmod(0o600)
                with self.assertRaises(ValueError):
                    LAB.base_image(run, expected)
                disk.write_bytes(b'diff')
                disk.chmod(0o400)
                with self.assertRaises(ValueError):
                    LAB.base_image(run, expected)

    def test_serial_records(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)
            query = b'QUESTION ' + base64.b64encode(b'q'*12) + b'\n'
            reply = b'REPLY ' + base64.b64encode(b'r'*13) + b'\n'
            for bad in (b'', query+query+reply, b'QUESTION ?\n', b'QUESTION YQ==\n', b'QUESTION '+b'x'*90000):
                with self.assertRaises(ValueError):
                    LAB.capture(path, 'udp4', 'open', bad)
            LAB.capture(path, 'udp4', 'open', query+reply)
            self.assertEqual((path / 'udp4-open.query').read_bytes(), b'q'*12)
            self.assertEqual((path / 'udp4-open.reply').read_bytes(), b'r'*13)
            with self.assertRaises(FileExistsError):
                LAB.capture(path, 'udp4', 'open', query+reply)
