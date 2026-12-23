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
    def test_host_span(self):
        rows = []
        for lane in LAB.LANES:
            for case in ('open', 'deny-warm'):
                start = 2000*len(rows)
                rows.append(dict(case=case, lane=lane, start_ns=start, end_ns=start+1001,
                                 drained_ns=start+1500))
        self.assertEqual(LAB.warm_span(rows), dict.fromkeys(LAB.LANES, 4))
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
        for bad in (pair[:-1], pair[::-1], pair+pair, [pair[0], (83, frame(True, 8888))],
                    [pair[0], (84, frame(True))], [pair[0], (83, frame(True)[:-1]+b'x')]):
            with self.assertRaises(ValueError):
                check(bad)
        with self.assertRaises(ValueError):
            LAB.client_payload(frame(True), 'denied')
        wire['udp4'] = sha(b'')
        with self.assertRaisesRegex(ValueError, 'analyzed messages'):
            check(pair)

    def test_sensor_export(self):
        raw = b'pcap\x00'
        output = (b'echo EXPORT_BEGIN\nEXPORT_BEGIN\n0 packets dropped by kernel\nEXPORT_DATA\n'
                  + LAB.hashlib.sha256(raw).hexdigest().encode() + b'\n70 63 61 70 00\nEXPORT_END')
        self.assertEqual(LAB.sensor_export(output), (b'0 packets dropped by kernel\n', raw))
        for bad in (output[:-1], output+output, output.replace(b'70 63', b'70 00')):
            with self.assertRaises(ValueError):
                LAB.sensor_export(bad)

    def test_upstream_windows(self):
        cases = list(LAB.csv.DictReader(LAB.MATRIX.read_text().splitlines()))
        records, rows = [], []
        offset = 24
        for lane in LAB.LANES:
            for case in cases:
                row = dict(lane=lane, case=case['case'], role=case['client'], before={'resolver': offset})
                for expected in LAB.expected_questions(case):
                    wire = b'ID' + expected[2:]
                    ip = (b'\x45\0' + struct.pack('!H', len(wire)+28) + bytes(4) + b'\x40\x11\0\0'
                          + LAB.SOURCE + LAB.AUTHORITY)
                    udp = b'\x01\x02' + expected[:2] + struct.pack('!HH', len(wire)+8, 0)
                    frame = bytes(12) + b'\x08\x00' + ip + udp + wire
                    records.append((offset, frame))
                    offset += 16 + len(frame)
                row['after'] = {'resolver': offset}
                rows.append(row)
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
