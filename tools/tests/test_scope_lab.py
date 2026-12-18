# SPDX-License-Identifier: BSD-3-Clause
import base64
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import uuid

SPEC = importlib.util.spec_from_file_location('scope_lab', Path(__file__).resolve().parents[1] / 'scope-lab.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


class ScopeLab(unittest.TestCase):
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
