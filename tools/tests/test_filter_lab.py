# SPDX-License-Identifier: BSD-3-Clause
import os
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from pathlib import Path

LAB = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'filter-lab.py'))


class FilterLabTests(unittest.TestCase):
    def test_stock_relay_requires_measured_target_and_exact_tag(self):
        parse = LAB['relay_endpoint']
        tag = b'ab' * 32
        root = b'17 2'
        self.assertEqual(parse(tag + b' ' + root, root), bytes.fromhex(tag.decode()))
        for line in (tag, tag + b' 17 3', tag + b' 18 2', tag + b' 17 2 ',
                     tag.upper() + b' 17 2', b'0' * 64 + b' 17 2', tag + b'  17 2'):
            with self.assertRaises(ValueError):
                parse(line, root)
        for value in ('', '0', '/tmp/probe'):
            with self.assertRaises(ValueError):
                LAB['stage_relay'](value, None)

    def test_wrong_root_spends_attempt_without_issuing_or_falling_back(self):
        report = dict(instance='01' * 32, relay={},
                      inputs={'channel-test': '03' * 32, 'stock-setup.sh': '04' * 32})
        records = b'\nBIND_FILES\n17 2\n' + b'04' * 32 + b'\n' + (b'03' * 32 + b'\n') * 2
        tty, producer = Mock(), Mock()
        tty.expect.side_effect = [b'', b'ab' * 32 + b' 18 2']
        with tempfile.TemporaryDirectory() as tmp, patch.object(LAB['S'], 'shell') as shell:
            shell.side_effect = [records, b'', records]
            args = (tty, Path(tmp), report, dict(kernel='02' * 32), producer)
            with self.assertRaisesRegex(ValueError, 'wrong relay target'):
                LAB['bind_install'](*args)
            self.assertIn(LAB['RELAY_BINARY'], shell.call_args.args[1])
            with self.assertRaises(FileExistsError):
                LAB['bind_install'](*args)
            self.assertEqual(tty.send.call_count, 1)
            self.assertIn(b'/root/relay-probe', tty.send.call_args.args[0])
            self.assertNotIn(b'channel-test', tty.send.call_args.args[0])
            producer.stdin.write.assert_not_called()
            self.assertNotIn('bound', report)

    def test_launch_issuer_requires_a_complete_response(self):
        for length in (0, 31, 32, 96):
            read, write = os.pipe()
            with os.fdopen(read, 'rb') as stream:
                with os.fdopen(write, 'wb') as sink:
                    sink.write(b'x' * length)
                producer = SimpleNamespace(stdout=stream)
                if length < 32:
                    with self.assertRaises(ValueError):
                        LAB['issuer_bytes'](producer, 32)
                else:
                    self.assertEqual(LAB['issuer_bytes'](producer, length), b'x' * length)

    def test_only_clone_persists(self):
        root = Path('/private/tmp/fixture')
        for cold in (True, False):
            args = LAB['arguments'](root, root, cold)
            self.assertEqual(args[args.index('-nic') + 1], 'none')
            self.assertNotIn('-netdev', args)
            drives = [args[i+1] for i, arg in enumerate(args) if arg == '-drive']
            self.assertEqual(len(drives), 1 if cold else 4)
            self.assertEqual(drives[0], f'file={root}/disk.raw,format=raw,if=none,id=target')
            if not cold:
                for drive in drives[1:]:
                    self.assertIn('readonly=on', drive)

    def test_cold_requires_rejection_guard_and_exact_answers(self):
        def row(port, name, status, answer=''):
            return f'NV_QUERY {port} {name}\n;; status: {status},\n{answer}\nNV_END\n'
        data = ('NV_MULTIUSER\n--- PASS: TestNativeCleanRestart (0.02s)\n'
                '--- PASS: TestNativeRecoveryRefusal (0.01s)\nNV_RECOVERY_REFUSED\nNV_FILES_OK\nNV_REFUSED\n' +
                row(15455, 'ads', 'NOERROR', 'ads.lab.example. 60 IN A 192.0.2.10') +
                row(15353, 'ads', 'REFUSED') + 'error failed to read nomvium-rpz-b.\nNV_RELOAD_REFUSED\n' +
                row(15353, 'except', 'REFUSED') + 'NV_RETIRED\n' +
                row(15353, 'ads', 'REFUSED') + 'NV_SLOTS_OK\n' + row(15353, 'ads', 'NXDOMAIN') +
                row(15353, 'except', 'NOERROR', 'except.lab.example. 60 IN A 192.0.2.11') +
                row(15353, 'private', 'NOERROR', 'private.lab.example. 60 IN A 192.0.2.12') +
                'NV_STOPPED\n')
        check = LAB['observations']
        self.assertEqual(len(check(data.encode(), True)), 7)
        for before, after in [('NV_MULTIUSER', ''), ('TestNativeCleanRestart', 'TestOther'),
                              ('TestNativeRecoveryRefusal', 'TestOther'), ('NV_RETIRED', ''), ('NV_SLOTS_OK', ''),
                              ('failed to read', 'connection failed'), ('NV_RELOAD_REFUSED', ''), ('NV_STOPPED', ''),
                              ('REFUSED', 'SERVFAIL'), ('NXDOMAIN', 'NOERROR'),
                              ('192.0.2.11', '192.0.2.12'), ('15455', '15353'),
                              ('NV_END', 'NV_END\nNV_END')]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                check(data.replace(before, after, 1).encode(), True)

    def test_both_ledgers_are_distinct_and_preserved(self):
        check = LAB['check_ledgers']
        def line(root, digit):
            return (f'SHA256 (/root/nomvium-{root}-lab/var/db/nomvium-filter/filter.state) = '
                    + digit * 64 + '\n').encode()
        interrupted = line('recovery', 'a')
        clean = line('clean', 'b')
        before = {}
        check(interrupted + clean, before, None)
        check(interrupted + clean, {}, before)
        for data in (interrupted, clean, interrupted + clean * 2, interrupted + line('clean', 'c'),
                     line('recovery', 'd') + clean, line('recovery', 'b') + clean):
            with self.assertRaises(ValueError):
                check(data, {}, before)
        with self.assertRaises(ValueError):
            check(interrupted + line('clean', 'a'), {}, None)

    def test_post_login_frame_requires_one_complete_success_before_halt(self):
        parse = LAB['automatic_frame']
        good = b' \r\nNV_AUTOMATIC_BEGIN\r\nresult\r\nNV_AUTOMATIC_END 0\r\nsyncing disks... done\n'
        self.assertEqual(parse(good), b'NV_AUTOMATIC_BEGIN\nresult')
        for bad in (b'', good * 2, good.replace(b'END 0', b'END 1'), good.replace(b'END 0', b'END 00'),
                    good.split(b'NV_AUTOMATIC_END')[0], b'NV_AUTOMATIC_END 0\nNV_AUTOMATIC_BEGIN\n'):
            with self.assertRaises(ValueError):
                parse(bad)

    def test_binding_uses_host_pins_and_rejects_invalid_challenges(self):
        report = dict(instance='01' * 32, inputs={'channel-test': '03' * 32, 'stock-setup.sh': '04' * 32})
        runtime = dict(kernel='02' * 32)
        frame = LAB['binding_input'](report, runtime, (42, 2))
        self.assertEqual(frame, b''.join(bytes([i]) * 32 for i in range(1, 5))
                         + bytes.fromhex('000000000000002a0000000000000002'))
        for root in ((0, 2), (42, 0), (42, 2**64)):
            with self.assertRaises(ValueError):
                LAB['binding_input'](report, runtime, root)
        for raw in (b'1' * 63, b'0' * 64, b'1' * 65, b'1' * 64 + b'\n', b'G' * 64):
            with self.assertRaises(ValueError):
                LAB['request_nonce'](raw)

    def test_stock_unit_rejects_unpinned_source_and_non_digest_arguments(self):
        for source, digest in [(b'', 'a' * 64), (b'bw_setup() {}', 'a' * 64), (b'x', 'a; exit 0')]:
            with self.assertRaises(ValueError):
                LAB['setup_unit'](source, digest)

    def test_package_checks_are_complete_unique_and_ordered(self):
        checks = [b'NV_PACKAGE_CREATED', b'NV_PACKAGE_WRONG_KEY_REFUSED', b'NV_PACKAGE_VERIFIED',
                  b'NV_STOCK_PIN_REFUSED', b'NV_STOCK_REPLAY_REFUSED', b'NV_PACKAGE_INSTALLED']
        LAB['check_package'](b'\n'.join(checks))
        for variant in [checks[::-1], checks + checks, *[checks[:i] + checks[i+1:] for i in range(len(checks))]]:
            with self.assertRaises(ValueError):
                LAB['check_package'](b'\n'.join(variant))

    def test_native_disk_readonly_during_install_only(self):
        root = Path('/private/tmp/fixture')
        args = LAB['arguments'](root, root, False, True)
        drives = [args[i+1] for i, arg in enumerate(args) if arg == '-drive']
        self.assertEqual(len(drives), 5)
        self.assertEqual(drives[1], f"file={LAB['NATIVE_DISK']},format=raw,if=none,id=build,readonly=on")
        self.assertEqual(LAB['arguments'](root, root, True, True), LAB['arguments'](root, root, True))
        for bad in ('', 'a'*64, ':'.join(['0'*64]*6), ':'.join(['a'*64]*5)+';sh'):
            with self.assertRaises(ValueError):
                LAB['native_inputs'](bad)
