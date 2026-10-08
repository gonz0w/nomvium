# SPDX-License-Identifier: BSD-3-Clause
"""Lab safety gates use disposable processes and files, never live DNS."""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('dns_lab', TOOLS / 'dns-lab.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


class DNSLabTests(unittest.TestCase):
    def test_security_cases_cannot_be_inferred_from_protocol_smoke_results(self):
        smoke = '\n'.join(f'RESULT\t{name}\tPASS' for name in LAB.CASES)
        with self.assertRaises(ValueError):
            LAB.parse_results(smoke, LAB.SECURITY_CASES)
        security = '\n'.join(f'RESULT\t{name}\tPASS' for name in LAB.SECURITY_CASES)
        self.assertEqual(set(LAB.parse_results(security, LAB.SECURITY_CASES)), set(LAB.SECURITY_CASES))

    def test_security_metadata_rejects_missing_duplicate_unbounded_or_wrong_build(self):
        lines = ['NSD version 4.15.2', 'METRIC\tupstream-failure-seconds\t2',
                 'SECURITYRECEIPT\tnsd-sha256\t' + 'a' * 64,
                 'SECURITYRECEIPT\tfd-soft-limit\t512',
                 'SECURITYRECEIPT\tfd-hard-limit\t1024']
        valid = '\n'.join(lines)
        self.assertEqual(LAB.security_metadata(valid)['upstream_failure_seconds'], 2)
        for output in ('\n'.join(lines[:-1]), '\n'.join(lines + [lines[1]]),
                       valid.replace('seconds\t2', 'seconds\t13'),
                       valid.replace('4.15.2', '4.14.1'),
                       valid + '\nMETRIC\tunknown\t0'):
            with self.assertRaises(ValueError):
                LAB.security_metadata(output)

    def test_ssh_reload_readiness_tolerates_a_bounded_listener_restart(self):
        responses = [subprocess.CompletedProcess([], 255), subprocess.CompletedProcess([], 0)]
        with patch.object(LAB, 'connection', side_effect=responses) as connect, \
                patch.object(LAB.time, 'sleep'):
            LAB.wait_private_access(Path('/fixture/config'))
        self.assertEqual(connect.call_count, 2)

    def test_missing_receipts_or_invalid_binary_hash_cannot_qualify(self):
        lines = ['RECEIPT\tos\tOpenBSD 7.9 amd64', 'RECEIPT\tkernel\tGENERIC.MP',
                 'RECEIPT\tkernel-file\t' + 'a' * 64, 'RECEIPT\tpatches\t',
                 'RECEIPT\tmodules\tvalidator iterator', 'RECEIPT\tversion\t1.24.2']
        for binary in ('/usr/sbin/unbound', '/usr/sbin/unbound-checkconf',
                       '/usr/sbin/unbound-control', '/usr/bin/dig'):
            lines.append('RECEIPT\tbinary\t' + binary + '\t' + 'a' * 64)
        self.assertEqual(LAB.parse_receipts('\n'.join(lines))['version'], '1.24.2')
        for output in ('\n'.join(lines[:-1]), '\n'.join(lines + [lines[0]]),
                       '\n'.join(lines).replace('a' * 64, 'bad', 1)):
            with self.assertRaises(ValueError):
                LAB.parse_receipts(output)

    def test_connection_failure_does_not_prove_bootstrap_revocation(self):
        rejected = subprocess.CompletedProcess([], 255, b'', b'Permission denied (publickey).')
        LAB.verify_rejection(rejected)
        for response in (subprocess.CompletedProcess([], 0, b'', b''),
                         subprocess.CompletedProcess([], 255, b'', b'Connection refused')):
            with self.assertRaises(RuntimeError):
                LAB.verify_rejection(response)

    def test_fixture_server_requires_publickey_only_authentication(self):
        policy = LAB.SSH_HARDEN.decode()
        for line in ('PasswordAuthentication no', 'KbdInteractiveAuthentication no',
                     'PermitEmptyPasswords no', 'AuthenticationMethods publickey',
                     'AllowAgentForwarding no', 'AllowTcpForwarding no'):
            self.assertIn(line, policy)
        self.assertLess(policy.index('sshd -t'), policy.index('rcctl reload'))

    def test_qemu_cannot_route_to_lan_or_mount_host_files(self):
        command = LAB.qemu_command(Path('/private/image.qcow2'), 22123, Path('/private/run'))
        network = command[command.index('-netdev') + 1]
        self.assertIn('restrict=on', network)
        self.assertIn('hostfwd=tcp:127.0.0.1:22123-', network)
        self.assertIn('-snapshot', command)
        self.assertIn('pc,accel=tcg,hpet=off,smm=off', command)
        self.assertEqual(command[command.index('-smp') + 1], '2')
        self.assertEqual(command[command.index('-m') + 1], '2048')
        for value in command:
            self.assertNotIn('virtfs', value)
            self.assertNotIn('fsdev', value)
            self.assertNotIn('0.0.0.0', value)

    def test_source_image_tampering_or_symlinks_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary)
            image = cache / 'openbsd-7.9.qcow2'
            image.write_bytes(b'baseline')
            pins = {'release': '7.9', 'assets': {},
                    'qcow2_sha256': hashlib.sha256(b'baseline').hexdigest()}
            with patch.object(LAB, 'PINS', pins):
                self.assertEqual(LAB.verify_image(cache), image)
                image.write_bytes(b'changed')
                with self.assertRaises(ValueError):
                    LAB.verify_image(cache)
                image.unlink()
                target = cache / 'other'
                target.write_bytes(b'baseline')
                image.symlink_to(target)
                with self.assertRaises(ValueError):
                    LAB.verify_image(cache)

    def test_ssh_uses_private_known_hosts_and_no_agent(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            config = work / 'config'
            LAB.ssh_config(config, 22123, work / 'fixture.key', work)
            text = config.read_text()
            self.assertIn('HostName 127.0.0.1', text)
            self.assertIn('IdentityAgent none', text)
            self.assertIn('IdentitiesOnly yes', text)
            self.assertIn(str(work / 'known_hosts'), text)

    def test_unknown_duplicate_missing_or_failed_native_result_cannot_pass(self):
        lines = [f'RESULT\t{name}\tPASS' for name in LAB.CASES]
        self.assertEqual(set(LAB.parse_results('\n'.join(lines))), set(LAB.CASES))
        for text in ('\n'.join(lines[:-1]), '\n'.join(lines + [lines[0]]),
                     '\n'.join(lines + ['RESULT\tunknown\tPASS']),
                     '\n'.join(lines).replace('\tPASS', '\tFAIL', 1)):
            with self.subTest(text=text), self.assertRaises(ValueError):
                LAB.parse_results(text)

    def test_supervisor_eof_stops_and_reaps_its_owned_process(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            record = work / 'result.json'
            process = subprocess.Popen([sys.executable, str(TOOLS / 'lab-supervisor.py'),
                                        str(record), '--', sys.executable, '-c',
                                        'import time; time.sleep(60)'],
                                       stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 5
                while not record.with_suffix('.started.json').exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(record.with_suffix('.started.json').exists())
                child = json.loads(record.with_suffix('.started.json').read_text())['pid']
                process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0)
                result = json.loads(record.read_text())
                self.assertTrue(result['teardown_verified'])
                with self.assertRaises(ProcessLookupError):
                    os.kill(child, 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_supervisor_escalates_for_a_child_ignoring_term(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            record = work / 'result.json'
            ready = work / 'ready'
            code = ('import signal,time; from pathlib import Path; '
                    'signal.signal(signal.SIGTERM, signal.SIG_IGN); '
                    f'Path({str(ready)!r}).write_text("ready"); time.sleep(60)')
            process = subprocess.Popen([sys.executable, str(TOOLS / 'lab-supervisor.py'),
                                        str(record), '--', sys.executable, '-c', code],
                                       stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists())
                process.communicate(timeout=15)
                self.assertEqual(process.returncode, 0)
                result = json.loads(record.read_text())
                self.assertTrue(result['teardown_verified'])
                self.assertTrue(result['escalated'])
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
