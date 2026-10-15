# SPDX-License-Identifier: BSD-3-Clause
"""Fresh input data cloning, typed observation bounds and honest aggregate failure."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('image_boot_lab', TOOLS / 'bootstrap-image-boot-lab.py')
LAB = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAB)


class ImageBootTests(unittest.TestCase):
    def test_sparse_clone_rechecks_bytes_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / 'origin', root / 'clone'
            data = b'\0' * (128 << 10) + b'fixture'
            source.write_bytes(data)
            source.chmod(0o400)
            LAB.clone_input(source, target, len(data), hashlib.sha256(data).hexdigest(), lambda: None)
            self.assertEqual(target.read_bytes(), data)
            with self.assertRaises(FileExistsError):
                LAB.clone_input(source, target, len(data), hashlib.sha256(data).hexdigest(), lambda: None)
            with self.assertRaises(ValueError):
                LAB.clone_input(source, root / 'wrong', len(data), '0' * 64, lambda: None)
            def expired(): raise TimeoutError('original epoch')
            with self.assertRaises(TimeoutError): LAB.clone_input(source, root / 'expired', len(data), '0' * 64, expired)
            alias = root / 'alias'
            alias.symlink_to(source)
            with self.assertRaises(OSError): LAB.clone_input(alias, root / 'bad', len(data), '0' * 64, lambda: None)

    def test_observed_boot_digests_do_not_create_runtime_authority(self):
        h = b'a' * 64
        before = b'old boot\n' + h + b'\n'
        after = b'new boot\nGENERIC.MP#fixture\n' + (h + b'\n') * 5
        result = LAB.boot_observations(before, after)
        self.assertEqual(result['selected_sha256'], 'a' * 64)
        for bad in (after.replace(b'new boot', b'old boot'), after.replace(b'GENERIC.MP', b'GENERIC'),
                    after + b'extra\n', after.replace(h, b'bad', 1)):
            with self.subTest(bad=bad), self.assertRaises(ValueError): LAB.boot_observations(before, bad)
        with self.assertRaises(ValueError): LAB.boot_observations(before, after.replace(h, b'b' * 64, 1))

    def test_guest_success_cannot_override_owner_deadline_or_input_failure(self):
        full = {'origin_passed': True, 'patch_status': '0', 'reboot_observed': True,
                'guest_halted': True, 'inputs_unchanged': True, 'candidate_unchanged': True,
                'aggregate_bound': True, 'owner_returncode': 0,
                'teardown': {'created_monotonic': 1.0, 'finished_monotonic': 2.0,
                             'bootstrap_bound': True, 'expired': False, 'kill_error': None,
                             'returncode': -9, 'teardown_verified': True}}
        self.assertTrue(LAB.chain_passed(full))
        for name in ('origin_passed', 'reboot_observed', 'guest_halted', 'inputs_unchanged',
                     'candidate_unchanged', 'aggregate_bound'):
            bad = copy.deepcopy(full)
            bad[name] = False
            self.assertFalse(LAB.chain_passed(bad))
        for name, value in [('owner_returncode', False), ('patch_status', '1'), ('error', 'interrupted')]:
            bad = copy.deepcopy(full)
            bad[name] = value
            self.assertFalse(LAB.chain_passed(bad))
        for name, value in [('finished_monotonic', 1802), ('created_monotonic', False),
                            ('finished_monotonic', float('nan')), ('expired', True),
                            ('kill_error', 3), ('teardown_verified', False), ('returncode', 0)]:
            bad = copy.deepcopy(full)
            bad['teardown'][name] = value
            self.assertFalse(LAB.chain_passed(bad))

    def test_boot_vm_has_only_new_disk_readonly_patch_cd_and_no_network(self):
        cmd = LAB.command(Path('/qemu'), Path('/private/work'), Path('/private/sockets'))
        drives = [cmd[i + 1] for i, x in enumerate(cmd) if x == '-drive']
        self.assertEqual(len(drives), 2)
        self.assertIn('disk.raw', drives[0])
        self.assertNotIn('readonly=on', drives[0])
        self.assertIn('patch.iso', drives[1])
        self.assertIn('readonly=on', drives[1])
        self.assertNotIn('miniroot', ' '.join(cmd))
        self.assertEqual(cmd[cmd.index('-nic') + 1], 'none')
        self.assertNotIn('-no-reboot', cmd)
        self.assertFalse(any(x in ' '.join(cmd) for x in ['hostfwd', 'virtfs', 'fsdev', 'bridge']))
