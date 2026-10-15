# SPDX-License-Identifier: BSD-3-Clause
"""Fresh input data cloning, typed observation bounds and honest aggregate failure."""
import copy
import hashlib
import importlib.util
import json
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

    def construction_result(self):
        pins = LAB.C.INPUTS.load_pins()
        h = 'a' * 64
        boot = {'loader_sha256': h, 'libc_sha256': h, 'libcrypto_sha256': h}
        generated = [{'path': name, 'signed_asset': 'base79.tgz', 'signed_bytes': 2,
                      'signed_sha256': 'b' * 64, 'observed_bytes': 3, 'observed_sha256': h,
                      'uid': 0, 'gid': 7, 'mode': 0o444, 'links': 1, 'matches_signed_bytes': False}
                     for name in ('usr/libexec/ld.so', 'usr/lib/libc.so.103.0', 'usr/lib/libcrypto.so.57.2')]
        result = {'mode': 'native-construction-read-only-audit', 'installed_keys': True,
                  'installed_compared': False, 'elapsed_ns': 1, 'installed_objects': 12,
                  'report': {'assets': 79, 'bytes': sum(p['bytes'] for p in pins.values()),
                             'source_patches': 34, 'binary_patches': 34, 'signature_verified': True,
                             'native_admission': False, 'digests': {n: p['sha256'] for n, p in pins.items()}},
                  'construction_observation': {'direct_inputs_compared': True, 'regular_files_compared': 6,
                                               'generated_unqualified': generated, 'writer_approved': False,
                                               'native_admission': False}}
        lineage = {'files': 490, 'patches': 31, 'hunks': 5171, 'bytes': 19229322,
                   'sha256': 'c' * 64, 'excluded': ['001_xserver.patch.sig', '020_xserver.patch.sig', '032_xserver.patch.sig'],
                   'reviewed': {n: 'd' * 64 for n in LAB.REVIEWED_SOURCES},
                   'native_admission': False, 'signed_headers_compared': 8}
        result['report']['source_lineage'] = lineage
        return result, boot, {'installed_objects': 12, 'direct_regular_files': 6, 'source_lineage': copy.deepcopy(lineage)}

    def test_source_lineage_requires_exact_fresh_scope_and_typed_counts(self):
        result, boot, expected = self.construction_result()
        mutations = [('files', True), ('patches', 30), ('hunks', 1), ('bytes', 0),
                     ('signed_headers_compared', 8.0), ('native_admission', True), ('excluded', []),
                     ('sha256', 'e' * 64), ('reviewed', {}), ('foreign', 1)]
        for key, value in mutations:
            for target in ('report', 'expected'):
                bad, exp = copy.deepcopy(result), copy.deepcopy(expected)
                node = bad['report']['source_lineage'] if target == 'report' else exp['source_lineage']
                node[key] = value
                with self.subTest(key=key, target=target), self.assertRaises(ValueError):
                    LAB.construction_observation(json.dumps(bad).encode(), boot, exp)
        del result['report']['source_lineage']
        with self.assertRaises(ValueError): LAB.construction_observation(json.dumps(result).encode(), boot, expected)

    def test_construction_diagnostic_rejects_partial_or_promoted_native_claims(self):
        result, boot, expected = self.construction_result()
        frame = json.dumps(result).encode()
        self.assertEqual(LAB.construction_observation(frame, boot, expected), result)
        mutations = [('installed_compared', True), ('installed_keys', False), ('error', 'failed'),
                     ('elapsed_ns', 120_000_000_001), ('elapsed_ns', True), ('installed_objects', 11),
                     ('report.signature_verified', False), ('report.native_admission', True),
                     ('report.assets', 78), ('report.source_patches', 34.0), ('report.digests', {}),
                     ('construction_observation.direct_inputs_compared', False),
                     ('construction_observation.writer_approved', True),
                     ('construction_observation.native_admission', True),
                     ('construction_observation.regular_files_compared', 5),
                     ('construction_observation.generated_unqualified', []),
                     ('report', []), ('construction_observation', [])]
        for key, value in mutations:
            bad = copy.deepcopy(result)
            node = bad
            parts = key.split('.')
            for part in parts[:-1]: node = node[part]
            node[parts[-1]] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                LAB.construction_observation(json.dumps(bad).encode(), boot, expected)
        for key, value in [('observed_sha256', 'c' * 64), ('signed_sha256', 'bad'), ('path', 'foreign'),
                           ('uid', 21), ('links', 2), ('mode', 0o666), ('matches_signed_bytes', True),
                           ('observed_bytes', 0), ('signed_asset', 'foreign')]:
            bad = copy.deepcopy(result)
            bad['construction_observation']['generated_unqualified'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                LAB.construction_observation(json.dumps(bad).encode(), boot, expected)
        with self.assertRaises(ValueError): LAB.construction_observation(frame.replace(b'{', b'{"mode":"duplicate",', 1), boot, expected)
        with self.assertRaises(ValueError): LAB.construction_observation(b' ' * 65537, boot, expected)

    def test_required_construction_audit_cannot_be_skipped_by_successful_guest(self):
        full = {'origin_passed': True, 'patch_status': '0', 'reboot_observed': True,
                'guest_halted': True, 'inputs_unchanged': True, 'candidate_unchanged': True,
                'aggregate_bound': True, 'owner_returncode': 0, 'construction_audit_required': True,
                'cpu_model': 'max', 'media_bus': 'virtio-scsi',
                'teardown': {'created_monotonic': 1.0, 'finished_monotonic': 2.0,
                             'bootstrap_bound': True, 'expired': False, 'kill_error': None,
                             'returncode': -9, 'teardown_verified': True}}
        self.assertFalse(LAB.chain_passed(full))
        full['construction_audit_passed'] = True
        self.assertTrue(LAB.chain_passed(full))
        full['media_bus'] = 'ide'
        self.assertFalse(LAB.chain_passed(full))
        full['media_bus'] = 'virtio-scsi'
        full['construction_audit_required'] = 'yes'
        self.assertFalse(LAB.chain_passed(full))

    def test_audit_cpu_is_fixed_on_both_vms_without_more_memory_or_cores(self):
        for make_command in (LAB.C.qemu_command, LAB.command):
            cmd = make_command(Path('/qemu'), Path('/private/work'), Path('/private/sockets'), modern_cpu=True)
            self.assertEqual(cmd[cmd.index('-cpu') + 1], 'max')
            self.assertEqual(cmd.count('-cpu'), 1)
            self.assertEqual(cmd[cmd.index('-m') + 1], '2048')
            self.assertEqual(cmd[cmd.index('-smp') + 1], '2')
            self.assertEqual(cmd[cmd.index('-accel') + 1], 'tcg')
            legacy = make_command(Path('/qemu'), Path('/private/work'), Path('/private/sockets'))
            self.assertNotIn('-cpu', legacy)
            with self.assertRaises(ValueError):
                make_command(Path('/qemu'), Path('/private/work'), Path('/private/sockets'), modern_cpu='host')

    def test_scsi_media_profile_is_readonly_and_fixed_on_both_vm_vectors(self):
        for make_command, count, name in ((LAB.C.qemu_command, 3, 'install.iso'), (LAB.command, 2, 'patch.iso')):
            cmd = make_command(Path('/qemu'), Path('/private/work'), Path('/private/sockets'),
                               modern_cpu=True, scsi_media=True)
            drives = [cmd[i+1] for i, arg in enumerate(cmd) if arg == '-drive']
            self.assertEqual(len(drives), count)
            media = [d for d in drives if 'media=cdrom' in d]
            self.assertEqual(media, [f'file=/private/work/media/{name},format=raw,media=cdrom,readonly=on,if=none,id=media-cd'])
            self.assertIn('virtio-scsi-pci,id=media-scsi', cmd)
            self.assertIn('scsi-cd,drive=media-cd,bus=media-scsi.0', cmd)
            self.assertFalse(any('if=ide' in d for d in drives))
            self.assertEqual(cmd[cmd.index('-cpu')+1], 'max')
            self.assertEqual(cmd[cmd.index('-smp')+1], '2')
            self.assertEqual(cmd[cmd.index('-m')+1], '2048')
            self.assertEqual(cmd[cmd.index('-nic')+1], 'none')
            legacy = make_command(Path('/qemu'), Path('/private/work'), Path('/private/sockets'))
            self.assertFalse(any('media-scsi' in v for v in legacy))
            self.assertTrue(any('media=cdrom,readonly=on,if=ide,index=2' in v for v in legacy))
            with self.assertRaises(ValueError):
                make_command(Path('/qemu'), Path('/private/work'), Path('/private/sockets'), scsi_media='yes')

    def test_fixed_media_selector_cannot_be_a_filename_or_write_toggle(self):
        for scsi, patched in [('path.iso', False), (False, 'path.iso'), (1, False), (False, 1)]:
            with self.assertRaises(ValueError): LAB.C.cdrom_arguments(Path('/private/work'), scsi, patched)
