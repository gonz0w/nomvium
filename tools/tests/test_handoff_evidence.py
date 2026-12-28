# SPDX-License-Identifier: BSD-3-Clause
from pathlib import Path
import runpy
import unittest

LAB = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'native/handoff_evidence.py'))


class HandoffEvidence(unittest.TestCase):
    def test_completion_requires_supervisor_after_setup(self):
        lines = [*LAB['PHASES'], b'NV_SUPERVISOR_STATUS:0', LAB['HALT']]
        LAB['installation'](b'\r\n'.join(lines))
        for i in range(len(lines)):
            for replacement in ([], [lines[i], lines[i]], [b'NV_SUPERVISOR_STATUS:78']):
                with self.assertRaises(ValueError):
                    LAB['installation'](b'\n'.join(lines[:i] + replacement + lines[i + 1:]))
        with self.assertRaises(ValueError):
            LAB['installation'](b'\n'.join(lines[:-2] + lines[-2:][::-1]))

    def test_guard_and_clean_are_independent(self):
        ledger = b'SHA256 (/root/nomvium-filter-lab/var/db/nomvium-filter/filter.state) = '
        a, b = b'a' * 64, b'b' * 64
        rows = [ledger + a]
        for port, name, status, ip in [(15455, 'ads', 'NOERROR', 10), (15353, 'ads', 'REFUSED', 0),
                                       (15353, 'ads', 'NXDOMAIN', 0), (15353, 'except', 'NOERROR', 11),
                                       (15353, 'private', 'NOERROR', 12)]:
            if status == 'NXDOMAIN':
                rows.extend([b'NV_HANDOFF_CLEAN', ledger + b])
            rows.extend([f'NV_QUERY {port} {name}'.encode(), f';; status: {status},'.encode()])
            if ip:
                rows.append(f'{name}.lab.example. 60 IN A 192.0.2.{ip}'.encode())
            rows.append(b'NV_END')
        data = b'\n'.join(rows + [b'NV_HANDOFF_STOPPED'])
        self.assertEqual(LAB['serving'](data), [a, b])
        self.assertEqual(LAB['serving'](data.replace(a, b), b), [b, b])
        for old, new in [(b'REFUSED', b'NOERROR'), (b'NXDOMAIN', b'REFUSED'),
                         (b'192.0.2.12', b'192.0.2.11'), (b'NV_END', b''), (a, b)]:
            with self.assertRaises(ValueError):
                LAB['serving'](data.replace(old, new))
        with self.assertRaises(ValueError):
            LAB['serving'](data, b)

        kernel, manifest, relink = b'c' * 64, b'd' * 64, b'e' * 64
        auto = b'NV_KERNEL ' + kernel + b'\nSHA256 (/root/handoff.sha256) = ' + manifest + b'\n'
        block = b'NV_QUERY 15353 ads\n;; status: NXDOMAIN,\nNV_END'
        auto += data.replace(block, b'NV_MULTIUSER\n' + block).replace(
            b'NV_HANDOFF_STOPPED', b'NV_RELINK ' + relink + b'\n' + block + b'\nNV_HANDOFF_STOPPED')
        pins = (kernel, manifest, a)
        self.assertEqual(LAB['serving'](auto, boot=pins), ([a, b], relink))
        self.assertEqual(LAB['serving'](auto.replace(a, b), b, boot=(kernel, manifest, b)), ([b, b], relink))
        for old, new in [(kernel, relink), (manifest, kernel), (relink, kernel), (b'NV_MULTIUSER', b''),
                         (a, manifest), (block, b''), (b'NV_HANDOFF_STOPPED', b'')]:
            with self.assertRaises(ValueError):
                LAB['serving'](auto.replace(old, new), boot=pins)
        with self.assertRaises(ValueError):
            LAB['serving'](auto.rsplit(block, 1)[0] + b'NV_HANDOFF_STOPPED', boot=pins)
