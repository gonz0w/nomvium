# SPDX-License-Identifier: BSD-3-Clause
import hashlib
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

LAB = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'native/stock_ramdisk.py'))


class StockRamdiskTests(unittest.TestCase):
    def test_space_boundary(self):
        check = LAB['check_space']
        check(128, 512)
        check(16, 4096)
        for count, unit in [(127, 512), (4, 512), (0, 4096), (1, 0), (-128, -512)]:
            with self.assertRaises(ValueError):
                check(count, unit)

    def test_overlay_inventory_before_retirement(self):
        inspect = LAB['inventory']
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'bootweave').mkdir(mode=0o700)
            pins = {}
            for name, key in [('install.sub', 'ORIGINAL'), ('bootweave/install', 'CHILD'),
                              ('bootweave/stock-supervisor', 'RELAY')]:
                data = name.encode()
                (root / name).write_bytes(data)
                (root / name).chmod(0o500)
                pins[key] = hashlib.sha256(data).hexdigest()
            (root / 'install').symlink_to('bootweave/stock-supervisor')
            for name in ('upgrade', 'autoinstall'):
                (root / name).symlink_to('install.sub')

            def owned(path):
                data = list(os.lstat(path))
                data[4] = 0
                return os.stat_result(data)

            with patch.dict(inspect.__globals__, pins), patch.object(Path, 'lstat', owned):
                inspect(root)
                (root / 'alias').hardlink_to(root / 'install.sub')
                with self.assertRaises(ValueError):
                    inspect(root)
                (root / 'alias').unlink()
                (root / 'upgrade').unlink()
                (root / 'upgrade').symlink_to('bootweave/install')
                with self.assertRaises(ValueError):
                    inspect(root)
                (root / 'upgrade').unlink()
                (root / 'upgrade').symlink_to('install.sub')
                (root / 'bootweave/install').chmod(0o700)
                (root / 'bootweave/install').write_bytes(b'changed')
                with self.assertRaises(ValueError):
                    inspect(root)
            self.assertEqual((root / 'install.sub').read_bytes(), b'install.sub')
