# SPDX-License-Identifier: BSD-3-Clause
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

LAB = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'native/stock_custody.py'))
PINS = [bytes([i]) * 32 for i in range(1, 5)]


class StockCustodyTests(unittest.TestCase):
    def test_separate_media_and_bounds(self):
        inputs = {'filter.catalog': 'catalog', 'filter-a.rpz': 'zone'}
        boot, site = LAB['sectors'](*PINS[:2], inputs)
        self.assertEqual((len(boot), len(site)), (2048, 2048))
        self.assertEqual(boot[:32], PINS[1])
        self.assertNotIn(b'catalog', boot)
        self.assertEqual(site[:32], LAB['digest'](PINS[0]))
        self.assertEqual(site[32:47], b'\x00\x07\x00\x04catalogzone')
        self.assertFalse(any(site[47:]))
        for size in (0, 2009):
            with self.assertRaises(ValueError):
                LAB['sectors'](*PINS[:2], dict(inputs, **{'filter.catalog': 'x' * size}))

    def test_original_wd0_only(self):
        tag = b'ab' * 32
        frame = LAB['stock_frame'](*PINS, tag + b' 0 2', b'cd' * 32)
        self.assertEqual(frame[128:144], bytes(15) + b'\x02')
        self.assertEqual(frame[144:], b'\xab' * 32 + b'\xcd' * 32)
        for root in (b'0 3', b'1 2', b'0 2 ', b'00 2', b'0 2\n'):
            with self.assertRaises(ValueError):
                LAB['stock_frame'](*PINS, tag + b' ' + root, b'cd' * 32)

    def test_failure_spends_attempt_before_issue(self):
        tty, issuer = Mock(), Mock()
        tty.expect.side_effect = [b'ab' * 32 + b' 0 2', b'', b'0' * 64]
        with tempfile.TemporaryDirectory() as tmp:
            args = tty, issuer, None, Path(tmp), PINS
            with self.assertRaises(ValueError):
                LAB['observe'](*args)
            with self.assertRaises(FileExistsError):
                LAB['observe'](*args)
            issuer.stdin.write.assert_not_called()
            tty.send.assert_not_called()

    def test_private_management_sector(self):
        first = LAB['management_sector'](PINS[0])
        second = LAB['management_sector'](PINS[0])
        self.assertEqual(len(first), 2048)
        self.assertEqual(first[:32], LAB['digest'](PINS[0]))
        self.assertNotEqual(LAB['digest'](first), LAB['digest'](second))
        sizes = LAB['struct'].unpack('>HHH', first[32:38])
        self.assertTrue(all(sizes))
        self.assertFalse(any(first[38 + sum(sizes):]))
        self.assertEqual(first[38 + sizes[0]:], second[38 + sizes[0]:])
        with self.assertRaises(ValueError):
            LAB['management_sector'](bytes(32))
