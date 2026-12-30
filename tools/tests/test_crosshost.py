# SPDX-License-Identifier: BSD-3-Clause
import copy
from pathlib import Path
import runpy
import unittest

W = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'native/crosshost_witness.py'))


def response(index):
    q = bytearray(W['question'](index))
    kind = index % 3
    q[2:4] = b'\x81\x80' if kind else b'\x81\x83'
    if kind:
        q[7] = 1
        q += b'\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\xc0\0\2' + bytes([10 + kind])
    return q.hex()


class CrossHost(unittest.TestCase):
    def test_replay(self):
        events, rows, routes = [], [], []

        def window(name, path, seconds):
            events.append((name, len(rows) * 400000000))
            for _ in range(seconds):
                for _ in range(3):
                    i = len(rows)
                    rows.append([i * 400000000 + 1, i * 400000000 + 2, response(i)])
                    routes.append(f'{i+1} {path}')

        for cycle in range(3):
            window('both', 'P', 120)
            for a, b in ('PS', 'SP'):
                window('crash' + a, a, 1)
                window('lost' + a, b, 5)
                window('rejoin' + a, b, 2)
                window('ready' + a, b, 60)
            if cycle < 2:
                for a, b in ('PS', 'SP'):
                    window('stop' + a, a, 1)
                    for name in ('halt', 'boot', 'online'):
                        window(name + a, b, 10)
        window('end', 'P', 0)
        replay = W['replay']
        report = replay(rows, routes, events)
        self.assertEqual(report['crashes'], [5]*6)
        self.assertEqual(report['restarts'], [10]*4)
        for index in (0, 375, 780, len(rows)-1):
            changed = routes.copy()
            changed[index] = changed[index][:-1] + ('S' if changed[index][-1] == 'P' else 'P')
            with self.assertRaises(ValueError):
                replay(rows, changed, events)
        for col, value in ((0, 0), (1, 10**13), (2, response(2))):
            changed = copy.deepcopy(rows)
            changed[1][col] = value
            with self.assertRaises(ValueError):
                replay(changed, routes, events)
        for changed in (events[:-1], events[1:], events[:9] + events[17:]):
            with self.assertRaises(ValueError):
                replay(rows, routes, changed)

    def test_policy(self):
        for i in range(3):
            data = bytes.fromhex(response(i))
            for offset in (0, 2, 3, 5, 7, 14, len(data)-1):
                bad = bytearray(data)
                bad[offset] ^= 2
                with self.assertRaises(ValueError):
                    W['validate'](i, bad)
