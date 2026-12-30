# SPDX-License-Identifier: BSD-3-Clause
import contextlib
import copy
import io
import json
import tempfile
import threading
import time
from unittest.mock import MagicMock, patch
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
                    for name in ('halt', 'boot', 'online', 'settled'):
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
        late_end = events[:-1] + [('end', rows[-1][1] + 2_000_000_001)]
        early_start = [('both', -2_000_000_001)] + events[1:]
        for edges in (late_end, early_start):
            with self.assertRaisesRegex(ValueError, 'bad event sequence'):
                replay(rows, routes, edges)
        early = events.copy()
        pos = next(i for i, event in enumerate(early) if event[0] == 'settledP')
        early[pos] = ('settledP', early[pos+1][1] - 1)
        for changed in (early, events[:pos] + events[pos+1:], events[:-1], events[1:], events[:9] + events[17:]):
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

    def test_rolling_order(self):
        timeline = []
        now = 0

        class Guest:
            def __init__(self, host):
                self.host = host

            def wait(self, event, timeout):
                self_delay = {'ONLINE': 75, 'RELINKED': 105, 'RECOVERED': 9}[event]
                if self_delay > timeout:
                    raise TimeoutError(event)
                sleep(self_delay)
                timeline.append((event, self.host))

            def send(self, token):
                timeline.append((token, self.host))

            def loss(self):
                pass

            def rejoin(self):
                pass

            def finish(self):
                sleep(18)

        def health(host):
            timeline.append(('probe', host))

        def sleep(seconds):
            nonlocal now
            now += seconds

        def observer(_port, _log, sampling):
            sampling.finish.wait(5)

        def launch(host, _cycle, _deadline, remaining):
            self.assertGreater(remaining(), 0)
            return contextlib.nullcontext(Guest(host))

        campaign = W['campaign']
        with (tempfile.TemporaryDirectory() as folder,
              patch.dict(campaign.__globals__, observe=observer),
              patch.object(W['time'], 'monotonic', side_effect=lambda: now),
              patch.object(W['time'], 'sleep', side_effect=sleep),
              contextlib.redirect_stdout(io.StringIO())):
            events = campaign(launch, 0, Path(folder), health)
            self.assertEqual(events[-1][0], 'end')
            self.assertGreater(now, 1650)
            self.assertLess(now, W['PAIR'])
            records = [json.loads(line) for line in (Path(folder) / 'clock').read_text().splitlines()]
            self.assertEqual([r['kind'] for r in records], ['startup', 'sampling', 'teardown', 'closed'])
            self.assertEqual(records[0]['deadline'], 360)
            self.assertEqual(records[0]['pair_end'], 3300)
            self.assertEqual(records[1]['deadline'], 150 + 2700)
            self.assertTrue(records[2]['joined'])
        self.assertEqual(''.join(h for k, h in timeline if k == 'probe'),
                         'PS' + ('SPPS' + 'SPP' + 'PSS') * 2 + 'SPPS')
        self.assertEqual([h for k, h in timeline if k == 'crash'], list('PSPSPS'))
        self.assertEqual([h for k, h in timeline if k == 'stop'], list('PSPSPS'))
        self.assertEqual(sum(kind == 'RELINKED' for kind, _ in timeline), 6)
        online = [i for i, (kind, _) in enumerate(timeline) if kind == 'ONLINE']
        for idx in online[2:]:
            host = timeline[idx][1]
            self.assertEqual(timeline[idx+1:idx+4], [('probe', host), ('RELINKED', host), ('probe', host)])

    def test_abort_joins_before_owners_and_keeps_inflight_miss(self):
        # Force an abort with a real observer thread blocked in its first recv.
        entered = threading.Event()
        transport = MagicMock()
        client = transport.return_value.__enter__.return_value
        client.send.side_effect = len
        order = []
        control = []

        def receive(_):
            entered.set()
            if not control[0].finish.wait(3):
                raise AssertionError('no abort')
            order.append('timeout')
            raise TimeoutError('in-flight miss')

        def observe(port, log, sampling):
            control.append(sampling)
            W['observe'](port, log, sampling)

        @contextlib.contextmanager
        def launch(host, cycle, deadline, remaining):
            try:
                yield MagicMock()
            finally:
                order.append(host)
                self.assertFalse(any(t.name == 'crosshost-client' for t in threading.enumerate()))

        def fail(_):
            self.assertTrue(entered.wait(3))
            raise TimeoutError('campaign deadline')

        client.recv.side_effect = receive
        campaign = W['campaign']
        with (tempfile.TemporaryDirectory() as folder,
              patch.dict(campaign.__globals__, observe=observe),
              patch.object(W['socket'], 'socket', transport),
              patch.object(W['time'], 'sleep', side_effect=fail),
              self.assertRaises(ExceptionGroup) as raised):
            try:
                campaign(launch, 0, Path(folder), lambda _: None)
            finally:
                record = json.loads((Path(folder) / 'clock').read_text().splitlines()[-1])
                self.assertEqual(record['kind'], 'abort')
                self.assertTrue(record['joined'])
                self.assertLessEqual(record['latched'], record['ns'])
        self.assertEqual([str(e) for e in raised.exception.exceptions],
                         ['campaign deadline', 'in-flight miss'])
        self.assertEqual(order, ['timeout', 'S', 'P'])
        client.send.assert_called_once()

    def test_abort_between_queries_and_normal_drain(self):
        for abort, expected in [(True, 1), (False, 3)]:
            sampling = W['Sampling'](time.monotonic() + 5)
            transport = MagicMock()
            client = transport.return_value.__enter__.return_value
            client.send.side_effect = len

            def receive(_):
                if not abort:
                    sampling.finish.set()
                else:
                    sampling.abort()
                return bytes.fromhex(response(client.send.call_count - 1))

            client.recv.side_effect = receive
            with tempfile.TemporaryDirectory() as folder, patch.object(W['socket'], 'socket', transport):
                output = Path(folder) / 'queries'
                W['observe'](0, output, sampling)
                self.assertEqual(len(output.read_text().splitlines()), expected)
                self.assertEqual(client.send.call_count, expected)

    def test_latch_after_pacing_and_client_limit(self):
        sampling = W['Sampling'](time.monotonic() + 5)
        client = MagicMock()
        sampling.abort()
        self.assertFalse(sampling.send(client, b'x'))
        with self.assertRaisesRegex(TimeoutError, 'client limit'):
            W['Sampling'](time.monotonic() - 1).send(client, b'x')
        client.send.assert_not_called()

    def test_startup_deadline_clips_wait_and_refuses_late_probe(self):
        now = 0
        guest = MagicMock()
        health = MagicMock()

        def launch(host, cycle, deadline, remaining):
            nonlocal now
            now = 355
            self.assertEqual(remaining(), 5)
            return contextlib.nullcontext(guest)

        with (tempfile.TemporaryDirectory() as folder,
              patch.object(W['time'], 'monotonic', side_effect=lambda: now),
              self.assertRaisesRegex(TimeoutError, 'campaign deadline')):
            W['campaign'](launch, 0, Path(folder), health)
        guest.wait.assert_called_once_with('ONLINE', 5)
        health.assert_not_called()

    def test_abort_after_rolling_return_joins_before_both_live_owners(self):
        now = 0
        stops = []
        probes = []
        joined = threading.Event()

        def sleep(seconds):
            nonlocal now
            now += seconds
            if len(probes) == 22:  # second settled S, before the last round
                now = W['SAMPLING'] + 1

        def observe(_port, _log, sampling):
            if not sampling.finish.wait(5):
                raise AssertionError('client did not receive abort')
            joined.set()

        @contextlib.contextmanager
        def launch(host, cycle, deadline, remaining):
            try:
                yield MagicMock()
            finally:
                stops.append((host, cycle, joined.is_set()))

        campaign = W['campaign']
        with (tempfile.TemporaryDirectory() as folder,
              patch.dict(campaign.__globals__, observe=observe),
              patch.object(W['time'], 'monotonic', side_effect=lambda: now),
              patch.object(W['time'], 'sleep', side_effect=sleep),
              contextlib.redirect_stdout(io.StringIO())):
            with self.assertRaisesRegex(TimeoutError, 'campaign deadline'):
                campaign(launch, 0, Path(folder), probes.append)
            events = (Path(folder) / 'events').read_text().splitlines()
            self.assertEqual(json.loads(events[-1])[0], 'settledS')
            self.assertEqual(len(events), 38)
        self.assertEqual(stops, [('P', 0, False), ('S', 0, False),
                                 ('P', 1, False), ('S', 1, False),
                                 ('S', 2, True), ('P', 2, True)])
