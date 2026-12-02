# SPDX-License-Identifier: BSD-3-Clause
"""No incomplete barrier or hidden error may qualify the held-query experiment."""
import base64
import copy
import hashlib
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('flight_report', Path(__file__).resolve().parents[1]/'flight-report.py')
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


def fixture():
    samples = []
    events = []
    for mode in REPORT.MODES:
        for round_number in range(1, 9):
            for stream in REPORT.STREAMS:
                sequence = len(samples)+1
                qname = f'q{sequence}.{stream}.flight.test.'
                ident = sequence*4+REPORT.CONTINUITY.STREAMS.index(stream)
                request = struct.pack('!6H', ident, 0x100, 1, 0, 0, 0)+REPORT.question(qname)
                wire = (struct.pack('!6H', ident, 0x8180, 1, 1, 0, 0)+REPORT.question(qname)
                        +b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02\x0a')
                samples.append({'mode': mode, 'stream': stream, 'sequence': sequence, 'name': qname,
                                'started': '2026-10-08T20:00:00Z', 'completed': '2026-10-08T20:00:03Z',
                                'released': '2026-10-08T20:00:02Z', 'duration_us': 3_000_000,
                                'request': base64.b64encode(request).decode(),
                                'upstream': [{'wire': base64.b64encode(request).decode(), 'received': '2026-10-08T20:00:01Z'}],
                                'wire': base64.b64encode(wire).decode(), 'answer': '192.0.2.10', 'error': ''})
                token = f'{mode}-{stream}-{round_number}'
                steps = ('PENDING', 'CONTROL_OK', 'RELOAD_OBSERVED', 'RECOVERED') if mode in ('reload', 'keep-cache') else ('PENDING', 'CONTROL_OK', 'RECOVERED')
                events.extend(f'{token}\t{event}' for event in steps)
    return samples, events


def trace(samples=None, events=None):
    original, event_lines = fixture()
    blocks = {'launch-limits': ['6144 6144'], 'resolver.log': ['info: start of service (unbound 1.26.1).']*34, 'update-observations.log': [],
              'cache-observations.log': [], 'flights.jsonl': [json.dumps(s) for s in (original if samples is None else samples)],
              'flight-events.tsv': event_lines if events is None else events, 'flight-probe.log': []}
    lines = ['RESEARCH\trc-subr-sha256\t'+'a'*64, 'RESEARCH\tinstalled-login-conf-sha256\t'+'b'*64,
             'RESEARCH\tresolver-pid\t123', 'RESEARCH\tkernel-maxfiles\t7030',
             'RESEARCH\tdaemon-login-class\tdns_lab_continuity', 'RESEARCH\toutgoing-range\t4096',
             'RESEARCH\tnsd-sha256\t'+'c'*64]
    for key, values in blocks.items():
        lines.extend(['BEGIN\t'+key, *values, 'END\t'+key])
    return '\n'.join(lines)


class FlightTests(unittest.TestCase):
    def test_complete_characterization_keeps_transport_and_mode_counts(self):
        result = REPORT.analyze(trace())
        self.assertTrue(result['continuity_passed'])
        self.assertEqual((result['trials'], result['errors']), (64, 0))
        for streams in result['modes'].values():
            for summary in streams.values():
                self.assertEqual(summary['trials'], 8)

    def test_eof_is_retained_and_cannot_become_a_continuity_pass(self):
        samples, _ = fixture()
        failed = samples[16]
        failed.update(wire=None, answer='', error='read-length: EOF',
                      completed='2026-10-08T20:00:01.5Z', duration_us=1_500_000)
        result = REPORT.analyze(trace(samples))
        self.assertFalse(result['continuity_passed'])
        self.assertEqual(result['errors'], 1)
        self.assertEqual(result['failure_samples'], [failed])
        self.assertEqual(result['modes']['reload']['tcp4']['errors'], 1)

    def test_release_order_preserves_nanoseconds_and_ties(self):
        samples, _ = fixture()
        for i, (stamp, duration) in enumerate([('01.999999999', 1_999_999),
                                               ('02', 2_000_000), ('02.000000001', 2_000_000)]):
            samples[16 + 2*i].update(completed=f'2026-10-08T20:00:{stamp}Z', duration_us=duration,
                                      wire=None, answer='', error='read-length: EOF')
        samples[16]['upstream'].append({**samples[16]['upstream'][0], 'received': samples[16]['released']})
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp)/'flight.log'
            log.write_text(trace(samples))
            args = [sys.executable, str(REPORT.__file__), str(log)]
            result = subprocess.run([*args, hashlib.sha256(log.read_bytes()).hexdigest()],
                                    capture_output=True, text=True, check=True)
            receipt = json.loads(result.stdout)
            self.assertTrue(receipt['characterization_complete'])
            self.assertFalse(receipt['continuity_passed'])
            group = receipt['modes']['reload']['tcp4']
            self.assertEqual([group[f'errors_{order}_release'] for order in ('before','at','after')], [1,1,1])
            self.assertEqual(group['min_completion_minus_release_ns'], -1)
            self.assertEqual(group['max_completion_minus_release_ns'], 1_000_000_000)
            self.assertEqual(group['upstream_requests'], 9)
            refused = subprocess.run([*args, '0'*64], capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertEqual(refused.stdout, '')

    def test_held_barriers_bind_wire_labels_and_ordered_observations(self):
        original, _ = fixture()
        first = original[0]['upstream'][0]
        wire = base64.b64decode(first['wire'])
        # The peer allows a new upstream transaction ID and DNS case variation.
        first['wire'] = base64.b64encode(b'\xff\xff'+wire[2:].replace(b'tcp4', b'TcP4')).decode()
        REPORT.analyze(trace(original))
        joined = wire.replace(b'\x02q1\x04tcp4', b'\x07q1.tcp4')
        self.assertNotEqual(joined, wire)
        for scenario in ('one label', 'reversed retries', 'early answer', 'EOF with body', 'non UTC stamp'):
            samples = copy.deepcopy(original)
            sample = samples[0]
            if scenario == 'one label':
                sample['upstream'][0]['wire'] = base64.b64encode(joined).decode()
            elif scenario == 'reversed retries':
                sample['upstream'][0]['received'] = '2026-10-08T20:00:01.000000001Z'
                sample['upstream'].append(first)
            elif scenario == 'early answer':
                sample.update(completed='2026-10-08T20:00:01.999999999Z', duration_us=1_999_999)
            elif scenario == 'EOF with body':
                sample.update(answer='', error='read-length: EOF')
            else:
                sample['started'] = '2026-10-08T20:00:00+00:00Z'
            with self.subTest(scenario=scenario), self.assertRaises(ValueError):
                REPORT.analyze(trace(samples))

    def test_missing_or_reordered_control_barriers_and_samples_fail(self):
        samples, events = fixture()
        for broken_samples, broken_events in ((samples[:-1], events), (samples+[samples[0]], events),
                                               (samples[::-1], events), (samples, events[:-1]),
                                               (samples, events[::-1])):
            with self.assertRaises(ValueError):
                REPORT.analyze(trace(broken_samples, broken_events))
        for broken in (trace().replace('info: start of service (unbound 1.26.1).', '', 1),
                       trace().replace('END\tresolver.log', 'info: start of service (unbound 1.26.1).\nEND\tresolver.log')):
            with self.assertRaises(ValueError):
                REPORT.analyze(broken)

    def test_wrong_pending_question_early_completion_and_forged_success_fail(self):
        original, _ = fixture()
        broken = []
        for field, value in (('sequence', True), ('duration_us', True), ('request', '!!'),
                             ('wire', None), ('answer', '192.0.2.99'), ('upstream', []),
                             ('name', 'other.flight.test.'), ('mode', 'unknown'),
                             ('released', '2026-10-08T20:00:04Z')):
            samples = copy.deepcopy(original);samples[0][field] = value;broken.append(samples)
        for field, value in (('wire', original[1]['request']), ('received', '2026-10-08T20:00:04Z')):
            samples = copy.deepcopy(original);samples[0]['upstream'][0][field] = value;broken.append(samples)
        for samples in broken:
            with self.assertRaises((ValueError, TypeError)):
                REPORT.analyze(trace(samples))
