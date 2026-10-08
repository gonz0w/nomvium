# SPDX-License-Identifier: BSD-3-Clause
"""No incomplete barrier or hidden error may qualify the held-query experiment."""
import base64
import copy
import importlib.util
import json
import struct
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
