# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic trace faults must never qualify native continuity."""
import base64
import copy
import importlib.util
import json
import struct
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('continuity_report', TOOLS / 'continuity-report.py')
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


def fixture():
    samples = []
    sequences = dict.fromkeys(REPORT.STREAMS, 0)
    for phase in REPORT.PHASES:
        for _ in range(8):
            for stream in REPORT.STREAMS:
                sequences[stream] += 1
                ident = sequences[stream]*4 + REPORT.STREAMS.index(stream)
                wire = (struct.pack('!6H', ident, 0x8580, 1, 1, 0, 0) + REPORT.QUESTION
                        + b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x0a')
                samples.append({'stream': stream, 'sequence': sequences[stream], 'phase': phase,
                                'started': '2026-10-08T20:00:00Z', 'duration_us': 1000,
                                'wire': base64.b64encode(wire).decode(),
                                'answer': '192.0.2.10', 'error': ''})
    return samples


def trace(samples=None, limits='6144 6144', log=''):
    blocks = {'launch-limits': [limits],
              'queries.jsonl': [json.dumps(s) for s in (fixture() if samples is None else samples)],
              'resources.tsv': [f'{phase}\t12\t18000' for phase in REPORT.PHASES],
              'events.tsv': [f'2026-10-08T20:00:00Z\t{phase}' for phase in REPORT.PHASES],
              'resolver.log': [log]}
    lines = ['RESEARCH\trc-subr-sha256\t' + 'a'*64,
             'RESEARCH\tinstalled-login-conf-sha256\t' + 'b'*64,
             'RESEARCH\tresolver-pid\t123', 'RESEARCH\toutgoing-range\t4096',
             'RESEARCH\tkernel-maxfiles\t7030',
             'RESEARCH\tdaemon-login-class\tdns_lab_continuity']
    for name, contents in blocks.items():
        lines.extend(['BEGIN\t'+name, *contents, 'END\t'+name])
    return '\n'.join(lines)


class ContinuityTests(unittest.TestCase):
    def test_complete_trace_reports_every_phase_transport_and_resource(self):
        report = REPORT.analyze(trace())
        self.assertEqual(report['queries'], 224)
        self.assertEqual(report['errors'], 0)
        self.assertEqual(report['sampled_max_fds'], 12)
        self.assertEqual(report['sampled_max_rss_kib'], 18000)
        for phase in REPORT.PHASES:
            for stream in REPORT.STREAMS:
                self.assertEqual(report['phases'][phase][stream]['queries'], 8)

    def test_failed_query_missing_sequence_transport_or_phase_cannot_pass(self):
        samples = fixture()
        broken = [[], samples[1:], samples+[samples[-1]],
                  [s for s in samples if s['stream'] != 'tcp6'],
                  [s for s in samples if s['phase'] != 'published-kill']]
        for field, value in (('error', 'timeout'), ('answer', '192.0.2.99'),
                             ('answer', '192.0.2.20'), ('wire', None),
                             ('wire', '!!'), ('duration_us', -1), ('duration_us', True),
                             ('sequence', True), ('phase', 'unknown')):
            changed = copy.deepcopy(samples)
            changed[0][field] = value
            broken.append(changed)
        for samples in broken:
            with self.subTest(samples=samples[:1]), self.assertRaises((ValueError, TypeError)):
                REPORT.analyze(trace(samples))

    def test_missing_duplicate_or_corrupt_native_receipts_fail(self):
        valid = trace()
        for text in (trace(limits='512 1024'), trace(log='cannot increase max open fds'),
                     valid.replace('END\tresolver.log', ''),
                     valid.replace('BEGIN\tqueries.jsonl', 'BEGIN\tlaunch-limits'),
                     valid.replace('outgoing-range\t4096', 'outgoing-range\t460'),
                     valid.replace('baseline\t12\t18000', 'baseline\t0\t18000'),
                     valid.replace('recovered\t12\t18000', ''),
                     valid+'\nRESEARCH\tresolver-pid\t123'):
            with self.subTest(text=text[-80:]), self.assertRaises(ValueError):
                REPORT.analyze(text)

    def test_response_data_cannot_be_replaced_by_a_claimed_address(self):
        for replacement in (bytes(12), base64.b64decode(fixture()[0]['wire']) + b'\x00'):
            samples = fixture()
            samples[0]['wire'] = base64.b64encode(replacement).decode()
            with self.assertRaises(ValueError):
                REPORT.analyze(trace(samples))
        samples = fixture()
        samples[-1]['answer'] = '192.0.2.20'
        with self.assertRaises(ValueError):
            REPORT.analyze(trace(samples))
