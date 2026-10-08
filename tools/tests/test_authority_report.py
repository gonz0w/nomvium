# SPDX-License-Identifier: BSD-3-Clause
"""Private authority publication must retain actual DNS, cache and drift evidence."""
import base64
import copy
import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('authority_report', Path(__file__).resolve().parents[1]/'authority-report.py')
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


def samples():
    result = []
    sequences = dict.fromkeys(REPORT.STREAMS, 0)
    for phase in REPORT.PHASES:
        for _ in range(8):
            for stream in REPORT.STREAMS:
                sequences[stream] += 1
                ident = sequences[stream]*8+REPORT.STREAMS.index(stream)
                flags = 0x8500 if stream.startswith('nsd-') else 0x8180
                wire = (struct.pack('!6H', ident, flags, 1, 1, 0, 0)+REPORT.CONTINUITY.QUESTION
                        +b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02\x0a')
                error = '';answer = '192.0.2.10'
                if phase == 'native-invalid':
                    flags = 0x8102 if stream.startswith('nsd-') else 0x8182
                    wire = struct.pack('!6H', ident, flags, 1, 0, 0, 0)+REPORT.CONTINUITY.QUESTION
                    error = f'invalid DNS response flags: {flags:04x}';answer = ''
                result.append({'stream': stream, 'sequence': sequences[stream], 'phase': phase,
                               'started': '2026-10-08T22:00:00Z', 'duration_us': 1000,
                               'wire': base64.b64encode(wire).decode(), 'answer': answer, 'error': error})
    return result


def trace(queries=None):
    fixtures = {f'zone.{i}': REPORT.zone(i) for i in range(1, 15)}
    fixtures['bad.zone'] = REPORT.zone(1).replace('router IN A 192.0.2.10', 'router IN A NOT_A_VALID_IP')
    corpus = [];observations = [];cache = [];serials = []
    for name, text in fixtures.items():corpus.extend(['FILE\t'+name, *text.splitlines()])
    for phase, (file_index, serial_index, last) in zip(REPORT.PHASES, REPORT.OBSERVED):
        file = 'bad.zone' if file_index == 'bad' else f'zone.{file_index}'
        serial = None if serial_index is None else 2026100800+serial_index
        answer = 'SERVFAIL' if serial is None else f'192.0.2.{last}'
        observations.append('\t'.join([phase, file, hashlib.sha256(fixtures[file].encode()).hexdigest(),
                                      'unloaded' if serial is None else str(serial), answer, answer, '1']))
        serials.extend(['SERIAL\t'+phase, *serial_output(serial)])
    for label, (status, count, last, name) in REPORT.CACHE.items():
        cache.extend(['CACHE\t'+label, f';; ->>HEADER<<- opcode: QUERY, status: {status}, id: 42',
                      f';; flags: qr rd ra; QUERY: 1, ANSWER: {count}, AUTHORITY: 1, ADDITIONAL: 0'])
        cache.append(f'{name}.home.arpa. 120 IN A 192.0.2.{last}' if count else 'home.arpa. 120 IN SOA ns.home.arpa. hostmaster.home.arpa. 2026100801 60 60 86400 120')
    types = []
    for address in ('@127.0.0.1', '@::1'):
        for port in (15454, 15353):types.extend([f'TYPES\t{address}\t{port}', '2001:db8::20', 'router.home.arpa.'])
    blocks = {'launch-limits': ['6144 6144'], 'queries.jsonl': [json.dumps(q) for q in (samples() if queries is None else queries)],
              'resources.tsv': [f'{phase}\t12\t18000' for phase in REPORT.PHASES],
              'events.tsv': [f'2026-10-08T22:00:00Z\t{phase}' for phase in REPORT.PHASES],
              'resolver.log': ['info: start of service (unbound 1.26.1).'],
              'update-observations.log': [], 'cache-observations.log': [],
              'authority-observations.tsv': observations, 'authority-cache.log': cache,
              'authority-fixtures.log': corpus, 'authority-probe.log': [], 'authority-types.log': types,
              'authority-serial.log': serials, 'zone-status': serial_output(2026100814)[:2],
              'soa-observed': serial_output(2026100814)[2:],
              'nsd/nsd.log': ['error: bad IPv4 address NOT_A_VALID_IP'],
              'authority-profile.tsv': ['nsd-fd-soft\t128', 'nsd-fd-hard\t1024', 'nsd-control-sha256\t'+'a'*64,
                                        'nsd-checkzone-sha256\t'+'b'*64, 'unbound-config-sha256\t'+'c'*64,
                                        'nsd-master-pid\t123']}
    lines = ['NSD version 4.15.2', 'RESEARCH\trc-subr-sha256\t'+'a'*64,
             'RESEARCH\tinstalled-login-conf-sha256\t'+'b'*64, 'RESEARCH\tnsd-sha256\t'+'c'*64,
             'RESEARCH\tresolver-pid\t456', 'RESEARCH\tkernel-maxfiles\t7030',
             'RESEARCH\tdaemon-login-class\tdns_lab_continuity', 'RESEARCH\toutgoing-range\t4096']
    for key, values in blocks.items():lines.extend(['BEGIN\t'+key, *values, 'END\t'+key])
    return '\n'.join(lines)


def serial_output(serial):
    if serial is None:
        return ['zone:\thome.arpa.', '\tstate: primary',
                ';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 42',
                ';; flags: qr rd; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1']
    return ['zone:\thome.arpa.', '\tstate: primary',
            ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42',
            ';; flags: qr aa rd; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1',
            f'home.arpa. 120 IN SOA ns.home.arpa. hostmaster.home.arpa. {serial} 60 60 86400 120']


class AuthorityTests(unittest.TestCase):
    def test_primary_generation_comes_from_authoritative_soa(self):
        REPORT.serial_observation(serial_output(2026100801), 2026100801)
        for lines in (serial_output(2026100802),
                      [line.replace('qr aa rd', 'qr rd ra') for line in serial_output(2026100801)],
                      serial_output(2026100801)+[serial_output(2026100801)[-1]],
                      serial_output(2026100801)[:2],
                      [line.replace('primary', 'ok') for line in serial_output(2026100801)]):
            with self.assertRaises(ValueError):REPORT.serial_observation(lines, 2026100801)

    def test_missing_or_forged_raw_served_generation_fails(self):
        valid = trace()
        for broken in (valid.replace('SERIAL\tbaseline', 'SERIAL\treload', 1),
                       valid.replace(';; flags: qr aa rd;', ';; flags: qr rd ra;', 1),
                       valid.replace('2026100801 60 60 86400 120\nSERIAL', '2026100802 60 60 86400 120\nSERIAL', 1)):
            with self.assertRaises(ValueError):REPORT.analyze(broken)

    def test_complete_trace_requires_both_paths_and_all_four_transports(self):
        result = REPORT.analyze(trace())
        self.assertTrue(result['characterization_complete'])
        self.assertFalse(result['continuity_passed'])
        self.assertTrue(result['validated_publication_continuity_passed'])
        self.assertEqual(result['injected_invalid_zone_errors'], 64)
        self.assertEqual(result['queries'], len(REPORT.PHASES)*8*8)
        self.assertEqual(result['resolver_reload_count'], 0)

    def test_query_failure_is_retained_and_fails_continuity(self):
        q = samples();q[400].update(error='EOF', answer='', wire=None)
        result = REPORT.analyze(trace(q))
        self.assertFalse(result['continuity_passed'])
        self.assertFalse(result['validated_publication_continuity_passed'])
        self.assertIn(q[400], result['failure_samples'])
        self.assertEqual(result['errors'], 65)

    def test_injected_outage_requires_servfail_and_keeps_all_failures(self):
        original = samples()
        for key, value in (('wire', None), ('error', 'EOF'), ('error', '')):
            q = copy.deepcopy(original)
            next(s for s in q if s['phase'] == 'native-invalid')[key] = value
            with self.assertRaises(ValueError):REPORT.analyze(trace(q))

    def test_file_serial_cache_or_native_rejection_claims_need_raw_evidence(self):
        valid = trace()
        for broken in (valid.replace('zone.2\t', 'zone.1\t', 1),
                       valid.replace('2026100801\t192.0.2.10', '2026100802\t192.0.2.10', 1),
                       valid.replace('NOT_A_VALID_IP', '192.0.2.10', 1),
                       valid.replace('status: NXDOMAIN', 'status: NOERROR', 1),
                       valid.replace('ANSWER: 0,', 'ANSWER: 1,', 1),
                       valid.replace('cache.home.arpa. 120 IN A 192.0.2.10', 'cache.home.arpa. 120 IN A 192.0.2.99', 1),
                       valid.replace('2001:db8::20', '2001:db8::99', 1),
                       valid.replace('error: bad IPv4 address NOT_A_VALID_IP', ''),
                       valid.replace('END\tresolver.log', 'info: start of service (unbound 1.26.1).\nEND\tresolver.log')):
            with self.subTest(broken=broken[-100:]), self.assertRaises(ValueError):REPORT.analyze(broken)

    def test_missing_coverage_sequence_wire_or_provenance_fails(self):
        original = samples()
        faults = [[], original[1:], original+[original[-1]], [q for q in original if q['stream'] != 'resolver-tcp6']]
        for field, value in (('sequence', True), ('wire', '!!'), ('duration_us', True),
                             ('phase', 'unknown'), ('answer', '192.0.2.99')):
            q = copy.deepcopy(original);q[0][field] = value;faults.append(q)
        q = copy.deepcopy(original)
        wire = bytearray(base64.b64decode(q[0]['wire']));wire[2] &= ~4
        q[0]['wire'] = base64.b64encode(wire).decode();faults.append(q)
        for q in faults:
            with self.assertRaises((ValueError, TypeError)):REPORT.analyze(trace(q))
