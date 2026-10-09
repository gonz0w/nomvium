# SPDX-License-Identifier: BSD-3-Clause
"""Diagnostics retain outages and reject mismatched or truncated packet evidence."""
import base64
import copy
import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('diagnostic', Path(__file__).resolve().parents[1]/'authority-diagnostic-report.py')
D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)


def capture(wire=None, link=108, endian='<', response=False, time_us=100, port=15454, seconds=1791500000):
    if wire is None:wire = struct.pack('!6H', 42, 0x100, 1, 0, 0, 0)+D.A.CONTINUITY.QUESTION
    udp = struct.pack('!4H', port if response else 42000, 42000 if response else port, 8+len(wire), 0)+wire
    ip = b'\x45\x00'+struct.pack('!H', 20+len(udp))+b'\x00\x00\x00\x00\x40\x11\x00\x00'+b'\x7f\x00\x00\x01'*2+udp
    frame = struct.pack('>I' if link in (12, 108) else endian+'I', 2)+ip
    magic = b'\xd4\xc3\xb2\xa1' if endian == '<' else b'\xa1\xb2\xc3\xd4'
    return magic+struct.pack(endian+'HHiIII', 2, 4, 0, 0, 4096, link)+struct.pack(endian+'4I', seconds, time_us, len(frame), len(frame))+frame


def samples(arm):
    queries = [];sequence = dict.fromkeys(D.A.STREAMS, 0)
    for phase in D.PHASES:
        for _ in range(8):
            for stream in D.A.STREAMS:
                sequence[stream] += 1;ident = sequence[stream]*8+D.A.STREAMS.index(stream)
                fault = arm == 'repaired' and phase == 'fault'
                flags = (0x8102 if stream.startswith('nsd-') else 0x8182) if fault else (0x8500 if stream.startswith('nsd-') else 0x8180)
                wire = struct.pack('!6H', ident, flags, 1, 0 if fault else 1, 0, 0)+D.A.CONTINUITY.QUESTION
                if not fault:wire += b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02\x0a'
                queries.append({'stream': stream, 'sequence': sequence[stream], 'phase': phase, 'started': '2026-10-08T23:00:00Z',
                                'duration_us': 1000, 'wire': base64.b64encode(wire).decode(), 'answer': '' if fault else '192.0.2.10',
                                'error': f'invalid DNS response flags: {flags:04x}' if fault else ''})
    return queries


def trace(arm='fresh', queries=None):
    expected = {f'zone.{i}':D.A.zone(i) for i in range(1, 15)}
    expected['bad.zone'] = D.A.zone(1).replace('router IN A 192.0.2.10', 'router IN A NOT_A_VALID_IP')
    corpus = [];observed = []
    for file, text in expected.items():corpus.extend(['FILE\t'+file, *text.splitlines()])
    for phase in D.PHASES:
        index = 1 if phase == 'baseline' else int(phase[-1]) if phase.startswith('history-') else 5 if phase == 'fault' else 6 if phase == 'repaired' else int(phase.split('-')[1])+6 if phase.startswith('update-') else 14
        fault = phase == 'fault' and arm == 'repaired';file = 'bad.zone' if fault else f'zone.{index}'
        observed.extend(['OBSERVATION\t'+phase, 'FILE\t'+hashlib.sha256(expected[file].encode()).hexdigest(), 'zone:\thome.arpa.', '\tstate: primary'])
        last = 20 if index in (2, 4) or index >= 7 and index % 2 else 10
        for port in (15454, 15353):
            for kind in ('SOA', 'A'):
                observed.extend([f'QUERY\t{port}\t{kind}', f';; ->>HEADER<<- opcode: QUERY, status: {"SERVFAIL" if fault else "NOERROR"}, id: 42',
                                 f';; flags: qr {("rd" if fault else "aa rd") if port == 15454 else "rd ra"}; QUERY: 1, ANSWER: {0 if fault else 1}, AUTHORITY: 0, ADDITIONAL: 1'])
                if not fault:observed.append(f'home.arpa. 120 IN SOA ns.home.arpa. hostmaster.home.arpa. {2026100800+index} 60 60 86400 120' if kind == 'SOA' else f'router.home.arpa. 0 IN A 192.0.2.{last}')
    blocks = dict.fromkeys(D.BLOCKS, [])
    blocks.update({'launch-limits':['6144 6144'], 'queries.jsonl':[json.dumps(q) for q in (samples(arm) if queries is None else queries)],
                   'events.tsv':[f'2026-10-08T23:00:00Z\t{p}' for p in D.PHASES], 'resources.tsv':[f'{p}\t12\t11000' for p in D.PHASES],
                   'resolver.log':['info: start of service (unbound 1.26.1).'], 'authority-fixtures.log':corpus, 'diagnostic-observations.log':observed,
                   'authority-profile.tsv':['nsd-fd-soft\t128', 'nsd-fd-hard\t1024', 'nsd-control-sha256\t'+'a'*64, 'nsd-checkzone-sha256\t'+'b'*64, 'unbound-config-sha256\t'+'c'*64, 'nsd-master-pid\t456'],
                   'diagnostic-profile.tsv':[f'arm\tdiagnostic-{arm}', 'verbosity\t3', 'log-servfail\tyes', 'outbound-msg-retry\t1', 'infra-cache-min-rtt\t50', 'infra-cache-max-rtt\t500', 'val-max-restart\t1'],
                   'diagnostic-cache.log':[line for phase in ('fault', 'repaired', 'after-updates', 'flush-zone', 'flush-infra') for line in ('CACHE\t'+phase, 'CONTROL\tdump_cache', 'CONTROL\tdump_infra', 'CONTROL\tstats_noreset')],
                   'diagnostic.pcap.b64':[base64.b64encode(capture()).decode()], 'diagnostic-capture.log':['0 packets dropped by kernel']})
    lines = ['NSD version 4.15.2', 'RESEARCH\trc-subr-sha256\t'+'a'*64, 'RESEARCH\tinstalled-login-conf-sha256\t'+'b'*64,
             'RESEARCH\tnsd-sha256\t'+'c'*64, 'RESEARCH\tresolver-pid\t123', 'RESEARCH\toutgoing-range\t4096',
             'RESEARCH\tkernel-maxfiles\t7030', 'RESEARCH\tdaemon-login-class\tdns_lab_continuity']
    for key, values in blocks.items():lines.extend(['BEGIN\t'+key, *values, 'END\t'+key])
    return '\n'.join(lines)


class DiagnosticTests(unittest.TestCase):
    def test_capture_pairs_distinguish_timing_and_missing_answers(self):
        request = D.packets(capture(link=12))[0]
        reply_wire = struct.pack('!6H', 42, 0x8500, 1, 1, 0, 0)+D.A.CONTINUITY.QUESTION
        reply = D.packets(capture(reply_wire, link=12, response=True, time_us=500))[0]
        self.assertEqual(D.packet_pairs([request, reply]), {'matched_pairs': 1, 'pending_requests': 0, 'unmatched_replies': 0, 'max_exchange_us': 400})
        self.assertEqual(D.packet_pairs([request])['pending_requests'], 1)
        self.assertEqual(D.packet_pairs([reply])['unmatched_replies'], 1)
        early = copy.deepcopy(reply);early['time_us'] = request['time_us']-1
        with self.assertRaises(ValueError):D.packet_pairs([request, early])
    def test_packets_are_bounded_and_loopback_only(self):
        for endian in ('<', '>'):
            for link in (0, 12, 108):
                p = D.packets(capture(link=link, endian=endian));self.assertEqual(p[0]['name'], 'router.home.arpa.');self.assertFalse(p[0]['response'])
        valid = capture()
        faults = [b'', valid[:23], valid[:-1], valid+b'!', valid.replace(b'\x7f\x00\x00\x01', b'\xc0\x00\x02\x01', 1),
                  capture(wire=struct.pack('!6H',42,0x100,1,0,0,0)+b'\xc0\x0c\x00\x01\x00\x01')]
        changed = bytearray(valid);changed[32:36] = struct.pack('<I', 4097);faults.append(changed)
        changed = bytearray(valid);changed[20:24] = struct.pack('<I', 1);faults.append(changed)
        for data in faults:
            with self.assertRaises(ValueError):D.packets(data)

    def test_completed_pair_keeps_injected_outage_separate(self):
        fresh = D.analyze(trace(), 'fresh');repaired = D.analyze(trace('repaired'), 'repaired')
        self.assertTrue(fresh['continuity_passed']);self.assertEqual(repaired['errors'], 64)
        self.assertFalse(repaired['continuity_passed']);self.assertTrue(repaired['validated_update_continuity_passed'])

    def test_subsequent_failure_is_retained_and_prevents_validated_continuity(self):
        q = samples('repaired');q[-400].update(wire=None, error='read-length: EOF', answer='')
        result = D.analyze(trace('repaired', q), 'repaired')
        self.assertFalse(result['validated_update_continuity_passed']);self.assertEqual(result['unexpected_errors'], 1);self.assertIn(q[-400], result['failure_samples'])

    def test_missing_capture_profile_state_or_coverage_is_rejected(self):
        valid = trace()
        for broken in (valid.replace('0 packets dropped by kernel', '1 packets dropped by kernel'), valid.replace('outbound-msg-retry\t1', 'outbound-msg-retry\t5'),
                       valid.replace('zone:\thome.arpa.', 'zone:\tother.test.', 1), valid.replace('2026100801 60 60 86400 120', '2026100802 60 60 86400 120', 1),
                       valid.replace('flags: qr aa rd;', 'flags: qr rd ra;', 1),
                       valid.replace('OBSERVATION\tbaseline', 'OBSERVATION\tupdate-1', 1)):
            with self.assertRaises(ValueError):D.analyze(broken, 'fresh')
        for queries in ([], samples('fresh')[1:], [q for q in samples('fresh') if q['stream'] != 'resolver-tcp6']):
            with self.assertRaises(ValueError):D.analyze(trace(queries=queries), 'fresh')
        q = samples('fresh');q[0]['answer'] = 0
        with self.assertRaises(ValueError):D.analyze(trace(queries=q), 'fresh')
