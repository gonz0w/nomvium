# SPDX-License-Identifier: BSD-3-Clause
"""Synthetic trace faults must never qualify native continuity."""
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
                address = '192.0.2.20' if phase in ('reload', 'acklost-kill') else '192.0.2.10'
                wire = wire[:-1] + bytes([int(address.rsplit('.', 1)[1])])
                samples.append({'stream': stream, 'sequence': sequences[stream], 'phase': phase,
                                'started': '2026-10-08T20:00:00Z', 'duration_us': 1000,
                                'wire': base64.b64encode(wire).decode(),
                                'answer': address, 'error': ''})
    return samples


def trace(samples=None, limits='6144 6144', log=''):
    runtime = []
    values = (('A 192.0.2.10',), ('A 192.0.2.10', 'A 192.0.2.20', 'AAAA 2001:db8::20'),
              ('A 192.0.2.20', 'AAAA 2001:db8::20'), (), ('A 192.0.2.20',), (), ('A 192.0.2.20',))
    for phase, records in zip(REPORT.RUNTIME_PHASES, values):
        runtime.extend(['OBSERVATION\t'+phase, 'router.home.arpa. 60 IN A 192.0.2.10'])
        runtime.extend('runtime.home.arpa. 60 IN '+rr for rr in records)
    cache = []
    for label, status in REPORT.CACHE_EXPECTATIONS.items():
        negative = 'nodata' in label or status != 'NOERROR'
        cache.extend(['CACHE\t'+label, ';; ->>HEADER<<- opcode: QUERY, status: '+status+', id: 42',
                      ';; flags: qr rd ra'+(' ad' if status != 'SERVFAIL' else '')+'; QUERY: 1, ANSWER: '+('0' if negative else '2')+', AUTHORITY: 0, ADDITIONAL: 0'])
        if not negative:
            cache.append('cache.secure.test. 120 IN A 192.0.2.34')
    blocks = {'launch-limits': [limits],
              'queries.jsonl': [json.dumps(s) for s in (fixture() if samples is None else samples)],
              'resources.tsv': [f'{phase}\t12\t18000' for phase in REPORT.PHASES],
              'events.tsv': [f'2026-10-08T20:00:00Z\t{phase}' for phase in REPORT.PHASES],
              'resolver.log': [log], 'update-observations.log': runtime, 'cache-observations.log': cache}
    lines = ['RESEARCH\trc-subr-sha256\t' + 'a'*64,
             'RESEARCH\tinstalled-login-conf-sha256\t' + 'b'*64,
             'RESEARCH\tresolver-pid\t123', 'RESEARCH\toutgoing-range\t4096',
             'RESEARCH\tkernel-maxfiles\t7030',
             'RESEARCH\tdaemon-login-class\tdns_lab_continuity',
             'RESEARCH\tnsd-sha256\t' + 'c'*64]
    for name, contents in blocks.items():
        lines.extend(['BEGIN\t'+name, *contents, 'END\t'+name])
    return '\n'.join(lines)


class ContinuityTests(unittest.TestCase):
    def test_cache_and_runtime_semantics_require_actual_observations(self):
        valid = trace()
        for broken in (valid.replace('OBSERVATION\tkeep-cache', 'OBSERVATION\truntime-add'),
                       valid.replace('runtime.home.arpa. 60 IN A 192.0.2.20', 'runtime.home.arpa. 60 IN A 192.0.2.99'),
                       valid.replace('retained-positive', 'unknown-cache'),
                       valid.replace('qr rd ra ad', 'qr rd ra', 1),
                       valid.replace('status: SERVFAIL', 'status: NOERROR'),
                       valid.replace('cache.secure.test. 120 IN A 192.0.2.34', 'cache.secure.test. 120 IN A 192.0.2.99'),
                       valid.replace('ANSWER: 0,', 'ANSWER: 1,', 1)):
            with self.assertRaises(ValueError):
                REPORT.analyze(broken)

    def test_denial_replay_uses_each_phases_authority_section_and_fixture(self):
        zone = []
        pairs = {}
        for owner, kind, data in (
            ('secure.test.', 'SOA', 'ns.secure.test. hostmaster.secure.test. 2026100801 60 60 86400 60'),
            ('secure.test.', 'NSEC', 'bogus.secure.test. NS SOA RRSIG NSEC DNSKEY'),
            ('ok.secure.test.', 'NSEC', 'unsigned.secure.test. A RRSIG NSEC'),
        ):
            token = base64.b64encode(hashlib.sha512(data.encode()).digest()).decode()
            sig = f'{kind} 15 {owner.count(".")} 120 20261009204327 20261006204327 12345 secure.test. '
            prefix = owner+' 120 IN '
            zone.extend([prefix+kind+' '+data, prefix+'RRSIG '+sig+token])
            # The SOA TTL is capped by MINIMUM and the RRSIG text can wrap within the line.
            prefix = owner+(' 53' if kind == 'SOA' else ' 113')+' IN '
            pairs[owner, kind] = [prefix+kind+' '+data, prefix+'RRSIG '+sig+token[:48]+' '+token[48:]]
        text = trace()
        old = REPORT.blocks(text)['cache-observations.log']
        cache = REPORT.observations(old, 'CACHE', REPORT.CACHE_EXPECTATIONS)
        new = []
        for label in (*[key for key in cache if key not in REPORT.DENIAL_CASES], *REPORT.DENIAL_CASES):
            new.append('CACHE\t'+label)
            if label not in REPORT.DENIAL_CASES:
                new.extend(cache[label])
                continue
            nodata = label.endswith('-nodata')
            q = 'ok.secure.test AAAA' if nodata else 'absent.secure.test A'
            peer = '@::1' if label.startswith('retained') else '@127.0.0.1'
            if label == 'retained-nodata':
                peer += ' +tcp'
            status = 'NOERROR' if nodata else 'NXDOMAIN'
            new.extend([f'; <<>> dig 9.10.8-P1 <<>> {peer} -p 15353 {q} +dnssec +tries=1 +time=10 +noall +comments +answer +authority',
                        '; (1 server found)', ';; global options: +cmd', ';; Got answer:',
                        f';; ->>HEADER<<- opcode: QUERY, status: {status}, id: 42',
                        ';; flags: qr rd ra ad; QUERY: 1, ANSWER: 0, AUTHORITY: 4, ADDITIONAL: 1',
                        ';; OPT PSEUDOSECTION:', '; EDNS: version: 0, flags: do; udp: 1232',
                        ';; AUTHORITY SECTION:', *pairs['secure.test.', 'SOA'],
                        *pairs['ok.secure.test.' if nodata else 'secure.test.', 'NSEC']])
        text = text.replace('\n'.join(old), '\n'.join(new))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'secure.zone'
            path.write_text('\n'.join(zone)+'\n')
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            result = REPORT.analyze(text, denial_fixture=(path, digest))
            self.assertEqual(result['updates']['cache_denials']['matched_denials'], list(REPORT.DENIAL_CASES))
            log = Path(tmp)/'continuity.log'
            def replay(body, zone_hash=digest, log_hash=None):
                log.write_text(body)
                return subprocess.run([sys.executable, str(TOOLS/'continuity-report.py'), str(log),
                                       log_hash or hashlib.sha256(log.read_bytes()).hexdigest(), str(path), zone_hash],
                                      capture_output=True, text=True, timeout=5)
            # A separate recorder failure must remain visible to the full analyzer.
            broken = text.replace('"error": ""', '"error": "EOF"', 1)
            with self.assertRaises(ValueError):
                REPORT.analyze(broken, denial_fixture=(path, digest))
            out = replay(broken)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(json.loads(out.stdout)['kind'], 'cache_denial_replay')
            for result in (replay(text, zone_hash='0'*64), replay(text, log_hash='0'*64)):
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
            for old, new in (
                ('bogus.secure.test. NS SOA', 'aaa.secure.test. NS SOA'),
                ('unsigned.secure.test. A RRSIG NSEC', 'unsigned.secure.test. A AAAA RRSIG NSEC'),
                ('86400 60', '86400 61'), (' 53 IN SOA ', ' 61 IN SOA '),
                (pairs['secure.test.', 'NSEC'][1], pairs['ok.secure.test.', 'NSEC'][1]),
                (pairs['secure.test.', 'SOA'][1], pairs['secure.test.', 'SOA'][0]),
                ('15353 absent.secure.test A', '15353 ok.secure.test A'),
                (';; AUTHORITY SECTION:', ';; ANSWER SECTION:'), ('AUTHORITY: 4', 'AUTHORITY: 3'),
                ('flags: qr rd ra ad; QUERY: 1, ANSWER: 0, AUTHORITY: 4', 'flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 4'),
                ('CACHE\tprime-negative', 'CACHE\trecovered-negative'),
            ):
                changed = text.replace(old, new, 1)
                self.assertNotEqual(changed, text)
                with self.subTest(old=old), self.assertRaises(ValueError):
                    REPORT.cache_denial_evidence(REPORT.blocks(changed), path, digest)

    def test_complete_trace_reports_every_phase_transport_and_resource(self):
        report = REPORT.analyze(trace())
        self.assertEqual(report['queries'], len(REPORT.PHASES)*len(REPORT.STREAMS)*8)
        self.assertEqual(report['errors'], 0)
        self.assertEqual(report['sampled_max_fds'], 12)
        self.assertEqual(report['sampled_max_rss_kib'], 18000)
        for phase in REPORT.PHASES:
            for stream in REPORT.STREAMS:
                self.assertEqual(report['phases'][phase][stream]['queries'], 8)

    def test_publication_uses_completed_in_phase_answers_on_each_stream(self):
        def set_answer(sample, address):
            raw = base64.b64decode(sample['wire'])
            sample['wire'] = base64.b64encode(raw[:-1] + bytes([int(address.rsplit('.', 1)[1])])).decode()
            sample['answer'] = address

        samples = fixture()
        udp = [s for s in samples if s['phase'] == 'reload' and s['stream'] == 'udp4']
        # A phase tag is read before a query starts. A next-phase answer on
        # the last query can neither prove a transition nor contradict one.
        set_answer(udp[-1], '192.0.2.10')
        report = REPORT.analyze(trace(samples))
        self.assertEqual(report['publication_phases']['reload']['udp4']['answer_counts']['192.0.2.20'], 7)
        for s in udp[:-1]:
            set_answer(s, '192.0.2.10')
        set_answer(udp[-1], '192.0.2.20')
        with self.assertRaisesRegex(ValueError, 'served publication state'):
            REPORT.analyze(trace(samples))
        for phase, address in [('published-kill','192.0.2.20'), ('rollback','192.0.2.20'),
                               ('acklost-kill','192.0.2.10'), ('recovered','192.0.2.20')]:
            samples = fixture()
            stream = [s for s in samples if s['phase'] == phase and s['stream'] == 'tcp6']
            set_answer(stream[3], address)
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, 'served publication state'):
                REPORT.analyze(trace(samples))

    def test_publication_cli_reports_verified_states_and_retains_query_errors(self):
        samples = fixture()
        bad = next(s for s in samples if s['phase'] == 'reload' and s['stream'] == 'tcp6')
        bad.update(error='EOF', wire=None, answer='')
        text = trace(samples)
        with self.assertRaisesRegex(ValueError, 'failed or invalid continuous query'):
            REPORT.analyze(text)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'continuity.log'
            path.write_text(text)
            cmd = [sys.executable, str(REPORT.__file__), '--publication', str(path)]
            check = subprocess.run([*cmd, hashlib.sha256(path.read_bytes()).hexdigest()],
                                   capture_output=True, text=True, check=True)
            result = json.loads(check.stdout)
            self.assertEqual(result['kind'], 'publication_query_replay')
            self.assertEqual(result['queries'], len(samples))
            self.assertEqual(result['verified_replies'], len(samples)-1)
            self.assertTrue(result['publication_states_observed'])
            self.assertEqual(result['failed_queries'], [{key: bad[key] for key in
                ('stream', 'sequence', 'phase', 'started', 'duration_us', 'error')}])
            corrupt = subprocess.run([*cmd, '0'*64], capture_output=True, text=True)
            self.assertNotEqual(corrupt.returncode, 0)
            self.assertEqual(corrupt.stdout, '')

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
