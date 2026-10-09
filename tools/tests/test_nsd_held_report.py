# SPDX-License-Identifier: BSD-3-Clause
import base64
import copy
import importlib.util
import json
import struct
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('nsd_held_report', Path(__file__).resolve().parents[1]/'nsd-held-report.py')
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)


def request(ident):
    return struct.pack('!6H', ident, 0x100, 1, 0, 0, 0)+R.C.QUESTION


def response(ident, last):
    return (struct.pack('!6H', ident, 0x8500, 1, 1, 0, 0)+R.C.QUESTION
            +b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02'+bytes([last]))


def encoded(value):
    return base64.b64encode(value).decode()


def raw_answer(last, flags):
    return [f';; status: NOERROR,', f';; flags: {flags}; ANSWER: 1,', f'router.home.arpa. 0 IN A 192.0.2.{last}']


def fixture():
    blocks = {name: [] for name in R.BLOCKS}
    blocks['launch-limits'] = ['6144 6144']
    blocks['resolver.log'] = ['info: start of service (unbound 1.26.1).']
    blocks['nsd-held-nsd.conf'] = ['server:', '    tcp-timeout: 15']
    blocks['nsd-held-unbound.conf'] = ['server:', '    interface: 127.0.0.1@15353']
    nh, uh = (R.digest('\n'.join(blocks['nsd-held-'+name+'.conf'])+'\n') for name in ('nsd', 'unbound'))
    profile = ['nsd-version\tNSD version 4.15.2', 'tcp-timeout\t15', 'nsd-pid\t124', 'nsd-config\t'+nh, 'resolver-config\t'+uh]
    blocks['nsd-held-profile.tsv'] = profile
    blocks['nsd-held-corpus.log'] = ['FILE\t2026100801', *R.zone(2026100801, 10).splitlines()]
    samples = []
    for p in R.plan():
        seq, token = p['sequence'], p['token']
        blocks['nsd-held-corpus.log'].extend(['FILE\t'+str(p['candidate'][0]), *R.zone(*p['candidate']).splitlines()])
        sample = {'sequence': seq, 'mode': p['mode'], 'stream': p['stream'],
                  'started': '2026-10-09T03:00:00Z', 'warm_completed': '2026-10-09T03:00:00.1Z',
                  'partial_sent': '2026-10-09T03:00:00.2Z', 'released': '2026-10-09T03:00:03.1Z',
                  'completed': '2026-10-09T03:00:04.1Z', 'local': '127.0.0.1:50000' if p['stream'] == 'tcp4' else '[::1]:50000',
                  'remote': '127.0.0.1:15454' if p['stream'] == 'tcp4' else '[::1]:15454',
                  'prefix': encoded(struct.pack('!H', len(request(seq*3+1)))+request(seq*3+1)[:16]),
                  'warm_request': encoded(request(seq*3)), 'warm_wire': encoded(response(seq*3, p['old'][1])),
                  'warm_answer': f"192.0.2.{p['old'][1]}", 'request': encoded(request(seq*3+1)),
                  'wire': encoded(response(seq*3+1, p['old'][1])), 'answer': f"192.0.2.{p['old'][1]}", 'error': '',
                  'fresh_request': encoded(request(seq*3+2)), 'fresh_wire': encoded(response(seq*3+2, p['recovery'][1])),
                  'fresh_answer': f"192.0.2.{p['recovery'][1]}", 'fresh_error': ''}
        samples.append(sample)
        for event, second in zip(('PENDING', 'CONTROL_OBSERVED', 'RECOVERY_OBSERVED', 'RELEASE', 'DONE'), (0, 1, 2, 3, 4)):
            blocks['nsd-held-events.tsv'].append(f'{token}\t{event}\t2026-10-09T03:00:0{second}Z')
        for stage in ('control', 'recovery'):
            disk = p['control_disk'] if stage == 'control' else p['recovery']
            served = p['control_served'] if stage == 'control' else p['recovery']
            blocks['nsd-held-observations.tsv'].append('\t'.join([token, stage, str(disk[0]), f'192.0.2.{disk[1]}', R.digest(R.zone(*disk)),
                str(served[0]), f'192.0.2.{served[1]}', '124', '123', nh, uh, '1']))
            blocks['nsd-held-direct.log'].extend(['OBSERVATION\t'+token+'-'+stage, 'zone: home.arpa.', '  state: primary',
                ';; status: NOERROR,', ';; flags: qr aa rd; ANSWER: 1,',
                f'home.arpa. 120 IN SOA ns.home.arpa. hostmaster.home.arpa. {served[0]} 60 60 86400 120',
                'DIRECT', *raw_answer(served[1], 'qr aa rd'), 'RESOLVER', *raw_answer(served[1], 'qr rd ra')])
        if p['mode'].endswith('-kill'):
            profile.append(f'{token}\tKILLED\t{200+seq}\t137')
        elif p['mode'] == 'rejected':
            profile.append(token+'\tREJECTED')
    blocks['nsd-held.jsonl'] = [json.dumps(s) for s in samples]
    return blocks, samples


def trace(blocks):
    lines = ['RESEARCH\trc-subr-sha256\t'+'a'*64, 'RESEARCH\tinstalled-login-conf-sha256\t'+'b'*64,
             'RESEARCH\tresolver-pid\t123', 'RESEARCH\tkernel-maxfiles\t7030', 'RESEARCH\tdaemon-login-class\tdns_lab_continuity',
             'RESEARCH\toutgoing-range\t4096', 'RESEARCH\tnsd-sha256\t'+'c'*64]
    for name, values in blocks.items():
        lines.extend(['BEGIN\t'+name, *values, 'END\t'+name])
    return '\n'.join(lines)


class NSDHeldTests(unittest.TestCase):
    def test_survival_does_not_hide_old_connection_generation(self):
        blocks, _ = fixture()
        result = R.analyze(trace(blocks))
        self.assertTrue(result['connection_continuity_passed'])
        self.assertEqual((result['trials'], result['old_generation_answers'], result['publisher_cuts']), (96, 64, 48))

    def test_native_inline_options_retain_exact_timeout_and_hash_check(self):
        blocks, _ = fixture()
        blocks['nsd-held-nsd.conf'] = ['server:', '    tcp-timeout: 15    username: "_nsd"']
        old_hash = blocks['nsd-held-profile.tsv'][3].split('\t')[1]
        new_hash = R.digest('\n'.join(blocks['nsd-held-nsd.conf'])+'\n')
        blocks['nsd-held-profile.tsv'][3] = 'nsd-config\t'+new_hash
        blocks['nsd-held-observations.tsv'] = [line.replace(old_hash, new_hash) for line in blocks['nsd-held-observations.tsv']]
        self.assertTrue(R.analyze(trace(blocks))['characterization_complete'])
        for replacement in ('tcp-timeout: 120', 'tcp-timeout: 15 tcp-timeout: 120'):
            broken = copy.deepcopy(blocks)
            broken['nsd-held-nsd.conf'][1] = '    '+replacement
            changed_hash = R.digest('\n'.join(broken['nsd-held-nsd.conf'])+'\n')
            broken['nsd-held-profile.tsv'][3] = 'nsd-config\t'+changed_hash
            broken['nsd-held-observations.tsv'] = [line.replace(new_hash, changed_hash) for line in broken['nsd-held-observations.tsv']]
            with self.assertRaises(ValueError):
                R.analyze(trace(broken))

    def test_eof_remains_failure_and_recovery_is_separate(self):
        blocks, samples = fixture()
        samples[16].update(wire=None, answer='', error='read-length: EOF')
        blocks['nsd-held.jsonl'] = [json.dumps(s) for s in samples]
        result = R.analyze(trace(blocks))
        self.assertFalse(result['connection_continuity_passed'])
        self.assertEqual(result['failure_samples'], [samples[16]])

    def test_missing_reordered_or_forged_control_observation_fails(self):
        original, _ = fixture()
        for key in ('nsd-held-events.tsv', 'nsd-held-observations.tsv', 'nsd-held-corpus.log', 'nsd-held-profile.tsv', 'nsd-held-direct.log'):
            broken = copy.deepcopy(original)
            broken[key] = broken[key][:-1]
            with self.assertRaises((ValueError, IndexError)):
                R.analyze(trace(broken))
        for key, old, new in (('nsd-held-observations.tsv', 'published-kill-tcp4-1\tcontrol\t2026100850', 'published-kill-tcp4-1\tcontrol\t2026100801'),
                              ('nsd-held-profile.tsv', '\t137', '\t0'), ('nsd-held-direct.log', 'qr aa rd', 'qr rd ra'),
                              ('nsd-held-nsd.conf', '15', '120')):
            broken = copy.deepcopy(original)
            broken[key] = [line.replace(old, new) for line in broken[key]]
            with self.assertRaises(ValueError):
                R.analyze(trace(broken))

    def test_complete_before_release_wrong_wire_endpoint_and_claimed_recovery_fail(self):
        original, samples = fixture()
        for field, value in (('sequence', True), ('prefix', encoded(request(4))), ('remote', '192.0.2.1:15454'),
                             ('warm_wire', encoded(response(4, 10))), ('completed', '2026-10-09T03:00:02Z'),
                             ('fresh_answer', '192.0.2.20'), ('fresh_error', 'EOF'), ('wire', encoded(response(4, 99)))):
            blocks = copy.deepcopy(original)
            changed = copy.deepcopy(samples)
            changed[0][field] = value
            blocks['nsd-held.jsonl'] = [json.dumps(s) for s in changed]
            with self.assertRaises(ValueError):
                R.analyze(trace(blocks))


if __name__ == '__main__':
    unittest.main()
