# SPDX-License-Identifier: BSD-3-Clause
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('unsigned_report', ROOT / 'tools/unsigned-diagnostic-report.py')
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)
HASH = 'a'*64
FIXTURE = {'key_tag': 123, 'files_sha256': {n: HASH for n in ('secure.zone', 'unsigned.zone', 'anchor')}}
ANCHOR = 'secure.test. 120 IN DNSKEY 257 3 15 AQ=='


def dns(label, status='NOERROR', extra_flags=''):
    name, kind = REPORT.question(label)
    flags = 'qr rd ra'+extra_flags
    rows = []
    if label in ('parent-ds', 'parent-key', 'child-soa', 'child-answer'):
        flags += ' aa'
    if label in ('control-valid', 'warm-valid', 'warm-tcp', 'warm-ip6'):
        flags += ' ad';rows = ['ok.secure.test. 120 IN A 192.0.2.30']
    elif label in ('control-bogus', 'warm-bogus', 'warm-expired', 'warm-future'):
        status = 'SERVFAIL'
    elif label in REPORT.TARGETS or label == 'child-answer':
        if status == 'NOERROR': rows = ['ok.unsigned.secure.test. 120 IN A 192.0.2.40']
    elif label == 'parent-ds':
        rows = ['unsigned.secure.test. 120 IN NSEC secure.test. NS RRSIG NSEC',
                'unsigned.secure.test. 120 IN RRSIG NSEC 15 3 120 20261011000000 20261008000000 123 secure.test. AQ==']
    elif label == 'parent-key': rows = [ANCHOR]
    elif label == 'child-soa': rows = ['unsigned.secure.test. 120 IN SOA ns.unsigned.secure.test. hostmaster.unsigned.secure.test. 1 3600 600 86400 60']
    return f';; ->>HEADER<<- opcode: QUERY, status: {status}, id: 123\n;; flags: {flags}; QUERY: 1, ANSWER: {len(rows)}, AUTHORITY: 0, ADDITIONAL: 1\n;{name}\tIN\t{kind}\n; EDNS: version: 0, flags: do; udp: 512\n'+'\n'.join(rows)+'\n'


def evidence(failed=False):
    lines=[]
    for idx, arm in enumerate(REPORT.ARMS):
        for key in REPORT.META:
            value = str(100+idx) if key=='resolver-pid' else '200' if key=='authority-pid' else HASH
            lines.append(f'UNSIGNEDMETA\t{arm}\t{key}\t{value}')
        labels = ([] if arm=='cold' else list(REPORT.WARM))+(['prime-ds'] if arm=='ds-primed' else [])
        labels += ['infra-before', *REPORT.TARGETS, 'infra-after', *REPORT.POST, 'resolver-log']
        for label in labels:
            payload = 'observed synthetic diagnostic\n' if label in REPORT.AUX else dns(label, 'SERVFAIL' if failed and label=='target-1' else 'NOERROR')
            lines += [f'UNSIGNEDBEGIN\t{arm}\t{label}',payload.rstrip(),f'UNSIGNEDEND\t{arm}\t{label}\t0']
        lines.append(f'UNSIGNEDREAPED\t{arm}\tPASS')
    lines.append('UNSIGNEDCLEANUP\tprocesses-paths-base\tPASS')
    return '\n'.join(lines)+'\n'


class UnsignedDiagnosticTests(unittest.TestCase):
    def analyze(self, text): return REPORT.analyze(text, FIXTURE, ANCHOR)

    def test_complete_observations_do_not_reinterpret_servfail_as_pass(self):
        good=self.analyze(evidence());self.assertTrue(good['target_behavior_passed'])
        failed=self.analyze(evidence(True));self.assertTrue(failed['characterization_complete'])
        self.assertFalse(failed['target_behavior_passed'])
        self.assertEqual(failed['arms']['cold']['observations']['target-1']['rcode'],'SERVFAIL')

    def test_all_repetitions_and_cleanup_are_required(self):
        for needle in ['UNSIGNEDREAPED\tcold\tPASS\n','UNSIGNEDCLEANUP\tprocesses-paths-base\tPASS\n']:
            with self.assertRaises(ValueError):self.analyze(evidence().replace(needle,''))
        with self.assertRaises(ValueError):self.analyze(evidence().replace('target-4','target-3'))

    def test_digest_identity_and_distinct_processes_are_required(self):
        for before,after in [('resolver-pid\t101','resolver-pid\t100'),('anchor-sha256\t'+HASH,'anchor-sha256\t'+'b'*64)]:
            with self.assertRaises(ValueError):self.analyze(evidence().replace(before,after))

    def test_denial_cannot_claim_a_ds_or_a_different_dnskey(self):
        for before,after in [('secure.test. NS RRSIG NSEC','secure.test. NS DS RRSIG NSEC'),('DNSKEY 257 3 15 AQ==','DNSKEY 257 3 15 Ag==')]:
            with self.assertRaises(ValueError):self.analyze(evidence().replace(before,after))

    def test_question_and_duplicate_header_are_rejected(self):
        text=dns('target-1')
        with self.assertRaises(ValueError):REPORT.answer(text,0,('other.secure.test.','A'))
        with self.assertRaises(ValueError):REPORT.answer(text+text,0,REPORT.question('target-1'))

    def test_edns_flags_cannot_supply_dns_ad(self):
        text=dns('control-valid').replace('ra ad;','ra;').replace('flags: do;','flags: do ad;')
        parsed=REPORT.answer(text,0,REPORT.question('control-valid'));self.assertFalse(parsed['ad'])
        with self.assertRaises(ValueError):self.analyze(evidence().replace('ra ad;','ra;').replace('flags: do;','flags: do ad;'))

    def test_timeout_is_retained_and_unframed_success_is_rejected(self):
        parsed=REPORT.answer(';; connection timed out; no servers could be reached\n',9,REPORT.question('target-1'))
        self.assertEqual(parsed['exit_status'],9);self.assertIsNone(parsed['rcode'])
        with self.assertRaises(ValueError):REPORT.answer('no reply',0,REPORT.question('target-1'))

    def test_empty_record_data_is_rejected(self):
        text=dns('target-1')+'unsigned.secure.test. 120 IN RRSIG     \n'
        with self.assertRaises(ValueError):REPORT.answer(text,0,REPORT.question('target-1'))

    def test_bounds_and_injected_markers_fail(self):
        with self.assertRaises(ValueError):self.analyze('x'*(4*1024*1024+1))
        with self.assertRaises(ValueError):self.analyze(evidence().replace('observed synthetic diagnostic','UNSIGNEDFORGED\tPASS',1))


if __name__ == '__main__':unittest.main()
