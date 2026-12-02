# SPDX-License-Identifier: BSD-3-Clause
"""Reject borrowed stock coverage, changed confinement and forged independent answers."""
import base64
import copy
import hashlib
import subprocess
import tempfile
from pathlib import Path
import unittest
import test_unbound_build as build_fixtures

REPORT = build_fixtures.source_fixtures.module('serving_report', 'unbound-serving-report.py')
CORPUS = {'anchor': 'e'*64}
ROOT = '/var/dns-lab-serving.abcdefgh'
OBJECTS = '/var/dns-lab-source.abcdefgh/objects'

RETRY = 'QUERY\tlarge\t;; Truncated, retrying in TCP mode.'
TO_AUTHORITY = '00:00:01.000001 127.0.0.1.12345 > 127.0.0.1.15454: P 1:49(48) ack 1 win 256 (DF)'
FROM_AUTHORITY = '00:00:01.000002 127.0.0.1.15454 > 127.0.0.1.12345: P 1:1219(1218) ack 49 win 256 (DF)'


def signature(owner, kind):
    token = base64.b64encode(hashlib.sha512(owner.encode()).digest()).decode('ascii')
    fields = f'{kind} 15 {owner.count(".")} 120 20261011163654 20261008163654 34814 secure.test.'
    return fields + ' ' + token


def reply(status, ad, owner, kind, value, authoritative=False):
    answers = [] if owner is None else [owner+' 120 IN '+kind+' '+value]
    if owner and ad:
        answers.append(owner+' 120 IN RRSIG '+signature(owner, kind))
    return [';; ->>HEADER<<- opcode: QUERY, status: '+status+', id: 1',
            ';; flags: qr rd ra'+(' ad' if ad else '')+(' aa' if authoritative else '')+'; QUERY: 1, ANSWER: '+str(len(answers))+', AUTHORITY: 0, ADDITIONAL: 1',
            ';; OPT PSEUDOSECTION:', '; EDNS: version: 0, flags: do; udp: 512']+([';; ANSWER SECTION:']+answers if answers else [])


class ServingTests(unittest.TestCase):
    def raw(self):
        raw = build_fixtures.BuildTests().raw()
        raw.update({k: [] for k in REPORT.BLOCKS})
        p = {'root': ROOT, 'corpus:anchor': 'e'*64}
        p.update({'stock-after:'+b:'c'*64 for b in REPORT.BUILD.BINARIES})
        p.update({'rebuilt-after:'+b:'a'*64 for b in REPORT.BUILD.BINARIES})
        raw['serving-profile.tsv'] = [k+'\t'+v for k,v in p.items()]
        raw['serving-driver.log'] = ['BUILDPROCESS\t'+str(200+i)+'\tABSENT' for i in range(4)]
        raw['serving-source-after.log'] = raw['patched-after.log'].copy()
        for arm in ('stock', 'rebuilt'):
            for name in ('protocol','security'):
                rows=[]
                binary = 'c'*64 if arm == 'stock' else 'a'*64
                p={'parent':'400', 'binary-dir':'/usr/sbin' if arm == 'stock' else OBJECTS, 'lab':ROOT+'/'+name,
                   'fd-soft':'512','fd-hard':'1024','file-umask':'0022','account-class':'<empty>','account-uid':'53','account-gid':'53',
                   'login-conf':'d'*64,'baseline-config':'b'*64, **{'binary:'+b:binary for b in REPORT.BUILD.BINARIES}}
                rows += ['SERVING\t'+k+'\t'+v for k,v in p.items()]
                rows += ['CORPUS\tanchor\t'+'e'*64]
                for cut in ('before','after'):
                    if cut == 'after':
                        cases = REPORT.PROTOCOL if name == 'protocol' else REPORT.SECURITY
                        rows += ['RESULT\t'+c+'\tPASS' for c in cases]
                        if name == 'security':
                            rows += ['Synthetic diagnostic log follows.', TO_AUTHORITY, FROM_AUTHORITY]
                    rows += ['IDENTITY\t'+cut+'\t401 400 53 53 53 53 53 53 53 10 0']
                    observations={'state':'S/0','pledge':'<empty>','modules':'modules: 2 [ validator iterator ]',
                                  'config':'b'*64,'config-mode':'-rw-r--r--','login-conf':'d'*64, **{'binary:'+b:binary for b in REPORT.BUILD.BINARIES}}
                    rows += ['OBSERVE\t'+cut+'\t'+k+'\t'+v for k,v in observations.items()]
                if name=='protocol':
                    pairs=[('@127.0.0.1 router.home.arpa A','192.0.2.10'),
                           ('@127.0.0.1 router.home.arpa A','192.0.2.10'),('+tcp @127.0.0.1 router.home.arpa A','192.0.2.10'),
                           ('@::1 router.home.arpa A','192.0.2.10'),('+tcp @::1 router.home.arpa A','192.0.2.10'),
                           ('@127.0.0.1 router.home.arpa AAAA','2001:db8::10'),('@127.0.0.1 alias.home.arpa CNAME','router.home.arpa.'),
                           ('@127.0.0.1 10.2.0.192.in-addr.arpa PTR','router.home.arpa.'),
                           ('@127.0.0.1 router.home.arpa A','192.0.2.10'),('@127.0.0.1 router.home.arpa A','192.0.2.20'),
                           ('@127.0.0.1 router.home.arpa A','192.0.2.10')]
                    rows += ['SHORTQUERY\t'+a+'\t'+b for a,b in pairs]
                    rows += ['QUERY\tnegative\t'+r for r in reply('NXDOMAIN',False,None,None,None,True)]
                else:
                    for label, args in REPORT.QUERIES.items():
                        if label == 'large':
                            rows += [RETRY, 'QUERY\tlarge\t;; Got answer:']
                        rows += ['QUERY\t'+label+'\t'+r for r in reply(*args)]
                    rows += ['NSD version 4.15.2','SECURITYRECEIPT\tnsd-sha256\t'+'d'*64,
                             'SECURITYRECEIPT\tfd-soft-limit\t512','SECURITYRECEIPT\tfd-hard-limit\t1024',
                             'METRIC\tupstream-failure-seconds\t2']
                rows += ['SERVINGPROCESS\t'+str(401+i)+'\tABSENT' for i in range(1 if name=='protocol' else 4)]
                rows += ['SERVINGPATH\t'+ROOT+'/'+name+'\tABSENT']
                raw[arm+'-'+name+'.log']=rows
        return raw

    def render(self,raw):
        text='\n'.join(sum((['BEGIN\t'+k]+raw[k]+['END\t'+k] for k in REPORT.BUILD.SOURCE.BLOCKS+REPORT.BUILD.BLOCKS+REPORT.BLOCKS),[]))+'\n'
        cases=('unbound-source-authenticated','unbound-source-reconstructed','unbound-private-build','unbound-serving-comparison',
               'unbound-source-cleanup','unbound-build-cleanup','unbound-serving-cleanup')
        return text+'BUILDPATHS\tABSENT\nSERVINGROOT\t'+ROOT+'\tABSENT\n'+'\n'.join('RESULT\t'+c+'\tPASS' for c in cases)

    def analyze(self,raw):
        return REPORT.analyze(self.render(raw), corpus=CORPUS, pins=build_fixtures.CACHE.PINS,
                              pins_sha256='a'*64,extractor_sha256='b'*64,builder_sha256='f'*64,
                              stock_binaries={b:'c'*64 for b in REPORT.BUILD.BINARIES})

    def test_fresh_serving_coverage_does_not_grant_production_confinement(self):
        result=self.analyze(self.raw())
        self.assertTrue(result['serving_comparison_passed'])
        self.assertFalse(result['confinement']['chroot'])
        self.assertIn('production confinement unqualified',result['confinement']['scope'])
        self.assertEqual(len(result['arms']['rebuilt']['security']['cases']),16)

    def test_compile_and_stock_cases_cannot_replace_rebuilt_answers(self):
        for key in ('rebuilt-protocol.log','rebuilt-security.log'):
            raw=self.raw(); raw[key]=[r for r in raw[key] if not r.startswith(('RESULT\t','QUERY\t'))]
            with self.subTest(key=key),self.assertRaises(ValueError): self.analyze(raw)
        raw=self.raw(); raw['rebuilt-security.log']=raw['stock-security.log']
        with self.assertRaises(ValueError): self.analyze(raw)

    def test_protocol_order_and_reload_poll_bounds(self):
        raw = self.raw()
        key = 'rebuilt-protocol.log'
        rows = raw[key]
        short = [r for r in rows if r.startswith('SHORTQUERY\t')]
        fixed, (original, published, restored) = short[:-3], short[-3:]

        def replay(sequence):
            candidate = dict(raw)
            candidate[key] = [r for r in rows if not r.startswith('SHORTQUERY\t')] + sequence
            return self.analyze(candidate)

        # The native loop permits fourteen stale replies before the expected one.
        for reload_retries, rollback_retries in ((0, 0), (0, 14), (14, 0), (14, 14)):
            replay(fixed + [original] * (1 + reload_retries)
                   + [published] * (1 + rollback_retries) + [restored])
        for sequence in (short[1:], fixed + [published, restored], short[:-1],
                         short[:2] + [short[3], short[2]] + short[4:],
                         fixed + [original] * 16 + [published, restored],
                         fixed + [original] + [published] * 16 + [restored],
                         short + [published, restored]):
            with self.subTest(sequence=sequence), self.assertRaisesRegex(ValueError, 'protocol query'):
                replay(sequence)

    def test_root_saved_ids_groups_pledge_chroot_and_tracing_drift_rejected(self):
        identity='401 400 53 53 53 53 53 53 53 10 0'
        changes=[('53 53 53 53 53 53 53','53 53 0 53 53 53 53'),('53 10 0','53,0 10 0'),('10 0','1000010 0'),
                 ('10 0','100010 0'),('10 0','10 1'),('401 400','401 1')]
        for old,new in changes:
            raw=self.raw(); raw['rebuilt-security.log']=[r.replace(identity,identity.replace(old,new)) for r in raw['rebuilt-security.log']]
            with self.subTest(new=new),self.assertRaises(ValueError): self.analyze(raw)
        for old,new in [('pledge\t<empty>','pledge\tstdio'),('state\tS/0','state\tSc/0'),('validator iterator','iterator')]:
            raw=self.raw();raw['rebuilt-security.log']=[r.replace(old,new) for r in raw['rebuilt-security.log']]
            with self.subTest(new=new),self.assertRaises(ValueError): self.analyze(raw)

    def test_configuration_class_limits_corpus_and_binary_drift_rejected(self):
        for old,new in [('account-class\t<empty>','account-class\tdaemon'),('fd-soft\t512','fd-soft\t1024'),('file-umask\t0022','file-umask\t0077'),('config-mode\t-rw-r--r--','config-mode\t-rw-------'),
                        ('login-conf\t'+'d'*64,'login-conf\t'+'e'*64),('config\t'+'b'*64,'config\t'+'e'*64),
                        ('CORPUS\tanchor\t'+'e'*64,'CORPUS\tanchor\t'+'f'*64),('binary:unbound\t'+'a'*64,'binary:unbound\t'+'e'*64)]:
            raw=self.raw();raw['rebuilt-security.log']=[r.replace(old,new) for r in raw['rebuilt-security.log']]
            with self.subTest(new=new),self.assertRaises(ValueError): self.analyze(raw)

    def test_dnssec_failure_data_wrong_answers_and_missing_raw_evidence_rejected(self):
        for old,new in [('status: SERVFAIL','status: NOERROR'),('flags: qr rd ra ad','flags: qr rd ra'),
                        ('192.0.2.35','192.0.2.99'),('QUERY\tnodata\t','QUERY\tnegative\t')]:
            raw=self.raw();raw['rebuilt-security.log']=[r.replace(old,new) for r in raw['rebuilt-security.log']]
            with self.subTest(new=new),self.assertRaises(ValueError): self.analyze(raw)
        raw=self.raw();raw['rebuilt-security.log'].append('QUERY\tunavailable\tcold.secure.test. 120 IN A 192.0.2.35')
        with self.assertRaises(ValueError): self.analyze(raw)
        raw=self.raw();raw['rebuilt-protocol.log']=[r.replace('192.0.2.20','192.0.2.10') for r in raw['rebuilt-protocol.log']]
        with self.assertRaises(ValueError): self.analyze(raw)

    def test_signed_answers_match_the_pinned_serving_zone(self):
        keys = {('ok.secure.test.', 'A'), ('large.secure.test.', 'TXT'),
                ('cache.secure.test.', 'A'), ('cold.secure.test.', 'A')}
        zone = ''.join(owner+' 120 IN RRSIG '+signature(owner, kind)+'\n' for owner, kind in sorted(keys))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'secure.zone'
            path.write_bytes(zone.encode())
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                REPORT.serving_zone_signatures(path, '0'*64)
            signatures = REPORT.serving_zone_signatures(path, hashlib.sha256(path.read_bytes()).hexdigest())
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            raw = self.raw()
            raw['serving-profile.tsv'].append('corpus:secure.zone\t'+digest)
            for arm in ('stock', 'rebuilt'):
                for suite in ('protocol', 'security'):
                    raw[arm+'-'+suite+'.log'].append('CORPUS\tsecure.zone\t'+digest)
            result = REPORT.analyze(self.render(raw), corpus={**CORPUS, 'secure.zone': digest}, secure_zone=path,
                                    pins=build_fixtures.CACHE.PINS, pins_sha256='a'*64, extractor_sha256='b'*64,
                                    builder_sha256='f'*64, stock_binaries={b:'c'*64 for b in REPORT.BUILD.BINARIES})
            for arm in result['arms'].values():
                self.assertEqual(arm['security']['fixture_rrsigs_matched'], 8)
            for invalid in [zone + zone.splitlines()[0]+'\n', zone.split('\n', 1)[1], 'x'*65537]:
                path.write_bytes(invalid.encode())
                with self.subTest(zone_length=len(invalid)), self.assertRaises(ValueError):
                    REPORT.serving_zone_signatures(path, hashlib.sha256(path.read_bytes()).hexdigest())
        prefix = 'QUERY\tvalid\t'
        rows = [prefix + r for r in reply(*REPORT.QUERIES['valid'])]
        query = {'valid': REPORT.QUERIES['valid']}
        self.assertEqual(REPORT.dig_queries(rows, query, signatures=signatures), 1)
        sig = rows[-1]
        payload = sig.split()[-1]
        other = signature('cold.secure.test.', 'A').split()[-1]
        split_signature = rows[:-1]+[sig.replace(payload, payload[:44]+' '+payload[44:])]
        self.assertEqual(REPORT.dig_queries(split_signature, query, signatures=signatures), 1)
        for changed in (
                [r.replace('ANSWER: 2', 'ANSWER: 1') for r in rows[:-1]],
                [r.replace('ANSWER: 2', 'ANSWER: 3') for r in rows]+[sig],
                rows[:-1]+[sig.replace(payload, other)],
                rows[:-1]+[sig.replace('RRSIG A ', 'RRSIG TXT ')],
                rows[:-1]+[sig.replace(payload, 'AA==')],
                rows[:-1]+[sig.replace('120 IN', '121 IN')],
                rows[:-1]+[prefix+';; AUTHORITY SECTION:', sig],
                [r.replace('qr rd ra ad;', 'qr tc rd ra ad;') for r in rows],
                [r.replace('qr rd ra ad;', 'qr rd ra ad cd;') for r in rows],
                [r.replace('flags: do;', 'flags:;') for r in rows]):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                REPORT.dig_queries(changed, query, signatures=signatures)

    def test_fallback_needs_client_retry_and_complete_response_in_same_arm(self):
        key = 'stock-security.log'
        for name in ('absent', 'repeated', 'late', 'different query', 'truncated', 'not a DNS header'):
            raw = self.raw()
            rows = raw[key]
            if name == 'absent':
                rows.remove(RETRY)
            elif name == 'repeated':
                rows.insert(rows.index(RETRY), RETRY)
            elif name == 'late':
                rows.append(rows.pop(rows.index(RETRY)))
            elif name == 'different query':
                rows[rows.index(RETRY)] = RETRY.replace('large', 'valid')
            elif name == 'truncated':
                raw[key] = [r.replace('qr rd ra ad;', 'qr tc rd ra ad;') if r.startswith('QUERY\tlarge\t') else r for r in rows]
            else:
                raw[key] = [r.replace('->>HEADER<<-', 'diagnostic') if r.startswith('QUERY\tlarge\t') else r for r in rows]
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.analyze(raw)

    def test_fallback_needs_paired_upstream_payload_in_same_arm(self):
        key = 'rebuilt-security.log'
        for packets in ([], [TO_AUTHORITY], [FROM_AUTHORITY, TO_AUTHORITY],
                        [TO_AUTHORITY, FROM_AUTHORITY.replace('12345', '12346')],
                        [TO_AUTHORITY, FROM_AUTHORITY.replace('1219(1218)', '1(0)')],
                        [TO_AUTHORITY, FROM_AUTHORITY.replace('1219(1218)', '12(1218)')],
                        [TO_AUTHORITY, 'DIAGNOSTIC\tresolver.log\t' + FROM_AUTHORITY],
                        [TO_AUTHORITY, TO_AUTHORITY.replace('P 1:49(48)', 'S 1:1(0)'), FROM_AUTHORITY]):
            raw = self.raw()
            offset = raw[key].index(TO_AUTHORITY)
            raw[key][offset:offset+2] = packets
            with self.subTest(packets=packets), self.assertRaises(ValueError):
                self.analyze(raw)

        raw = self.raw()
        raw[key].remove(FROM_AUTHORITY)
        raw[key].append(FROM_AUTHORITY)
        with self.assertRaisesRegex(ValueError, 'bidirectional TCP payload'):
            self.analyze(raw)

    def test_fallback_reports_observed_segment_sizes(self):
        result = self.analyze(self.raw())
        for arm in result['arms'].values():
            self.assertEqual(arm['security']['fallback_tcp'],
                             dict(client_port=12345, to_authority_segment_bytes=48,
                                  from_authority_segment_bytes=1218))

    def test_missing_duplicate_cleanup_and_post_serving_source_drift_rejected(self):
        for key in ('serving-driver.log','serving-source-after.log'):
            raw=self.raw();raw[key]=[]
            with self.subTest(key=key),self.assertRaises(ValueError): self.analyze(raw)
        for prefix in ('SERVINGPROCESS\t','SERVINGPATH\t','IDENTITY\tafter','OBSERVE\tafter'):
            raw=self.raw();raw['rebuilt-security.log']=[r for r in raw['rebuilt-security.log'] if not r.startswith(prefix)]
            with self.subTest(prefix=prefix),self.assertRaises(ValueError): self.analyze(raw)
        raw=self.raw();raw['rebuilt-protocol.log'].append('IDENTITY\tbefore\t401 400 53 53 53 53 53 53 53 10 0')
        with self.assertRaises(ValueError): self.analyze(raw)

    def test_failed_top_gate_and_outer_cleanup_not_fabricated_by_build_reuse(self):
        text=self.render(self.raw()).replace('RESULT\tunbound-serving-comparison\tPASS','RESULT\tunbound-serving-comparison\tFAIL')
        with self.assertRaises(ValueError):
            REPORT.analyze(text,corpus=CORPUS)
        text=self.render(self.raw()).replace('BUILDPATHS\tABSENT','BUILDPATHS\tPRESENT')
        with self.assertRaises(ValueError):
            REPORT.analyze(text, corpus=CORPUS,pins=build_fixtures.CACHE.PINS,pins_sha256='a'*64,
                           extractor_sha256='b'*64,builder_sha256='f'*64,stock_binaries={b:'c'*64 for b in REPORT.BUILD.BINARIES})

    def test_bounded_mutations_never_hide_corrupted_native_identity(self):
        raw=self.raw()
        row='IDENTITY\tbefore\t401 400 53 53 53 53 53 53 53 10 0'
        # Deleting a non-policy process flag digit can be a valid observation.
        for i in list(range(row.index(' 10 0')+1))+[len(row)-1]:
            candidate=copy.deepcopy(raw)
            candidate['rebuilt-security.log']=[r if r != row else r[:i]+r[i+1:] for r in candidate['rebuilt-security.log']]
            with self.subTest(i=i),self.assertRaises(ValueError): self.analyze(candidate)

    def test_copied_root_configuration_remains_readable_after_private_build_umask(self):
        helper=Path(__file__).resolve().parents[1]/'native/serving-fixture.sh'
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            subprocess.run(['/bin/sh','-c', 'umask 077; printf "fixture\\n" > "$2/original"; cp "$2/original" "$2/private-copy"; . "$1"; serving_file_policy; printf "fixture\\n" > "$2/config"; cp "$2/config" "$2/rollback"', 'fixture', str(helper), str(root)],check=True)
            self.assertEqual((root/'private-copy').stat().st_mode & 0o777,0o600)
            self.assertEqual((root/'rollback').stat().st_mode & 0o777,0o644)

    def test_local_negative_is_authoritative_but_stub_answers_are_recursive(self):
        raw=self.raw();raw['stock-protocol.log']=[r.replace(' ra aa;', ' ra;') for r in raw['stock-protocol.log']]
        with self.assertRaises(ValueError): self.analyze(raw)
        raw=self.raw();raw['rebuilt-security.log']=[r.replace('flags: qr rd ra ad;', 'flags: qr rd ra aa ad;') for r in raw['rebuilt-security.log']]
        with self.assertRaises(ValueError): self.analyze(raw)

    def test_edns_flags_cannot_supply_or_duplicate_dns_header_provenance(self):
        rows=['QUERY\tvalid\t'+r for r in reply(*REPORT.QUERIES['valid'])]
        self.assertEqual(REPORT.dig_queries(rows, {'valid':REPORT.QUERIES['valid']}),1)
        for changed in ([r for r in rows if not r.startswith('QUERY\tvalid\t;; flags:')],
                        [r.replace('qr rd ra ad;', 'qr rd ra;').replace('flags: do;', 'flags: qr rd ra ad;') for r in rows],
                        rows+['QUERY\tvalid\t;; flags: qr rd ra ad;']):
            with self.subTest(changed=changed),self.assertRaises(ValueError):
                REPORT.dig_queries(changed, {'valid':REPORT.QUERIES['valid']})

if __name__ == '__main__': unittest.main()
