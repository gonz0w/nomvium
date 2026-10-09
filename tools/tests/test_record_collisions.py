# SPDX-License-Identifier: BSD-3-Clause
import base64
import copy
import importlib.util
import json
import struct
import unittest
from pathlib import Path

SPEC=importlib.util.spec_from_file_location('records',Path(__file__).resolve().parents[1]/'record-collision-report.py')
R=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(R)


def output(index, stream, name, kind, status, answers):
    lines=[f';; status: {status},',f';; flags: {"qr aa rd" if stream.startswith("nsd-") else "qr rd ra"}; QUERY: 1, ANSWER: {len(answers)}, AUTHORITY: {0 if answers else 1}, ADDITIONAL: 1',f';{name} IN {kind}']
    lines += [f'{owner} 0 IN {rtype} {value}' for owner,rtype,value in answers]
    if not answers:lines += [f'home.arpa. 120 IN SOA ns.home.arpa. hostmaster.home.arpa. {2026100900+index} 60 60 86400 120']
    return lines


def answers(index, name, kind):
    # Explicit fixture expectations rather than parsing the generated zone.
    if name=='switch.home.arpa.':
        if index==2:
            value=[(name,'CNAME','target.home.arpa.')]
            if kind=='A':value += [('target.home.arpa.','A','192.0.2.40')]
            if kind=='AAAA':value += [('target.home.arpa.','AAAA','2001:db8::40')]
            return 'NOERROR',value
        if kind=='CNAME':return 'NOERROR',[]
        values=({1:['192.0.2.30','192.0.2.31'],6:['192.0.2.30','192.0.2.31']}.get(index,['192.0.2.32']) if kind=='A' else
                ['2001:db8::30'] if index in (1,6) else ['2001:db8::32'])
        return 'NOERROR',[(name,kind,v) for v in values]
    if name=='occupied.wild.home.arpa.':return 'NOERROR',[]
    if name=='new.branch.wild.home.arpa.' or index==4:return 'NXDOMAIN',[]
    if index==5:return 'NOERROR',[(name,'CNAME','target.home.arpa.'),('target.home.arpa.','A','192.0.2.40')]
    return 'NOERROR',[(name,'A','192.0.2.40')]


def fixture():
    raw={name:[] for name in R.BLOCKS}
    raw['launch-limits']=['6144 6144'];raw['resolver.log']=['info: start of service (unbound 1.26.1).']
    raw['record-nsd.conf']=['server:','    port: 15454'];raw['record-unbound.conf']=['server:','    interface: 127.0.0.1@15353']
    nh,uh=(R.sha('\n'.join(raw[name])+'\n') for name in ('record-nsd.conf','record-unbound.conf'))
    raw['record-profile.tsv']=['nsd-version\tNSD version 4.15.2','nsd-pid\t124','nsd-config\t'+nh,'resolver-config\t'+uh,
        'CUT\tprepare\t201\t137','CUT\tpublished\t202\t137','CUT\tacklost\t203\t137']
    for name,value in R.corpus().items():raw['record-corpus.log'] += ['FILE\t'+name,*value.splitlines()]
    for name in R.CANDIDATES:
        raw['record-validation.log'] += ['CANDIDATE\t'+name,'EXIT\t'+('1' if name in R.CONFLICTS else '0'),'native fixture diagnostic']
    for number,phase in enumerate(R.PHASES):
        disk,served=R.LIVE.get(phase,(1,1))
        raw['events.tsv'].append(f'2026-10-09T20:00:{number:02}Z\t{phase}')
        raw['resources.tsv'].append(phase+'\t12\t11000')
        raw['record-observations.tsv'].append('\t'.join([phase,str(disk),R.sha(R.zone(disk)),str(2026100900+served),'124','123',nh,uh,'1']))
        raw['record-serial.log'] += ['SERIAL\t'+phase,'zone: home.arpa.','  state: primary',';; status: NOERROR,',';; flags: qr aa rd; ANSWER: 1,',
            f'home.arpa. 120 IN SOA ns.home.arpa. hostmaster.home.arpa. {2026100900+served} 60 60 86400 120']
        if phase in R.LIVE:
            for stream in R.A.STREAMS:
                for name,kind in R.LOOKUPS:
                    status,value=answers(served,name,kind)
                    raw['record-types.log'] += ['QUERY\t'+f'{phase}:{stream}:{name}:{kind}',*output(served,stream,name,kind,status,value)]
        for round_number in range(1,9):
            for stream in R.A.STREAMS:
                seq=number*8+round_number;ident=seq*8+R.A.STREAMS.index(stream)
                data=struct.pack('!6H',ident,0x8500 if stream.startswith('nsd-') else 0x8180,1,1,0,0)+R.C.QUESTION+b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02\x0a'
                raw['queries.jsonl'].append(json.dumps({'stream':stream,'sequence':seq,'phase':phase,'started':f'2026-10-09T20:00:{number:02}Z','duration_us':1000,'wire':base64.b64encode(data).decode(),'answer':'192.0.2.10','error':''}))
    return raw


def trace(raw):
    lines=['RESEARCH\trc-subr-sha256\t'+'a'*64,'RESEARCH\tinstalled-login-conf-sha256\t'+'b'*64,'RESEARCH\tresolver-pid\t123',
           'RESEARCH\tkernel-maxfiles\t7030','RESEARCH\tdaemon-login-class\tdns_lab_continuity','RESEARCH\toutgoing-range\t4096','RESEARCH\tnsd-sha256\t'+'c'*64]
    for name,values in raw.items():lines += ['BEGIN\t'+name,*values,'END\t'+name]
    return '\n'.join(lines)


class RecordTests(unittest.TestCase):
    def test_complete_semantics_and_native_validation_are_separate(self):
        result=R.analyze(trace(fixture()))
        self.assertEqual((result['queries'],result['typed_observations']), (1344,432))
        self.assertTrue(result['continuity_passed']);self.assertTrue(result['native_conflict_rejection_passed'])
        self.assertEqual(result['validation']['cname-cycle']['exit'],0)

    def test_native_acceptance_of_conflict_remains_failed_gate(self):
        raw=fixture();position=raw['record-validation.log'].index('CANDIDATE\tcname-a')
        raw['record-validation.log'][position+1]='EXIT\t0'
        result=R.analyze(trace(raw));self.assertFalse(result['native_conflict_rejection_passed'])
        self.assertEqual(result['accepted_conflicts'],['cname-a'])

    def test_error_cannot_disappear_when_rest_of_recovery_passes(self):
        raw=fixture();sample=json.loads(raw['queries.jsonl'][0]);sample.update(wire=None,answer='',error='read-length: EOF')
        raw['queries.jsonl'][0]=json.dumps(sample)
        result=R.analyze(trace(raw));self.assertFalse(result['continuity_passed']);self.assertEqual(result['failure_samples'],[sample])

    def test_wildcard_existing_owner_and_closest_encloser_are_not_synthesis(self):
        for name,status in [('occupied.wild.home.arpa.','NOERROR'),('new.branch.wild.home.arpa.','NXDOMAIN')]:
            good=output(1,'nsd-udp4',name,'A',status,[]);R.check_query(good,1,'nsd-udp4',name,'A')
            wrong=output(1,'nsd-udp4',name,'A','NOERROR',[(name,'A','192.0.2.40')])
            with self.assertRaises(ValueError):R.check_query(wrong,1,'nsd-udp4',name,'A')

    def test_wrong_family_target_question_ttl_or_provenance_fails(self):
        name='switch.home.arpa.';good=output(2,'resolver-tcp6',name,'AAAA','NOERROR',[(name,'CNAME','target.home.arpa.'),('target.home.arpa.','AAAA','2001:db8::40')])
        R.check_query(good,2,'resolver-tcp6',name,'AAAA')
        for old,new in [('2001:db8::40','2001:db8::99'),('target.home.arpa.','other.home.arpa.'),('qr rd ra','qr aa rd'),(' 0 IN ',' 60 IN '),(';switch.home.arpa. IN AAAA',';switch.home.arpa. IN A')]:
            with self.assertRaises(ValueError):R.check_query([v.replace(old,new) for v in good],2,'resolver-tcp6',name,'AAAA')

    def test_missing_or_forged_state_corpus_cut_and_stream_fail(self):
        original=fixture()
        for key in ('record-observations.tsv','record-types.log','record-validation.log','record-corpus.log','record-serial.log','resources.tsv','events.tsv'):
            raw=copy.deepcopy(original);raw[key]=raw[key][:-1]
            with self.assertRaises(ValueError):R.analyze(trace(raw))
        for key,old,new in [('record-profile.tsv','\t137','\t0'),('record-observations.tsv','published-cut\t3','published-cut\t2'),('record-serial.log','2026100902','2026100903')]:
            raw=copy.deepcopy(original);raw[key]=[v.replace(old,new) for v in raw[key]]
            with self.assertRaises(ValueError):R.analyze(trace(raw))
        raw=copy.deepcopy(original);raw['queries.jsonl']=raw['queries.jsonl'][:-1]
        with self.assertRaises(ValueError):R.analyze(trace(raw))
