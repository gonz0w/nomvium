# SPDX-License-Identifier: BSD-3-Clause
"""Keep timed peer failures while rejecting forged matrix/control/capture evidence."""
import base64
import copy
import importlib.util
import json
from pathlib import Path
import struct
import unittest
from test_authority_diagnostic import capture

SPEC=importlib.util.spec_from_file_location('retry',Path(__file__).resolve().parents[1]/'retry-report.py')
R=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)
B64=lambda data:base64.b64encode(data).decode()


def fixture(profile='retry-5-500'):
    rows=[];pcap=None;events=[];resources=[]
    for t in R.trials():
        q=R.question(t['name']);seq=t['sequence']
        request=struct.pack('!6H',seq,0x100,1,0,0,0)+q
        upstream=struct.pack('!6H',seq*100,0x10,1,0,0,0)+q
        failed=t['scenario'] in ('blackhole','cached-recovery')
        wire=struct.pack('!6H',seq,0x8182 if failed else 0x8180,1,0 if failed else 1,0,0)+q
        if not failed:wire+=b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02\x0a'
        delay={'delay-250':250000,'delay-750':750000}.get(t['scenario'],1000)
        peers=[]
        for i in range(0 if t['scenario']=='cached-recovery' else 2 if t['scenario']=='drop-first' else 1):
            u=upstream[:2] if i==0 else struct.pack('!H',seq*100+1)
            u+=upstream[2:]
            drop=t['scenario']=='blackhole' or t['scenario']=='drop-first' and i==0
            reply=None if drop else R.peer_reply(u,q)
            peers.append({'received':'2026-10-08T23:00:00Z','sent':'' if drop else f'2026-10-08T23:00:00.{delay:06d}Z',
                          'action':'drop' if drop else 'reply','wire':B64(u),'response':None if drop else B64(reply)})
            p=capture(u,link=12,port=15554,time_us=0,seconds=int(R.stamp('2026-10-08T23:00:00Z')))
            if pcap is None:pcap=p[:24]
            pcap+=p[24:]
            if reply:pcap+=capture(reply,link=12,port=15554,response=True,time_us=delay,seconds=int(R.stamp('2026-10-08T23:00:00Z')))[24:]
        rows.append({**t,'started':'2026-10-08T23:00:00Z','completed':'2026-10-08T23:00:01Z',
                     'duration_us':1000000,'request':B64(request),'wire':B64(wire),'answer':'' if failed else '192.0.2.10',
                     'error':'invalid DNS response flags: 8182' if failed else '', 'upstream':peers})
        reset='no' if t['scenario']=='cached-recovery' else 'yes'
        events.append(f'{seq}\t{t["stream"]}\t{t["scenario"]}\t{reset}\t2026-10-08T23:00:00Z')
        resources.append(f'{seq}\t30\t11000')
    retry,max_rtt=profile.split('-')[1:]
    blocks={k:[] for k in R.BLOCKS}
    blocks.update({'launch-limits':['6144 6144'],'resolver.log':['info: start of service (unbound 1.26.1).'],
        'retries.jsonl':[json.dumps(row) for row in rows],'resources.tsv':resources,'retry-events.tsv':events,
        'retry-infra.log':[line for t in R.trials() for line in ('OBSERVATION\t'+str(t['sequence']),'CONTROL\tbefore','CONTROL\tafter')],
        'retry-profile.tsv':[f'arm\t{profile}','config-sha256\t'+'a'*64,'verbosity\t3','log-servfail\tyes',
            'outbound-msg-retry\t'+retry,'infra-cache-min-rtt\t50','infra-cache-max-rtt\t'+max_rtt,'val-max-restart\t1'],
        'diagnostic.pcap.b64':[B64(pcap)],'diagnostic-capture.log':['0 packets dropped by kernel']})
    return blocks


def trace(blocks):
    lines=['RESEARCH\trc-subr-sha256\t'+'a'*64,'RESEARCH\tinstalled-login-conf-sha256\t'+'b'*64,
        'RESEARCH\tnsd-sha256\t'+'c'*64,'RESEARCH\tresolver-pid\t123','RESEARCH\toutgoing-range\t4096',
        'RESEARCH\tkernel-maxfiles\t7030','RESEARCH\tdaemon-login-class\tdns_lab_continuity']
    for key,values in blocks.items():lines.extend(['BEGIN\t'+key,*values,'END\t'+key])
    return '\n'.join(lines)


class RetryTests(unittest.TestCase):
    def test_kernel_capture_after_peer_write_is_retained_without_a_skew_assumption(self):
        b=fixture();cap=bytearray(base64.b64decode(b['diagnostic.pcap.b64'][0]))
        response_offset=24+16+struct.unpack('<I',cap[32:36])[0]
        struct.pack_into('<I',cap,response_offset+4,3000)
        b['diagnostic.pcap.b64']=[B64(cap)]
        a=R.analyze(trace(b),'retry-5-500')
        self.assertEqual(a['capture_minus_peer_write_us'][0],2000)
        self.assertTrue(a['characterization_complete'])
    def test_complete_matrix_retains_failure_and_cache_recovery(self):
        for profile in R.PROFILES:
            a=R.analyze(trace(fixture(profile)),profile)
            self.assertTrue(a['characterization_complete']);self.assertEqual(a['queries'],56)
            self.assertEqual(a['errors'],16);self.assertFalse(a['all_queries_succeeded'])
            self.assertTrue(a['bounded_blackhole_servfail']);self.assertTrue(a['immediate_and_flushed_recovery_passed'])
            self.assertEqual(a['scenario_counts']['cached-recovery']['servfail'],8)
            self.assertEqual(a['capture_pairs']['pending_requests'],16)

    def test_matrix_profile_controls_drops_and_delay_cannot_be_forged(self):
        b=fixture();changes=[]
        for key in ('retries.jsonl','resources.tsv','retry-events.tsv'):
            broken=copy.deepcopy(b);broken[key].pop();changes.append(broken)
        broken=copy.deepcopy(b);broken['retry-profile.tsv'][4]='outbound-msg-retry\t1';changes.append(broken)
        broken=copy.deepcopy(b);broken['diagnostic-capture.log']=['1 packets dropped by kernel'];changes.append(broken)
        broken=copy.deepcopy(b);broken['retry-events.tsv'][5]=broken['retry-events.tsv'][5].replace('\tno\t','\tyes\t');changes.append(broken)
        broken=copy.deepcopy(b);broken['retry-infra.log'][2:3]=['CONTROL\tafter','127.0.0.1@15554 retry.test. retained'];changes.append(broken)
        for index,mutation in ((0,{'name':'evil.test.'}),(0,{'sequence':True}),(1,{'stream':'udp6'}),(4,{'duration_us':13000001})):
            broken=copy.deepcopy(b);s=json.loads(broken['retries.jsonl'][index]);s.update(mutation);broken['retries.jsonl'][index]=json.dumps(s);changes.append(broken)
        broken=copy.deepcopy(b);s=json.loads(broken['retries.jsonl'][1]);s['upstream'][0]['sent']='2026-10-08T23:00:00.100000Z';broken['retries.jsonl'][1]=json.dumps(s);changes.append(broken)
        broken=copy.deepcopy(b);s=json.loads(broken['retries.jsonl'][4]);s['upstream'][0]['action']='reply';broken['retries.jsonl'][4]=json.dumps(s);changes.append(broken)
        for broken in changes:
            with self.assertRaises(ValueError):R.analyze(trace(broken),'retry-5-500')

    def test_delayed_servfail_and_transport_error_are_retained(self):
        b=fixture();s=json.loads(b['retries.jsonl'][1]);s['completed']='2026-10-08T23:00:00.100000Z';s['duration_us']=100000
        s['wire']=B64(struct.pack('!6H',2,0x8182,1,0,0,0)+R.question(s['name']));s['error']='invalid DNS response flags: 8182';s['answer']=''
        b['retries.jsonl'][1]=json.dumps(s)
        s=json.loads(b['retries.jsonl'][6]);s.update(wire=None,error='read-length: EOF',answer='');b['retries.jsonl'][6]=json.dumps(s)
        a=R.analyze(trace(b),'retry-5-500');self.assertEqual(a['errors'],18)
        self.assertEqual(a['scenario_counts']['delay-250']['servfail'],1)
        self.assertFalse(a['immediate_and_flushed_recovery_passed'])

    def test_zero_byte_udp_timeout_stays_a_failure_and_fails_bounded_servfail_gate(self):
        b=fixture();s=json.loads(b['retries.jsonl'][4])
        s.update(wire='',error='read udp4 127.0.0.1:42000->127.0.0.1:15353: i/o timeout')
        b['retries.jsonl'][4]=json.dumps(s)
        a=R.analyze(trace(b),'retry-5-500')
        self.assertEqual(a['errors'],16)
        self.assertEqual(a['scenario_counts']['blackhole']['transport-error'],1)
        self.assertFalse(a['bounded_blackhole_servfail'])
        self.assertFalse(a['all_queries_succeeded'])

    def test_capture_must_match_peer_write_receipts(self):
        b=fixture();cap=base64.b64decode(b['diagnostic.pcap.b64'][0]);b['diagnostic.pcap.b64']=[B64(cap[:-1])]
        with self.assertRaises(ValueError):R.analyze(trace(b),'retry-5-500')
        b=fixture();s=json.loads(b['retries.jsonl'][0]);s['upstream'][0]['response']=s['request'];b['retries.jsonl'][0]=json.dumps(s)
        with self.assertRaises(ValueError):R.analyze(trace(b),'retry-5-500')
        with self.assertRaises(ValueError):R.D.packets(base64.b64decode(fixture()['diagnostic.pcap.b64'][0]))

    def test_wrong_wire_ids_and_discarded_peer_requests_are_rejected(self):
        for mutation in ('id','lost-peer','wrong-flags'):
            b=fixture();s=json.loads(b['retries.jsonl'][0])
            if mutation=='lost-peer':s['upstream']=[]
            else:
                wire=bytearray(base64.b64decode(s['wire']));wire[0 if mutation=='id' else 3]^=1;s['wire']=B64(wire)
            b['retries.jsonl'][0]=json.dumps(s)
            with self.assertRaises(ValueError):R.analyze(trace(b),'retry-5-500')
