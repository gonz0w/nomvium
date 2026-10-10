# SPDX-License-Identifier: BSD-3-Clause
"""Publication progress cannot erase delayed EOF, missing admission or drift."""
import base64
import copy
import hashlib
import importlib.util
import json
import struct
import unittest
from pathlib import Path

SPEC=importlib.util.spec_from_file_location('drain',Path(__file__).resolve().parents[1]/'nsd-drain-report.py')
D=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(D)
SPEC2=importlib.util.spec_from_file_location('cap_test',Path(__file__).with_name('test_nsd_cap_report.py'))
T=importlib.util.module_from_spec(SPEC2);SPEC2.loader.exec_module(T)

def fixture(fail_delayed=True,completed_before=False,exit_closure=False,fail_prompt=False):
    raw={name:[] for name in D.BLOCKS};samples=[];binary=b'unit synthetic trace; not native evidence'
    h=lambda value:hashlib.sha256(value.encode()).hexdigest()
    b64=lambda value:base64.b64encode(value).decode()
    config='server:\n    tcp-timeout: 15\n'
    global_profile={'nsd-version':'NSD version 4.15.2','tcp-timeout':'15','points':'ci','max-polls':'150',
                    'max-raw-bytes':'8388608','max-text-bytes':'16777216','max-total-trace-bytes':'16777216','sequence-seconds':'480',
                    'nsd-config':h(config),'resolver-config':h(config),'zone-1':h(D.zone(1)),'zone-2':h(D.zone(2)),
                    'ktrace-sha256':'a'*64,'kdump-sha256':'b'*64}
    raw.update({'launch-limits':['6144 6144'],'resolver.log':['info: start of service (unbound 1.26.1).'],
                'nsd-drain-profile.tsv':[k+'\t'+v for k,v in global_profile.items()],
                'nsd-drain-nsd.conf':config.splitlines(),'nsd-drain-unbound.conf':config.splitlines(),
                'nsd-drain-zone.1':D.zone(1).splitlines(),'nsd-drain-zone.2':D.zone(2).splitlines()})
    for seq,(mode,profile,round,stream) in enumerate(D.schedule(),1):
        base=(seq-1)*9000000;ident=3000+seq;q=D.N.request(ident);full=T.frame(ident)
        fail=mode=='publish' and (fail_delayed and profile=='delayed' or fail_prompt and profile=='prompt');frame=full[:16384] if fail else full
        delay=5000000 if profile=='delayed' else 0;release=base+1500000+delay;done=release+200000
        end=base+(4200000 if profile=='delayed' else 1400000) if fail else done
        s={'mode':mode,'profile':profile,'round':round,'stream':stream,'sequence':seq,'id':ident,
           'started':T.stamp(base+80000),'sent':T.stamp(base+90000),'pending':T.stamp(base+150000),
           'barrier':T.stamp(base+1200000),'released':T.stamp(release+10000),'completed':T.stamp(done),
           'local':('127.0.0.1' if stream=='tcp4' else '[::1]')+':30001',
           'remote':('127.0.0.1' if stream=='tcp4' else '[::1]')+':15454','receive_buffer':1024,
           'request':b64(q),'prefix':b64(full[:128]),'frame':b64(frame),'generation':0 if fail else 1,
           'error':'read-body: unexpected EOF' if fail else '',
           'fresh_started':T.stamp(done+200000),'fresh_ended':T.stamp(done+250000),
           'fresh_request':b64(struct.pack('!6H',4000+seq,0x100,1,0,0,0)+D.C.QUESTION),
           'fresh_wire':b64(struct.pack('!6H',4000+seq,0x8500,1,1,0,0)+D.C.QUESTION+b'\xc0\x0c'+struct.pack('!HHIH',1,1,0,4)+bytes((192,0,2,20 if mode=='publish' else 10))),
           'fresh_answer':'192.0.2.20' if mode=='publish' else '192.0.2.10','fresh_error':''}
        samples.append(s)
        lines=[T.header(base+100000,'CALL','accept(4,0,0)'),T.header(base+100001,'RET','accept 8')]
        lines+=T.io_call(base+100010,'read',8,struct.pack('!H',len(q)))+T.io_call(base+100015,'read',8,q)
        if completed_before:lines+=T.io_call(base+110000,'writev',8,full)
        else:
            lines+=T.io_call(base+110000,'writev',8,full[:16384])
            if not fail:lines+=T.io_call(release+100000,'write',8,full[16384:])
        if exit_closure and fail:lines+=[T.header(end,'CALL','exit(0)')]
        else:lines+=[T.header(end,'CALL','close(8)'),T.header(end+1,'RET','close 0')]
        events=[base,base+1250000,base+1300000,base+1500000,release,done+50000,done+150000,done+300000]
        token=f'{mode}-{profile}-{stream}-{round}';g=2 if mode=='publish' else 1
        p={'token':token,'reset':'initial' if seq==1 else 'udp-port-unavailable','launch':'121','main':'122','worker':'123','ktrace-before':'0','ktrace-after':'gone' if mode=='publish' else '0',
           'before-disk':'1','before-disk-sha256':global_profile['zone-1'],'after-disk':str(g),'after-disk-sha256':global_profile[f'zone-{g}'],
           'raw-bytes':str(len(binary)),'raw-sha256':hashlib.sha256(binary).hexdigest(),'text-sha256':h('\n'.join(lines)+'\n')}
        if mode=='reject':p['rejected-exit']='1'
        b={name:[] for name in D.TRIAL_FILES}
        b.update({'profile.tsv':[k+'\t'+v for k,v in p.items()],
                  'events.tsv':[k+'\t'+T.stamp(v) for k,v in zip(D.EVENTS,events)],
                  'owner.log':['121 1 _nsd nsd: xfrd (nsd)','122 121 _nsd nsd: main (nsd)','123 122 _nsd nsd: server 1 (nsd)'],
                  'after-owner.log':[] if mode=='publish' else ['123 122 _nsd nsd: server 1 (nsd)'],
                  'reset.log':[] if seq==1 else [';; connection timed out; no servers could be reached'],
                  'native.ktrace.b64':[b64(binary)],'kdump.log':lines,
                  'control.log':['version: 4.15.2','verbosity: 0','ratelimit: 0'] if mode=='status' else [],
                  'validation.log':['[2026-10-10 11:41:09.348] nsd-checkzone[41566]: error: /var/dns-lab-continuity.aBc12345/bad.zone:6: Invalid address in A',
                                    'zone home.arpa. file /var/dns-lab-continuity.aBc12345/bad.zone has 1 errors'] if mode=='reject' else []})
        for stage,generation in (('before',1),('after',g)):
            for kind in ('soa','a'):
                name='home.arpa.' if kind=='soa' else 'router.home.arpa.';rtype=kind.upper()
                value=f'ns.home.arpa. hostmaster.home.arpa. {2026100800+generation} 60 60 86400 120' if kind=='soa' else f'192.0.2.{generation*10}'
                b[stage+'-'+kind+'.log']=[';; status: NOERROR,',';; flags: qr aa rd; ANSWER: 1,',f'{name} 0 IN {rtype} {value}']
        raw.update({f'nsd-drain/{seq}/{name}':lines for name,lines in b.items()})
    raw['nsd-drain.jsonl']=[json.dumps(s) for s in samples]
    return raw

def text(raw):
    receipts={'rc-subr-sha256':'a'*64,'installed-login-conf-sha256':'b'*64,'resolver-pid':'124',
              'kernel-maxfiles':'7030','daemon-login-class':'dns_lab_continuity','outgoing-range':'4096','nsd-sha256':'c'*64}
    result='\n'.join('RESEARCH\t'+k+'\t'+v for k,v in receipts.items())+'\n'
    for name,lines in raw.items():result+='BEGIN\t'+name+'\n'+'\n'.join(lines)+('\n' if lines else '')+'END\t'+name+'\n'
    return result

def rehash(raw,seq):
    name=f'nsd-drain/{seq}/profile.tsv';p=D.tsv(raw[name]);p['text-sha256']=hashlib.sha256(('\n'.join(raw[f'nsd-drain/{seq}/kdump.log'])+'\n').encode()).hexdigest()
    raw[name]=[k+'\t'+v for k,v in p.items()]

class NSDDrainTests(unittest.TestCase):
    def test_native_rejection_diagnostic_without_bad_token(self):
        good=fixture();lines=good['nsd-drain/33/validation.log']
        self.assertNotIn('NOT_A_VALID_IP','\n'.join(lines));D.rejected_candidate(lines)
        for bad in ([lines[0]],['invalid address NOT_A_VALID_IP'],
                    [lines[0].replace('nsd-checkzone','other'),lines[1]],
                    [lines[0].replace(':6:',':7:'),lines[1]],
                    [lines[0].replace('in A','in AAAA'),lines[1]],
                    [lines[0],lines[1].replace('bad.zone','other.zone')],
                    [lines[0],lines[1].replace('1 errors','2 errors')]):
            with self.subTest(diagnostic=bad):
                raw=copy.deepcopy(good);raw['nsd-drain/33/validation.log']=bad
                with self.assertRaises(ValueError):D.analyze(text(raw))

    def test_prompt_errors_fail_continuity_even_with_fresh_recovery(self):
        a=D.analyze(text(fixture(fail_prompt=True)))
        self.assertTrue(a['prompt_publication_admission_coverage']);self.assertFalse(a['prompt_publication_continuity'])
        self.assertTrue(a['fresh_recovery_passed']);self.assertEqual(a['all_errors_retained'],16)

    def test_delayed_eof_kept_separate_from_prompt_gate(self):
        a=D.analyze(text(fixture()))
        self.assertTrue(a['characterization_complete']);self.assertEqual(len(a['trials']),48)
        self.assertTrue(a['prompt_publication_admission_coverage']);self.assertTrue(a['prompt_publication_continuity'])
        self.assertTrue(a['prompt_control_continuity']);self.assertEqual(a['delayed_errors'],8);self.assertEqual(a['all_errors_retained'],8)
        self.assertTrue(a['fresh_recovery_passed'])

    def test_process_exit_closes_lifetime_without_invented_close_return(self):
        a=D.analyze(text(fixture(exit_closure=True)));exits=[r for r in a['trials'] if r['closure']=='process-exit']
        self.assertEqual(len(exits),8);self.assertTrue(all('closed_us' not in r for r in exits))

    def test_missing_or_already_completed_publication_is_not_admission(self):
        raw=fixture(completed_before=True);a=D.analyze(text(raw));self.assertFalse(a['prompt_publication_admission_coverage'])
        self.assertFalse(a['prompt_publication_continuity'])
        raw=fixture();raw['nsd-drain.jsonl'].pop()
        with self.assertRaises(ValueError):D.analyze(text(raw))

    def test_wrong_worker_ownership_or_trace_integrity_rejected(self):
        good=fixture()
        for key,lines in (('owner.log',['121 1 _nsd nsd: xfrd (nsd)','122 1 _nsd nsd: main (nsd)','123 122 _nsd nsd: server 1 (nsd)']),
                          ('after-owner.log',['124 122 _nsd nsd: server 1 (nsd)']),('watch.log',['polls']),
                          ('kdump.log',[line.replace('123/123','124/123') for line in good['nsd-drain/1/kdump.log']])):
            raw=copy.deepcopy(good);raw['nsd-drain/1/'+key]=lines;rehash(raw,1)
            with self.assertRaises(ValueError):D.analyze(text(raw))

    def test_disk_served_and_fresh_generations_cannot_disagree(self):
        good=fixture()
        for key,lines in (('after-soa.log',[';; status: NOERROR,',';; flags: qr aa rd; ANSWER: 1,','home.arpa. 0 IN SOA ns.home.arpa. hostmaster.home.arpa. 2026100801 60 60 86400 120']),
                          ('after-a.log',[';; status: NOERROR,',';; flags: qr aa rd; ANSWER: 1,','router.home.arpa. 0 IN A 192.0.2.10'])):
            raw=copy.deepcopy(good);raw['nsd-drain/17/'+key]=lines
            with self.assertRaises(ValueError):D.analyze(text(raw))
        for key,value in (('fresh_answer','192.0.2.10'),('generation',True),('error',[]),('receive_buffer',True)):
            raw=copy.deepcopy(good);s=json.loads(raw['nsd-drain.jsonl'][16]);s[key]=value;raw['nsd-drain.jsonl'][16]=json.dumps(s)
            with self.assertRaises(ValueError):D.analyze(text(raw))

    def test_short_delayed_barrier_and_missing_control_rejected(self):
        good=fixture()
        raw=copy.deepcopy(good);lines=raw['nsd-drain/9/events.tsv'];lines[4]='RELEASE\t'+T.stamp(8*9000000+6499999)
        with self.assertRaises(ValueError):D.analyze(text(raw))
        raw=copy.deepcopy(good);raw['nsd-drain/1/events.tsv'].pop(1)
        with self.assertRaises(ValueError):D.analyze(text(raw))

    def test_partial_wire_is_not_padded_or_promoted_to_success(self):
        raw=fixture();s=json.loads(raw['nsd-drain.jsonl'][24]);partial=base64.b64decode(s['frame'])
        self.assertEqual(len(partial),16384);self.assertGreater(D.wire_prefix(partial,s['id'])[1],0)
        s['frame']=base64.b64encode(partial+b'\0'*39700).decode();raw['nsd-drain.jsonl'][24]=json.dumps(s)
        with self.assertRaises(ValueError):D.analyze(text(raw))

    def test_trace_missing_request_close_or_unsupported_duplication_rejected(self):
        good=fixture()
        for lines in (good['nsd-drain/1/kdump.log'][:2]+good['nsd-drain/1/kdump.log'][10:],
                      good['nsd-drain/1/kdump.log'][:-2],
                      good['nsd-drain/1/kdump.log'][:10]+[T.header(105000,'CALL','fcntl(8,0,0)'),T.header(105001,'RET','fcntl 9')]+good['nsd-drain/1/kdump.log'][10:]):
            raw=copy.deepcopy(good);raw['nsd-drain/1/kdump.log']=lines;rehash(raw,1)
            with self.assertRaises(ValueError):D.analyze(text(raw))

    def test_ambiguous_write_never_passes_prompt_publication(self):
        raw=fixture();seq=17;base=(seq-1)*9000000;lines=raw[f'nsd-drain/{seq}/kdump.log'];lines[13]=T.header(base+1200000,'RET','writev 16384');rehash(raw,seq)
        a=D.analyze(text(raw));self.assertFalse(a['prompt_publication_admission_coverage']);self.assertEqual(a['trials'][16]['classification'],'ambiguous-write-at-barrier')

if __name__=='__main__':unittest.main()
