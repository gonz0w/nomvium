# SPDX-License-Identifier: BSD-3-Clause
"""TCP admission and partial response progress cannot borrow another lifetime."""
import base64
import copy
import hashlib
import importlib.util
import json
import struct
import unittest
from datetime import datetime, timezone
from pathlib import Path

SPEC=importlib.util.spec_from_file_location('cap',Path(__file__).resolve().parents[1]/'nsd-cap-report.py')
N=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(N)
EPOCH=1791500000

def stamp(us):
    d=datetime.fromtimestamp(EPOCH+us//1000000,timezone.utc)
    return d.strftime('%Y-%m-%dT%H:%M:%S')+f'.{us%1000000:06d}Z'

def frame(ident):
    w=struct.pack('!6H',ident,0x8500,1,2000,0,0)+N.QUESTION
    for i in range(1,2001):
        w+=b'\xc0\x0c'+struct.pack('!HHIH',28,1,0,16)+b'\x20\x01\x0d\xb8\0\x01'+b'\0'*8+struct.pack('!H',i)
    return struct.pack('!H',len(w))+w

def header(us,kind,body):return f'123/123 nsd {EPOCH+us//1000000}.{us%1000000:06d} {kind} {body}'

def io_call(us,name,fd,data,result=None):
    direction='read' if name=='read' else 'wrote'
    return [header(us,'CALL',f'{name}({fd},0,{len(data)})'),header(us+1,'GIO',f'fd {fd} {direction} {len(data)} bytes'),
            '\t'+data[:128].hex(' '),header(us+2,'RET',f'{name} {len(data) if result is None else result}')]

def fixture(completed=False):
    samples=[];lines=[];events=[]
    for index,stream in enumerate(('tcp4','tcp6')):
        base=index*3000000;q=N.request(1001+index);f=frame(1001+index)
        b64=lambda data:base64.b64encode(data).decode()
        samples.append({'stream':stream,'id':1001+index,'started':stamp(base+80000),'sent':stamp(base+90000),
                        'pending':stamp(base+150000),'barrier':stamp(base+1200000),'released':stamp(base+1250000),
                        'completed':stamp(base+1260000),'local':('127.0.0.1' if index==0 else '[::1]')+':30001',
                        'remote':('127.0.0.1' if index==0 else '[::1]')+':15454','receive_buffer':1024,
                        'request':b64(q),'prefix':b64(f[:128]),'frame':b64(f),'generation':1,'error':''})
        lines.extend([header(base+100000,'CALL','accept(4,0,0)'),header(base+100001,'RET','accept 8')])
        lines.extend(io_call(base+100010,'read',8,struct.pack('!H',len(q))))
        lines.extend(io_call(base+100015,'read',8,q))
        if completed:lines.extend(io_call(base+110000,'writev',8,f))
        else:
            lines.extend(io_call(base+110000,'writev',8,f[:16384]))
            lines.extend(io_call(base+1251000,'write',8,f[16384:]))
        lines.extend([header(base+1300000,'CALL','close(8)'),header(base+1300001,'RET','close 0')])
        events.extend([stream+'\tCONTROL_STARTED\t'+stamp(base+1220000),stream+'\tCONTROL_COMPLETED\t'+stamp(base+1230000)])
    return samples,lines,events

def trace(samples=None,lines=None,events=None):
    default=fixture();samples=default[0] if samples is None else samples;lines=default[1] if lines is None else lines;events=default[2] if events is None else events
    decoded='\n'.join(lines)+'\n';binary=b'unit synthetic binary; no native support claim'
    zone=N.S.D.A.zone(1)+''.join(f'bulk IN AAAA 2001:db8:1::{i:x}\n' for i in range(1,2001))
    config='server:\n    tcp-timeout: 15\n'
    h=lambda text:hashlib.sha256(text.encode()).hexdigest()
    profile={'nsd-version':'NSD version 4.15.2','tcp-timeout':'15','launch':'121','master':'122','worker':'123',
             'nsd-config':h(config),'resolver-config':h(config),'zone':h(zone),'points':'ci','max-polls':'150',
             'max-raw-bytes':'8388608','max-text-bytes':'16777216','ktrace-sha256':'a'*64,'kdump-sha256':'b'*64,
             'net.inet.tcp.sendspace':'16384','net.inet.tcp.recvspace':'16384','ktrace-before':'0x0','ktrace-after':'0x0',
             'net.inet.tcp.sendspace-exit':'0','net.inet.tcp.recvspace-exit':'0',
             'raw-bytes':str(len(binary)),'raw-sha256':hashlib.sha256(binary).hexdigest(),'text-sha256':h(decoded)}
    raw={name:[] for name in N.BLOCKS}
    raw.update({'launch-limits':['6144 6144'],'resolver.log':['info: start of service (unbound 1.26.1).'],
                'nsd-cap.jsonl':[json.dumps(s) for s in samples],'nsd-cap.ktrace.b64':[base64.b64encode(binary).decode()],
                'nsd-cap-profile.tsv':[key+'\t'+value for key,value in profile.items()],
                'nsd-cap-owner.log':['OWNER\tbefore','121 1 _nsd nsd: xfrd (nsd)','122 121 _nsd nsd: main (nsd)','123 122 _nsd nsd: server 1 (nsd)',
                                     'OWNER\tafter','121 1 _nsd nsd: xfrd (nsd)','122 121 _nsd nsd: main (nsd)','123 122 _nsd nsd: server 1 (nsd)'],
                'nsd-cap-events.tsv':events,'nsd-cap-kdump.log':lines,'nsd-cap-zone':zone.splitlines(),
                'nsd-cap-nsd.conf':config.splitlines(),'nsd-cap-unbound.conf':config.splitlines(),
                'nsd-cap-soa.log':['home.arpa. 120 IN SOA ns.home.arpa. hostmaster.home.arpa. 2026100801 60 60 86400 120'],
                'nsd-cap-direct.log':['router.home.arpa. 0 IN A 192.0.2.10']})
    receipts={'rc-subr-sha256':'a'*64,'installed-login-conf-sha256':'b'*64,'resolver-pid':'124',
              'kernel-maxfiles':'7030','daemon-login-class':'dns_lab_continuity','outgoing-range':'4096','nsd-sha256':'c'*64}
    text='\n'.join('RESEARCH\t'+k+'\t'+v for k,v in receipts.items())+'\n'
    for name,value in raw.items():text+='BEGIN\t'+name+'\n'+'\n'.join(value)+('\n' if value else '')+'END\t'+name+'\n'
    return text

class NSDCapabilityTests(unittest.TestCase):
    def test_unavailable_sysctls_require_exact_failure_receipts(self):
        good=trace();diagnostics=[]
        for key in ('net.inet.tcp.sendspace','net.inet.tcp.recvspace'):
            good=good.replace(key+'\t16384',key+'\tunavailable').replace(key+'-exit\t0',key+'-exit\t1')
            diagnostics.append(key+'\tsysctl: fourth level name '+key.rsplit('.',1)[1]+' in '+key+' is invalid')
        good=good.replace('BEGIN\tnsd-cap-sysctl.log\n','BEGIN\tnsd-cap-sysctl.log\n'+'\n'.join(diagnostics)+'\n')
        a=N.analyze(good)
        self.assertEqual(a['unavailable_tcp_sysctls'],['net.inet.tcp.sendspace','net.inet.tcp.recvspace'])
        self.assertFalse(a['server_socket_buffer_observed'])
        zero_exit=good.replace('\tunavailable','\t').replace('-exit\t1','-exit\t0')
        self.assertEqual(N.analyze(zero_exit)['unavailable_tcp_sysctls'],a['unavailable_tcp_sysctls'])
        with self.assertRaises(ValueError):N.analyze(zero_exit.replace(diagnostics[0]+'\n',''))
        for bad in (good.replace('sendspace-exit\t1','sendspace-exit\t0'),
                    good.replace('sendspace\tunavailable','sendspace\t'),
                    good.replace(diagnostics[0]+'\n',''),good.replace(' is invalid',' failed'),
                    good.replace('recvspace-exit\t1','recvspace-exit\t2'),
                    good.replace(diagnostics[0],diagnostics[0]+'\n'+diagnostics[0])):
            with self.assertRaises(ValueError):N.analyze(bad)

    def test_sample_types_cannot_promote_boolean_generation_or_empty_error_container(self):
        for key,value in (('generation',True),('error',[]),('error',None),('receive_buffer',True)):
            samples,_,_=fixture();samples[0][key]=value
            with self.assertRaises(ValueError):N.analyze(trace(samples=samples))

    def test_two_complete_requests_unfinished_at_barrier_and_fd_reuse(self):
        a=N.analyze(trace());self.assertTrue(a['unfinished_answer_coverage'])
        self.assertEqual([x['descriptor_generation'] for x in a['lifetimes']],[1,2])
        self.assertEqual([x['completed_bytes_before_barrier'] for x in a['lifetimes']],[16384,16384])

    def test_paused_client_with_completed_server_writes_is_not_coverage(self):
        samples,lines,events=fixture(completed=True);a=N.analyze(trace(samples,lines,events))
        self.assertFalse(a['unfinished_answer_coverage'])
        self.assertTrue(all(x['classification']=='server-response-completed' for x in a['lifetimes']))

    def test_spanning_and_unsuccessful_writes_keep_ambiguous_progress(self):
        samples,lines,_=fixture()
        # Move the first write return across the barrier without moving GIO.
        lines[13]=header(1200000,'RET','writev 16384')
        a=N.tcp_lifetimes(N.S.decode(lines,123,process_name='nsd'),samples)
        self.assertEqual(a[0]['classification'],'ambiguous-write-at-barrier')
        samples,lines,_=fixture()
        extra=io_call(200000,'write',8,b'x','-1 errno 14');lines[14:14]=extra
        a=N.tcp_lifetimes(N.S.decode(lines,123,process_name='nsd'),samples)
        self.assertEqual(a[0]['classification'],'ambiguous-write-at-barrier')

    def test_wrong_worker_threads_request_or_progress_rejected(self):
        samples,lines,_=fixture()
        for changed in ([l.replace('123/123','124/123') for l in lines],
                        [l.replace('123/123','123/124') if '1791500003.' in l else l for l in lines],
                        lines[:10]+lines[14:],lines[:-2]):
            with self.assertRaises(ValueError):N.tcp_lifetimes(N.S.decode(changed,123,process_name='nsd'),samples)
        broken=copy.deepcopy(samples);broken[0]['request']=broken[1]['request']
        with self.assertRaises(ValueError):N.tcp_lifetimes(N.S.decode(lines,123,process_name='nsd'),broken)

    def test_frame_semantics_and_bounded_raw_fragments(self):
        good=frame(1001);self.assertEqual(N.bulk_frame(good,1001),1)
        for offset in (0,4,8,34,36,40,44,len(good)-1):
            bad=bytearray(good);bad[offset]^=1
            with self.assertRaises(ValueError):N.bulk_frame(bad,1001)
        duplicate=bytearray(good);duplicate[-16:]=duplicate[-44:-28]
        for bad in (good[:-1],good+b'x',duplicate):
            with self.assertRaises(ValueError):N.bulk_frame(bad,1001)

    def test_missing_barriers_nonlocal_endpoints_false_ownership_and_hashes(self):
        good=trace()
        for bad in (good.replace('OWNER\tafter','OWNER\tbefore'),good.replace('server 1 (nsd)','xfrd (nsd)'),
                    good.replace('ktrace-after\t0x0','ktrace-after\t0x3'),good.replace('CONTROL_STARTED','CONTROL_COMPLETED'),
                    good.replace('net.inet.tcp.sendspace\t16384','net.inet.tcp.sendspace\t0'),
                    good.replace('router.home.arpa. 0 IN A 192.0.2.10','router.home.arpa. 0 IN A 192.0.2.20'),
                    good.replace('bulk IN AAAA 2001:db8:1::1\n','bulk IN AAAA 2001:db8:1::2\n')):
            with self.assertRaises(ValueError):N.analyze(bad)
        samples,_,_=fixture();samples[0]['local']='192.0.2.10:30001'
        with self.assertRaises(ValueError):N.analyze(trace(samples=samples))

    def test_old_decoder_remains_process_strict_and_nsd_opt_in(self):
        _,lines,_=fixture()
        with self.assertRaises(ValueError):N.S.decode(lines,123)
        with self.assertRaises(ValueError):N.S.decode(lines,123,process_name='sshd')
        self.assertGreater(N.S.decode(lines,123,process_name='nsd')['records'],0)

    def test_launched_xfrd_pid_is_not_the_serving_worker_parent(self):
        good=trace()
        for bad in (good.replace('122 121 _nsd nsd: main','122 1 _nsd nsd: main'),
                    good.replace('123 122 _nsd nsd: server','123 121 _nsd nsd: server')):
            with self.assertRaisesRegex(ValueError,'ancestry'):N.analyze(bad)

    def test_boundary_thread_and_malformed_fcntl_are_rejected(self):
        samples,lines,_=fixture()
        edge=header(1,'RET','kevent 1').replace('123/123','123/124')
        with self.assertRaisesRegex(ValueError,'threads'):
            N.tcp_lifetimes(N.S.decode([edge]+lines,123,process_name='nsd'),samples)
        malformed=[header(105000,'CALL','fcntl(8)'),header(105001,'RET','fcntl 0')]
        with self.assertRaisesRegex(ValueError,'descriptor'):
            N.tcp_lifetimes(N.S.decode(lines[:10]+malformed+lines[10:],123,process_name='nsd'),samples)

if __name__=='__main__':unittest.main()
