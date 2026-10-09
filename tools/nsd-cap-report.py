# SPDX-License-Identifier: BSD-3-Clause
"""Owned-worker TCP capability; no publication or connection-continuity claim."""
import base64
import hashlib
import importlib.util
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path

SPEC=importlib.util.spec_from_file_location('syscall',Path(__file__).with_name('syscall-diagnostic-report.py'))
S=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(S)
C=S.D.A.CONTINUITY
CASES=('service-login-class','nsd-cap-trials','nsd-cap-cleanup')
BLOCKS=('launch-limits','resolver.log','nsd/nsd.log','nsd-cap.jsonl','nsd-cap.ktrace.b64',
        'nsd-cap-profile.tsv','nsd-cap-sysctl.log','nsd-cap-owner.log','nsd-cap-selection.log','nsd-cap-events.tsv','nsd-cap-kdump.log',
        'nsd-cap-decode.log','nsd-cap-watch.log','nsd-cap-probe.log','nsd-cap-zone',
        'nsd-cap-nsd.conf','nsd-cap-unbound.conf','nsd-cap-control.log','nsd-cap-validation.log',
        'nsd-cap-soa.log','nsd-cap-direct.log')
QUESTION=b'\x04bulk\x04home\x04arpa\x00\x00\x1c\x00\x01'
FIELDS={'stream','id','started','sent','pending','barrier','released','completed','local','remote',
        'receive_buffer','request','prefix','frame','generation','error'}

def stamp(value):
    if not isinstance(value,str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}\.[0-9]{1,9}Z',value):
        raise ValueError('invalid subsecond barrier')
    d=datetime.fromisoformat(value);epoch=datetime(1970,1,1,tzinfo=timezone.utc)
    delta=d-epoch
    return (delta.days*86400+delta.seconds)*1000000+delta.microseconds

def decode64(value):
    if not isinstance(value,str):raise ValueError('missing raw wire')
    return base64.b64decode(value,validate=True)

def request(ident):return struct.pack('!6H',ident,0x100,1,0,0,0)+QUESTION

def unique_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError('duplicate capability JSON key')
        result[key]=value
    return result

def bulk_frame(frame,ident):
    if len(frame)<14 or len(frame)>65537 or int.from_bytes(frame[:2],'big')!=len(frame)-2:
        raise ValueError('invalid bulk TCP frame')
    w=frame[2:]
    if struct.unpack('!6H',w[:12])!=(ident,0x8500,1,2000,0,0) or w[12:32]!=QUESTION:
        raise ValueError('invalid bulk response header')
    off=32;seen=set();generation=None
    for _ in range(2000):
        if w[off:off+2]==b'\xc0\x0c':off+=2
        elif w[off:off+16]==QUESTION[:-4]:off+=16
        else:raise ValueError('invalid bulk owner')
        if w[off:off+10]!=struct.pack('!HHIH',28,1,0,16) or off+26>len(w):raise ValueError('invalid bulk RR')
        ip=w[off+10:off+26];n=int.from_bytes(ip[14:],'big')
        if (ip[:5]!=b'\x20\x01\x0d\xb8\0' or ip[5] not in (1,2) or ip[6:14]!=b'\0'*8
                or n not in range(1,2001) or n in seen or generation not in (None,ip[5])):
            raise ValueError('invalid bulk RRset')
        generation=ip[5];seen.add(n);off+=26
    if off!=len(w):raise ValueError('trailing bulk bytes')
    return generation

def tcp_lifetimes(trace,samples):
    if len(trace['observed_threads'])!=1:
        raise ValueError('multiple worker syscall threads')
    opened={};lifetimes=[];generations={}
    for c in trace['calls']:
        if c['name'] in ('dup','dup2','dup3','closefrom','fork','vfork'):
            raise ValueError('unsupported TCP lifetime operation')
        if c['name'] in ('accept','accept4') and re.fullmatch('[0-9]+',c['result']):
            fd=int(c['result'])
            if fd>=6144 or fd in opened:raise ValueError('invalid accepted descriptor')
            generations[fd]=generations.get(fd,0)+1
            opened[fd]={'fd':fd,'generation':generations[fd],'accepted_us':c['finished_us'],'calls':[]}
        else:
            first=c['args'].split(',')[0]
            fd=int(first) if first.isdigit() else -1
            if fd not in opened:continue
            if c['name']=='fcntl' and not re.fullmatch(r'[0-9]+,(3|4),[^\n]+',c['args']):
                raise ValueError('unsupported TCP descriptor duplication')
            opened[fd]['calls'].append(c)
            if c['name']=='close' and c['result']=='0':
                lifetime=opened.pop(fd);lifetime['closed_us']=c['finished_us'];lifetimes.append(lifetime)
    if opened:raise ValueError('unclosed accepted TCP lifetime')
    used=set();results=[]
    for sample in samples:
        q=decode64(sample['request']);frame=decode64(sample['frame']);barrier=stamp(sample['barrier'])
        matches=[]
        for index,life in enumerate(lifetimes):
            reads=[c for c in life['calls'] if c['name'] in S.IO_READ]
            data=b''.join(i['wire'] for c in reads for i in c['io'] if i['completed'])
            if data==struct.pack('!H',len(q))+q:matches.append((index,life,reads))
        if len(matches)!=1 or matches[0][0] in used:raise ValueError('ambiguous complete request lifetime')
        index,life,reads=matches[0];used.add(index)
        if (any(i['bytes']!=len(i['wire']) or not i['completed'] for c in reads for i in c['io'])
                or any(c['result']!='0' and not re.fullmatch('[0-9]+',c['result']) for c in reads)
                or any(c['finished_us']>=barrier for c in reads if c['io'])):
            raise ValueError('incomplete or late TCP request read')
        offset=before=0;ambiguous=False;writes=[]
        for c in life['calls']:
            if c['name'] not in S.IO_WRITE:continue
            if c['started_us']<=barrier<=c['finished_us']:ambiguous=True
            for i in c['io']:
                if not i['completed']:
                    if c['started_us']<=barrier:ambiguous=True
                    continue
                if i['wire']!=frame[offset:offset+len(i['wire'])] or offset+i['bytes']>len(frame):
                    raise ValueError('TCP response progress disagrees with wire')
                offset+=i['bytes']
                if c['finished_us']<barrier:before+=i['bytes']
            writes.append({'started_us':c['started_us'],'finished_us':c['finished_us'],
                           'result':c['result'],'bytes':sum(i['bytes'] for i in c['io'] if i['completed'])})
        if offset!=len(frame):raise ValueError('missing completed server response bytes')
        if ambiguous:classification='ambiguous-write-at-barrier'
        elif before==len(frame):classification='server-response-completed'
        elif before>=14:classification='processed-query-unfinished-response'
        else:classification='complete-request-consumed'
        results.append({'stream':sample['stream'],'id':sample['id'],'fd':life['fd'],
                        'descriptor_generation':life['generation'],'accepted_us':life['accepted_us'],
                        'closed_us':life['closed_us'],'request_read_completed_us':max(c['finished_us'] for c in reads if c['io']),
                        'barrier_us':barrier,'frame_bytes':len(frame),'completed_bytes_before_barrier':before,
                        'classification':classification,'writes':writes})
    if len(lifetimes)!=len(samples):raise ValueError('unexpected TCP connections')
    return results

def analyze(text):
    if len(text.encode())>40*1024*1024:raise ValueError('oversized capability evidence')
    raw=C.blocks(text,BLOCKS);receipts=C.verify_receipts(text)
    p=dict(line.split('\t') for line in raw['nsd-cap-profile.tsv'])
    required={'nsd-version','tcp-timeout','launch','master','worker','nsd-config','resolver-config','zone','points',
              'max-polls','max-raw-bytes','max-text-bytes','ktrace-sha256','kdump-sha256',
              'net.inet.tcp.sendspace','net.inet.tcp.recvspace','ktrace-before','ktrace-after',
              'net.inet.tcp.sendspace-exit','net.inet.tcp.recvspace-exit',
              'raw-bytes','raw-sha256','text-sha256'}
    if (set(p)!=required or len(raw['nsd-cap-profile.tsv'])!=len(required) or p['nsd-version']!='NSD version 4.15.2'
            or p['tcp-timeout']!='15' or p['points']!='ci' or p['max-polls']!='150'
            or p['max-raw-bytes']!='8388608' or p['max-text-bytes']!='16777216'
            or not re.fullmatch('[1-9][0-9]*',p['worker']) or not re.fullmatch('[1-9][0-9]*',p['master'])
            or not re.fullmatch('[1-9][0-9]*',p['launch']) or len({p['launch'],p['master'],p['worker']})!=3
            or int(p['ktrace-before'],0)!=0 or int(p['ktrace-after'],0)!=0):
        raise ValueError('invalid worker tracing profile')
    for key in ('ktrace-sha256','kdump-sha256'):
        if not re.fullmatch('[0-9a-f]{64}',p[key]):raise ValueError('missing native tool hash')
    diagnostics=[];unavailable=[]
    for key in ('net.inet.tcp.sendspace','net.inet.tcp.recvspace'):
        # OpenBSD's name lookup can print an invalid-name diagnostic yet exit 0.
        # Retain that raw empty value; only the exact diagnostic establishes absence.
        if (p[key],p[key+'-exit']) in (('unavailable','1'),('','0')):
            diagnostics.append(key+'\tsysctl: fourth level name '+key.rsplit('.',1)[1]+' in '+key+' is invalid')
            unavailable.append(key)
        elif p[key+'-exit']!='0' or not p[key].isdigit() or not 1<=int(p[key])<=16777216:
            raise ValueError('invalid native TCP setting')
    if raw['nsd-cap-sysctl.log']!=diagnostics:raise ValueError('invalid native TCP setting diagnostics')
    binary=decode64(''.join(raw['nsd-cap.ktrace.b64']));decoded='\n'.join(raw['nsd-cap-kdump.log'])+'\n'
    if (not 0<len(binary)<8388608 or len(binary)!=int(p['raw-bytes']) or len(decoded.encode())>=16777216
            or hashlib.sha256(binary).hexdigest()!=p['raw-sha256'] or hashlib.sha256(decoded.encode()).hexdigest()!=p['text-sha256']):
        raise ValueError('invalid worker trace integrity')
    for name,key in (('nsd-cap-nsd.conf','nsd-config'),('nsd-cap-unbound.conf','resolver-config'),('nsd-cap-zone','zone')):
        if hashlib.sha256(('\n'.join(raw[name])+'\n').encode()).hexdigest()!=p[key]:raise ValueError('capability file hash mismatch')
    expected_zone=S.D.A.zone(1)+''.join(f'bulk IN AAAA 2001:db8:1::{i:x}\n' for i in range(1,2001))
    if '\n'.join(raw['nsd-cap-zone'])+'\n'!=expected_zone:raise ValueError('unexpected synthetic bulk zone')
    for name in ('nsd-cap-decode.log','nsd-cap-watch.log','nsd-cap-probe.log'):
        if raw[name]:raise ValueError('trace/probe guard or decode failure')
    if raw['launch-limits']!=['6144 6144'] or sum('info: start of service (unbound ' in l for l in raw['resolver.log'])!=1:
        raise ValueError('launcher/restart failure')
    owners=raw['nsd-cap-owner.log']
    if len(owners)!=8 or owners[0]!='OWNER\tbefore' or owners[4]!='OWNER\tafter':raise ValueError('missing ownership receipts')
    for offset in (0,4):
        root=owners[offset+1].split();main=owners[offset+2].split();worker=owners[offset+3].split()
        if (len(root)!=6 or root[0]!=p['launch'] or root[2:]!=['_nsd','nsd:','xfrd','(nsd)']
                or main!=[p['master'],p['launch'],'_nsd','nsd:','main','(nsd)']
                or worker!=[p['worker'],p['master'],'_nsd','nsd:','server','1','(nsd)']):raise ValueError('invalid worker ancestry')
    samples=[json.loads(l,object_pairs_hook=unique_object) for l in raw['nsd-cap.jsonl']]
    events=raw['nsd-cap-events.tsv']
    if len(samples)!=2 or len(events)!=4:raise ValueError('missing capability trial/barrier')
    for index,(sample,stream) in enumerate(zip(samples,('tcp4','tcp6'))):
        if set(sample)!=FIELDS or sample['stream']!=stream or type(sample['id']) is not int or sample['id']!=1001+index:
            raise ValueError('invalid capability sample')
        if (sample['error']!='' or type(sample['generation']) is not int or sample['generation']!=1
                or type(sample['receive_buffer']) is not int or not 1<=sample['receive_buffer']<=65536):
            raise ValueError('failed capability response/buffer')
        if decode64(sample['request'])!=request(sample['id']):raise ValueError('wrong capability query')
        frame=decode64(sample['frame']);prefix=decode64(sample['prefix'])
        if len(prefix)!=128 or frame[:128]!=prefix or bulk_frame(frame,sample['id'])!=1:raise ValueError('wrong bulk response/prefix')
        expected='127.0.0.1' if stream=='tcp4' else '[::1]'
        if (sample['remote']!=expected+':15454' or not re.fullmatch(re.escape(expected)+r':[1-9][0-9]{0,4}',sample['local'])
                or int(sample['local'].rsplit(':',1)[1])>65535):raise ValueError('non-loopback capability socket')
        times=[stamp(sample[k]) for k in ('started','sent','pending','barrier','released','completed')]
        e=[l.split('\t') for l in events[index*2:index*2+2]]
        if (any(len(row)!=3 for row in e) or [row[:2] for row in e]!=[[stream,'CONTROL_STARTED'],[stream,'CONTROL_COMPLETED']]
                or times!=sorted(times) or not times[3]<stamp(e[0][2])<=stamp(e[1][2])<times[4]
                or times[-1]-times[0]>15000000 or times[3]-times[2]<900000):raise ValueError('invalid capability chronology')
    if (not re.search(r'home\.arpa\.\s+[0-9]+\s+IN\s+SOA\s+ns\.home\.arpa\.\s+hostmaster\.home\.arpa\.\s+2026100801\b','\n'.join(raw['nsd-cap-soa.log']))
            or not re.search(r'router\.home\.arpa\.\s+0\s+IN\s+A\s+192\.0\.2\.10\b','\n'.join(raw['nsd-cap-direct.log']))):raise ValueError('missing fresh recovery generation')
    trace=S.decode(raw['nsd-cap-kdump.log'],int(p['worker']),process_name='nsd')
    lifetimes=tcp_lifetimes(trace,samples)
    return {'capability_characterization_complete':True,'all_queries_succeeded':True,
            'unfinished_answer_coverage':all(l['classification']=='processed-query-unfinished-response' for l in lifetimes),
            'lifetimes':lifetimes,'trace_records':trace['records'],'profile':p,'receipts':receipts,
            'unavailable_tcp_sysctls':unavailable,'server_socket_buffer_observed':False,
            'scope':'Two status-only TCP trials, one owned worker. No publication, drain timing or native continuity acceptance.'}
