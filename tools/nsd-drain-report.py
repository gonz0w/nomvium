# SPDX-License-Identifier: BSD-3-Clause
"""Bounded NSD publication experiment: completeness, admission and continuity differ."""
import hashlib
import importlib.util
import json
import re
import struct
from pathlib import Path

SPEC=importlib.util.spec_from_file_location('cap',Path(__file__).with_name('nsd-cap-report.py'))
N=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(N)
C=N.C
CASES=('service-login-class','nsd-drain-trials','nsd-drain-cleanup')
TRIAL_FILES=('profile.tsv','events.tsv','owner.log','after-owner.log','reset.log','native.ktrace.b64','kdump.log',
             'decode.log','watch.log','control.log','validation.log','before-soa.log','before-a.log','after-soa.log','after-a.log')
BLOCKS=('launch-limits','resolver.log','nsd/nsd.log','nsd-drain.jsonl','nsd-drain-profile.tsv',
        'nsd-drain-nsd.conf','nsd-drain-unbound.conf','nsd-drain-zone.1','nsd-drain-zone.2',
        'nsd-drain-validation.1','nsd-drain-validation.2','nsd-drain-probe.log')+tuple(
            f'nsd-drain/{i}/{name}' for i in range(1,49) for name in TRIAL_FILES)
FIELDS=N.FIELDS|{'mode','profile','round','sequence','fresh_started','fresh_ended','fresh_request','fresh_wire','fresh_answer','fresh_error'}
EVENTS=('TRIAL_STARTED','CONTROL_STARTED','CONTROL_COMPLETED','FRESH_STATE_OBSERVED','RELEASE','RESPONSE_DONE','TRACE_STOPPED','TRIAL_DONE')

def schedule():
    return [(mode,profile,round,stream) for mode in ('status','publish','reject')
            for profile in ('prompt','delayed') for round in range(1,5) for stream in ('tcp4','tcp6')]

def zone(generation):
    return N.S.D.A.zone(generation)+''.join(f'bulk IN AAAA 2001:db8:{generation}::{i:x}\n' for i in range(1,2001))

def tsv(lines):
    result={}
    for line in lines:
        fields=line.split('\t')
        if len(fields)!=2 or fields[0] in result:raise ValueError('invalid drain profile key')
        result[fields[0]]=fields[1]
    return result

def wire_prefix(frame,ident):
    """Validate retained complete records; missing tail never becomes an RRset success."""
    if (len(frame)<128 or len(frame)>65537 or int.from_bytes(frame[:2],'big')+2<len(frame)
            or not 56034<=int.from_bytes(frame[:2],'big')+2<=65537
            or struct.unpack('!6H',frame[2:14])!=(ident,0x8500,1,2000,0,0) or frame[14:34]!=N.QUESTION):
        raise ValueError('invalid retained response prefix')
    off=34;seen=set()
    while off<len(frame):
        if frame[off:off+2]==b'\xc0\x0c':owner=2
        elif frame[off:off+16]==N.QUESTION[:-4]:owner=16
        elif len(frame)-off<16:break
        else:raise ValueError('invalid retained RR owner')
        if off+owner+26>len(frame):break
        rr=frame[off+owner:off+owner+26];ip=rr[10:];index=int.from_bytes(ip[14:],'big')
        if (rr[:10]!=struct.pack('!HHIH',28,1,0,16) or ip[:6]!=b'\x20\x01\x0d\xb8\0\x01'
                or ip[6:14]!=b'\0'*8 or not 1<=index<=2000 or index in seen):raise ValueError('invalid retained RR')
        seen.add(index);off+=owner+26
    return int.from_bytes(frame[:2],'big')+2,len(seen)

def progress(trace,sample,worker_gone):
    if len(trace['observed_threads'])!=1:raise ValueError('multiple drain worker threads')
    opened={};closed=[]
    for call in trace['calls']:
        if call['name'] in ('dup','dup2','dup3','closefrom','fork','vfork'):raise ValueError('unsupported drain lifetime operation')
        if call['name'] in ('accept','accept4') and re.fullmatch('[0-9]+',call['result']):
            fd=int(call['result'])
            if fd>=6144 or fd in opened:raise ValueError('invalid drain accept')
            opened[fd]={'fd':fd,'accepted_us':call['finished_us'],'calls':[]}
        else:
            first=call['args'].split(',')[0];fd=int(first) if first.isdigit() else -1
            if fd not in opened:continue
            if call['name']=='fcntl' and not re.fullmatch(r'[0-9]+,(3|4),[^\n]+',call['args']):raise ValueError('unsupported drain descriptor duplication')
            opened[fd]['calls'].append(call)
            if call['name']=='close' and call['result']=='0':
                life=opened.pop(fd);life.update(closure='close-return',closed_us=call['finished_us']);closed.append(life)
    if opened:
        terminal=trace['terminal_call_details']
        if (not worker_gone or len(terminal)!=1 or terminal[0]['name']!='exit' or terminal[0]['args']!='0'
                or terminal[0]['io']):raise ValueError('unclosed drain lifetime without observed process exit')
        for life in opened.values():
            life.update(closure='process-exit',exit_started_us=terminal[0]['started_us']);closed.append(life)
    if len(closed)!=1:raise ValueError('ambiguous drain connection lifetime')
    life=closed[0];q=N.decode64(sample['request']);frame=N.decode64(sample['frame']);barrier=N.stamp(sample['barrier'])
    size,records=wire_prefix(frame,sample['id'])
    reads=[c for c in life['calls'] if c['name'] in N.S.IO_READ]
    consumed=b''.join(i['wire'] for c in reads for i in c['io'] if i['completed'])
    if (consumed!=struct.pack('!H',len(q))+q or any(i['bytes']!=len(i['wire']) or not i['completed'] for c in reads for i in c['io'])
            or any(c['finished_us']>=barrier for c in reads if c['io'])
            or any(not re.fullmatch('[0-9]+',c['result']) for c in reads if c['io'])):
        raise ValueError('incomplete or late drain request read')
    offset=before=0;ambiguous=False;unmatched=0;writes=[]
    for c in life['calls']:
        if c['name'] not in N.S.IO_WRITE:continue
        if c['started_us']<=barrier<=c['finished_us']:ambiguous=True
        for i in c['io']:
            if not i['completed']:
                if c['started_us']<=barrier:ambiguous=True
                continue
            count=min(len(i['wire']),max(0,len(frame)-offset))
            if i['wire'][:count]!=frame[offset:offset+count] or offset+i['bytes']>size:raise ValueError('drain write disagrees with retained bytes')
            if c['finished_us']<barrier and count!=len(i['wire']):raise ValueError('unverified pre-barrier write fragment')
            unmatched+=len(i['wire'])-count;offset+=i['bytes']
            if c['finished_us']<barrier:before+=i['bytes']
        writes.append({'started_us':c['started_us'],'finished_us':c['finished_us'],'result':c['result'],
                       'bytes':sum(i['bytes'] for i in c['io'] if i['completed'])})
    if offset<len(frame):raise ValueError('client bytes exceed successful server writes')
    if not sample['error'] and (offset!=size or unmatched):raise ValueError('incomplete successful drain response evidence')
    pending=[c for c in trace['terminal_call_details'] if c['name'] in N.S.IO_WRITE and c['args'].split(',')[0]==str(life['fd'])]
    if any(c['started_us']<=barrier for c in pending):ambiguous=True
    ended=life.get('closed_us',life.get('exit_started_us'))
    classification=('connection-ended-before-barrier' if ended<=barrier else 'ambiguous-write-at-barrier' if ambiguous else 'server-response-completed' if before==size
                    else 'processed-query-unfinished-response' if before>=14 else 'complete-request-consumed')
    return {k:v for k,v in life.items() if k!='calls'}|{'classification':classification,'frame_bytes':size,
            'client_bytes':len(frame),'complete_retained_records':records,'completed_bytes_before_barrier':before,
            'completed_server_bytes':offset,'unverified_post_barrier_display_bytes':unmatched,'writes':writes}

def dig_answer(lines,name,kind,value):
    text='\n'.join(lines)
    if (re.findall(r'status: ([A-Z]+),',text)!=['NOERROR'] or re.findall(r'ANSWER: ([0-9]+),',text)!=['1']
            or re.findall(r'flags: ([^;]+);',text)!=['qr aa rd']
            or not re.search(r'^'+re.escape(name)+r'\s+[0-9]+\s+IN\s+'+kind+r'\s+'+re.escape(value)+r'$',text,re.MULTILINE)):
        raise ValueError('invalid fresh served state')

def rejected_candidate(lines):
    """NSD reports the address type and location, without echoing the bad token."""
    if len(lines)!=2:raise ValueError('missing rejected-candidate diagnostic')
    match=re.fullmatch(r'\[[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\] '
                       r'nsd-checkzone\[[1-9][0-9]*\]: error: '
                       r'(/var/dns-lab-continuity\.[A-Za-z0-9]{8}/bad\.zone):6: Invalid address in A',lines[0])
    if not match or lines[1]!=f'zone home.arpa. file {match[1]} has 1 errors':
        raise ValueError('missing rejected-candidate diagnostic')

def analyze(text):
    if len(text.encode())>40*1024*1024:raise ValueError('oversized drain evidence')
    raw=C.blocks(text,BLOCKS);receipts=C.verify_receipts(text);p=tsv(raw['nsd-drain-profile.tsv'])
    fixed={'nsd-version':'NSD version 4.15.2','tcp-timeout':'15','points':'ci','max-polls':'150','max-raw-bytes':'8388608',
           'max-text-bytes':'16777216','max-total-trace-bytes':'16777216','sequence-seconds':'480'}
    hashes={'nsd-config','resolver-config','zone-1','zone-2','ktrace-sha256','kdump-sha256'}
    if (set(p)!=set(fixed)|hashes or any(p[k]!=v for k,v in fixed.items())
            or any(not re.fullmatch('[0-9a-f]{64}',p[k]) for k in hashes)):raise ValueError('invalid drain instrumentation profile')
    for name,key in (('nsd-drain-nsd.conf','nsd-config'),('nsd-drain-unbound.conf','resolver-config'),('nsd-drain-zone.1','zone-1'),('nsd-drain-zone.2','zone-2')):
        if hashlib.sha256(('\n'.join(raw[name])+'\n').encode()).hexdigest()!=p[key]:raise ValueError('drain corpus/config hash mismatch')
    if (any('\n'.join(raw[f'nsd-drain-zone.{g}'])+'\n'!=zone(g) for g in (1,2))
            or not re.search(r'\btcp-timeout:\s+15\b','\n'.join(raw['nsd-drain-nsd.conf']))
            or raw['launch-limits']!=['6144 6144'] or raw['nsd-drain-probe.log']
            or sum('info: start of service (unbound ' in l for l in raw['resolver.log'])!=1):raise ValueError('invalid drain corpus/launcher')
    samples=[json.loads(l,object_pairs_hook=N.unique_object) for l in raw['nsd-drain.jsonl']]
    if len(samples)!=48:raise ValueError('missing drain trials')
    rows=[];total=0;first=None;last=None
    for seq,(sample,expected) in enumerate(zip(samples,schedule()),1):
        mode,reader,round,stream=expected;token=f'{mode}-{reader}-{stream}-{round}'
        if (set(sample)!=FIELDS or tuple(sample[k] for k in ('mode','profile','round','stream'))!=expected
                or type(sample['round']) is not int or type(sample['sequence']) is not int or sample['sequence']!=seq
                or type(sample['id']) is not int or sample['id']!=3000+seq or sample['request'] is None):raise ValueError('invalid drain sample identity')
        for key in ('error','fresh_error','fresh_answer'):
            if not isinstance(sample[key],str) or len(sample[key])>1024:raise ValueError('invalid drain sample text')
        if type(sample['receive_buffer']) is not int or not 1<=sample['receive_buffer']<=65536 or type(sample['generation']) is not int:
            raise ValueError('invalid drain buffer/generation')
        frame=N.decode64(sample['frame']);prefix=N.decode64(sample['prefix'])
        if len(prefix)!=128 or prefix!=frame[:128] or N.decode64(sample['request'])!=N.request(3000+seq):raise ValueError('wrong drain request/prefix')
        if sample['error']:
            if sample['generation']!=0:raise ValueError('failed answer promoted to generation')
            wire_prefix(frame,3000+seq)
        elif sample['generation']!=1 or N.bulk_frame(frame,3000+seq)!=1:raise ValueError('wrong held worker generation')
        endpoint='127.0.0.1' if stream=='tcp4' else '[::1]'
        if (sample['remote']!=endpoint+':15454' or not re.fullmatch(re.escape(endpoint)+r':[1-9][0-9]{0,4}',sample['local'])
                or int(sample['local'].rsplit(':',1)[1])>65535):raise ValueError('non-loopback drain socket')
        b={name:raw[f'nsd-drain/{seq}/{name}'] for name in TRIAL_FILES};t=tsv(b['profile.tsv'])
        required={'token','reset','launch','main','worker','ktrace-before','ktrace-after','raw-bytes','raw-sha256','text-sha256',
                  'before-disk','before-disk-sha256','after-disk','after-disk-sha256'}|({'rejected-exit'} if mode=='reject' else set())
        generation=2 if mode=='publish' else 1
        if (set(t)!=required or t['token']!=token or t['reset']!=('initial' if seq==1 else 'udp-port-unavailable')
                or seq==1 and b['reset.log'] or seq>1 and not any('no servers could be reached' in line for line in b['reset.log'])
                or t['ktrace-before']!='0' or t['ktrace-after'] not in ('0','gone')
                or any(not re.fullmatch('[1-9][0-9]*',t[k]) for k in ('launch','main','worker'))
                or len({t[k] for k in ('launch','main','worker')})!=3 or t['before-disk']!='1' or t['after-disk']!=str(generation)
                or t['before-disk-sha256']!=p['zone-1'] or t['after-disk-sha256']!=p[f'zone-{generation}']
                or mode=='reject' and t['rejected-exit']!='1'):raise ValueError('invalid drain trial profile')
        owners=[line.split() for line in b['owner.log']]
        if (len(owners)!=3 or len(owners[0])!=6 or owners[0][0]!=t['launch'] or owners[0][2:]!=['_nsd','nsd:','xfrd','(nsd)']
                or owners[1]!=[t['main'],t['launch'],'_nsd','nsd:','main','(nsd)']
                or owners[2]!=[t['worker'],t['main'],'_nsd','nsd:','server','1','(nsd)']):raise ValueError('invalid drain ownership')
        after=[l.split() for l in b['after-owner.log']]
        if t['ktrace-after']=='gone':
            if after:raise ValueError('exited worker has live ownership receipt')
        elif (len(after)!=1 or len(after[0])!=7 or after[0][0]!=t['worker'] or after[0][1] not in (t['main'],'1')
              or after[0][2:]!=['_nsd','nsd:','server','1','(nsd)']):raise ValueError('invalid cleared worker identity')
        events=[l.split('\t') for l in b['events.tsv']]
        if len(events)!=len(EVENTS) or any(len(e)!=2 for e in events) or [e[0] for e in events]!=list(EVENTS):raise ValueError('missing drain barrier')
        e={k:N.stamp(v) for k,v in events};times=[e[k] for k in EVENTS]
        s={k:N.stamp(sample[k]) for k in ('started','sent','pending','barrier','released','completed','fresh_started','fresh_ended')}
        if (times!=sorted(times) or not e['TRIAL_STARTED']<=s['started']<=s['sent']<=s['pending']<s['barrier']<e['CONTROL_STARTED']
                or s['barrier']-s['pending']<900000 or not e['RELEASE']<=s['released']<=s['completed']<=e['RESPONSE_DONE']
                or not e['TRACE_STOPPED']<=s['fresh_started']<=s['fresh_ended']<=e['TRIAL_DONE']
                or s['completed']-s['started']>15000000 or s['fresh_ended']-s['fresh_started']>5000000
                or reader=='delayed' and e['RELEASE']-e['FRESH_STATE_OBSERVED']<5000000):raise ValueError('invalid drain chronology')
        if first is None:first=e['TRIAL_STARTED']
        if last is not None and e['TRIAL_STARTED']<=last:raise ValueError('overlapping drain trials')
        last=e['TRIAL_DONE']
        for stage,g in (('before',1),('after',generation)):
            dig_answer(b[stage+'-soa.log'],'home.arpa.','SOA',f'ns.home.arpa. hostmaster.home.arpa. {2026100800+g} 60 60 86400 120')
            dig_answer(b[stage+'-a.log'],'router.home.arpa.','A',f'192.0.2.{g*10}')
        if mode=='status' and b['control.log']!=['version: 4.15.2','verbosity: 0','ratelimit: 0']:raise ValueError('missing native status control')
        if mode=='reject':rejected_candidate(b['validation.log'])
        if N.decode64(sample['fresh_request'])!=struct.pack('!6H',4000+seq,0x100,1,0,0,0)+C.QUESTION:raise ValueError('wrong fresh query')
        fresh=N.decode64(sample['fresh_wire'])
        if (sample['fresh_error'] or sample['fresh_answer']!=f'192.0.2.{generation*10}'
                or len(fresh)<12 or struct.unpack('!H',fresh[2:4])[0]!=0x8500):
            raise ValueError('failed fresh TCP recovery')
        C.verify_wire({'wire':sample['fresh_wire'],'answer':sample['fresh_answer']},expected_id=4000+seq)
        binary=N.decode64(''.join(b['native.ktrace.b64']));decoded='\n'.join(b['kdump.log'])+'\n';total+=len(binary)+len(decoded.encode())
        if (not 0<len(binary)<8388608 or not t['raw-bytes'].isdigit() or len(binary)!=int(t['raw-bytes'])
                or len(decoded.encode())>=16777216 or hashlib.sha256(binary).hexdigest()!=t['raw-sha256']
                or hashlib.sha256(decoded.encode()).hexdigest()!=t['text-sha256'] or b['decode.log'] or b['watch.log']):raise ValueError('invalid drain trace integrity/guard')
        trace=N.S.decode(b['kdump.log'],int(t['worker']),process_name='nsd');life=progress(trace,sample,t['ktrace-after']=='gone')
        if life['accepted_us']<s['started'] or life.get('closed_us',life.get('exit_started_us'))>e['TRACE_STOPPED']:raise ValueError('lifetime outside drain trace window')
        rows.append({'sequence':seq,'token':token,'mode':mode,'profile':reader,'stream':stream,'worker':int(t['worker']),
                     'error':sample['error'],'held_generation':sample['generation'],'fresh_generation':generation,
                     'control_us':e['CONTROL_COMPLETED']-e['CONTROL_STARTED'],'observed_to_release_us':e['RELEASE']-e['FRESH_STATE_OBSERVED'],**life})
    if last-first>=480000000 or total>=16777216:raise ValueError('drain sequence/aggregate trace bound')
    prompt=[r for r in rows if r['profile']=='prompt'];publication=[r for r in prompt if r['mode']=='publish']
    covered=lambda row:row['classification']=='processed-query-unfinished-response'
    return {'characterization_complete':True,'trials':rows,'receipts':receipts,'profile':p,
            'prompt_publication_admission_coverage':all(covered(r) for r in publication),
            'prompt_control_continuity':all(covered(r) and not r['error'] for r in prompt if r['mode']!='publish'),
            'prompt_publication_continuity':all(covered(r) and not r['error'] for r in publication),
            'all_errors_retained':sum(bool(r['error']) for r in rows),'delayed_errors':sum(bool(r['error']) for r in rows if r['profile']=='delayed'),
            'fresh_recovery_passed':True,'server_socket_buffer_observed':False,
            'scope':'48 sequential fresh-instance loopback trials with 15-second fixture timeout; prompt and five-second delayed reads separate. No production defaults, load, soak, resolver-failure cause or personal-use acceptance.'}
