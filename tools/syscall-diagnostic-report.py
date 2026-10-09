# SPDX-License-Identifier: BSD-3-Clause
"""Bounded owned-process kdump analysis; packet arrival is distinct from a read."""
import base64
import hashlib
import importlib.util
import re
from pathlib import Path

SPEC=importlib.util.spec_from_file_location('diagnostic',Path(__file__).with_name('authority-diagnostic-report.py'))
D=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(D)
HEADER=re.compile(r'^\s*([1-9][0-9]*)/([1-9][0-9]*)\s+unbound\s+([0-9]+)\.([0-9]{6})\s+(CALL|RET|GIO)\s+(.*)$')
IO_READ=('read','readv','recvfrom','recvmsg')
IO_WRITE=('write','writev','sendto','sendmsg')
NSD_HEADER=re.compile(HEADER.pattern.replace('unbound','nsd'))


def decode(lines,pid,*,process_name='unbound'):
    if process_name not in ('unbound','nsd'):raise ValueError('unsupported trace process')
    header=HEADER if process_name=='unbound' else NSD_HEADER
    if type(pid) is not int or pid<1 or not lines or len('\n'.join(lines).encode())>=16777216:
        raise ValueError('invalid trace identity/size')
    records=[];current=None
    for line in lines:
        if len(line)>4096:raise ValueError('oversized trace line')
        m=header.fullmatch(line)
        if m:
            if int(m[1])!=pid:raise ValueError('trace includes another PID')
            current={'tid':int(m[2]),'time_us':int(m[3])*1000000+int(m[4]),'kind':m[5],'body':m[6],'payload':bytearray()}
            records.append(current)
            if len(records)>200000:raise ValueError('trace record limit')
        elif current and current['kind']=='GIO' and re.fullmatch(r'\t[0-9a-f]{2}(?: [0-9a-f]{2})*',line):
            current['payload'].extend(bytes.fromhex(line.strip()))
            if len(current['payload'])>128:raise ValueError('trace payload display limit')
        else:raise ValueError('invalid native trace record')
    pending={};seen=set();initial_returns=0;calls=[];io=[];previous={}
    for r in records:
        tid=r['tid'];time=r['time_us']
        if time<previous.get(tid,time):raise ValueError('trace clock went backwards')
        previous[tid]=time
        if r['kind']=='CALL':
            m=re.fullmatch(r'([a-zA-Z_][a-zA-Z_0-9]*)\(([^\n]*)\)',r['body'])
            if not m or tid in pending:raise ValueError('invalid or nested syscall')
            pending[tid]={'name':m[1],'args':m[2],'started_us':time,'io':[]};seen.add(tid)
        elif r['kind']=='RET':
            m=re.fullmatch(r'([a-zA-Z_][a-zA-Z_0-9]*) (-?[0-9]+(?: errno [0-9]+)?|RESTART|JUSTRETURN)',r['body'])
            if not m:raise ValueError('invalid syscall return')
            if tid not in pending:
                if tid in seen:raise ValueError('orphan syscall return')
                seen.add(tid);initial_returns+=1;continue
            call=pending.pop(tid)
            if call['name']!=m[1]:raise ValueError('mismatched syscall return')
            call.update(duration_us=time-call['started_us'],finished_us=time,result=m[2],tid=tid)
            if call['io']:
                if re.fullmatch('[0-9]+',m[2]):
                    if sum(i['bytes'] for i in call['io'])!=int(m[2]):
                        raise ValueError('I/O disagrees with syscall result')
                    for item in call['io']:item['completed']=True
                elif not re.fullmatch(r'-1 errno [1-9][0-9]*|RESTART|JUSTRETURN',m[2]):
                    raise ValueError('I/O disagrees with syscall result')
                # recvit can emit GIO before later copyout fails. Keep the
                # bytes and paired return, without claiming successful I/O.
            calls.append(call)
        else:
            m=re.fullmatch(r'fd ([0-9]+) (read|wrote) ([0-9]+) bytes',r['body'])
            if not m or len(r['payload'])!=min(int(m[3]),128):raise ValueError('truncated I/O display')
            item={'fd':int(m[1]),'direction':m[2],'bytes':int(m[3]),'time_us':time,'wire':bytes(r['payload']),'completed':False}
            if item['fd']>=6144:raise ValueError('unexpected trace descriptor')
            call=pending.get(tid)
            if call:
                names=IO_READ if m[2]=='read' else IO_WRITE
                first=call['args'].split(',')[0]
                if call['name'] not in names or not first.isdigit() or int(first)!=item['fd']:
                    raise ValueError('I/O does not match syscall/descriptor')
                call['io'].append(item)
            elif tid in seen:raise ValueError('orphan I/O')
            io.append(item)
    if not calls or not io:raise ValueError('trace has no completed I/O')
    result={'calls':calls,'io':io,'records':len(records),'initial_returns':initial_returns,'terminal_calls':len(pending),
            'first_record_us':min(r['time_us'] for r in records),'last_record_us':max(r['time_us'] for r in records)}
    if process_name=='nsd':
        result['terminal_call_details']=[dict(c,tid=tid) for tid,c in pending.items()]
        result['observed_threads']=sorted({r['tid'] for r in records})
    return result


def correlate(trace,packets):
    # Exact complete datagrams only. Repeated identical wires stay ambiguous.
    responses={}
    for p in packets:
        if p['response']:responses.setdefault(base64.b64decode(p['wire'],validate=True),[]).append(p)
    reads=[i for i in trace['io'] if i['completed'] and i['direction']=='read' and i['bytes']<=128]
    counts={}
    for i in reads:counts[i['wire']]=counts.get(i['wire'],0)+1
    rows=[];ambiguous=0
    for i in reads:
        candidates=responses.get(i['wire'],[])
        if candidates and (len(candidates)>1 or counts[i['wire']]>1):ambiguous+=1;continue
        if len(candidates)!=1:continue
        p=candidates[0]
        rows.append({'id':p['id'],'name':p['name'],'type':p['type'],'fd':i['fd'],'client_port':p['target'],
                     'packet_time_us':p['time_us'],'read_io_time_us':i['time_us'],
                     'capture_to_read_io_us':i['time_us']-p['time_us']})
    return {'unique_captured_replies_read':rows,'ambiguous_read_matches':ambiguous}


def analyze(text):
    a=D.analyze(text,'fresh',verbosity=4,logging_arm='trace4')
    raw=D.A.CONTINUITY.blocks(text,D.BLOCKS+('diagnostic-reset.log',)+D.TRACE_BLOCKS)
    profile=dict(line.split('\t') for line in raw['trace/profile.tsv'])
    keys={'pid','points','max-raw-bytes','max-text-bytes','max-polls','ktrace-sha256','kdump-sha256','stop','raw-bytes','raw-sha256','text-sha256'}
    if (len(raw['trace/profile.tsv'])!=len(keys) or set(profile)!=keys
            or profile['pid']!=a['receipts']['resolver-pid'] or profile['points']!='ci'
            or profile['max-raw-bytes']!='8388608' or profile['max-text-bytes']!='16777216' or profile['max-polls']!='100'
            or profile['stop'] not in ('controller','polls') or not profile['raw-bytes'].isdigit()
            or any(not re.fullmatch('[0-9a-f]{64}',profile[k]) for k in ('ktrace-sha256','kdump-sha256','raw-sha256','text-sha256'))):
        raise ValueError('invalid trace profile')
    binary=base64.b64decode(''.join(raw['trace/native.ktrace.b64']),validate=True)
    decoded='\n'.join(raw['trace/kdump.log'])+'\n'
    if (not 1<=len(binary)<8388608 or len(binary)!=int(profile['raw-bytes'])
            or hashlib.sha256(binary).hexdigest()!=profile['raw-sha256']
            or hashlib.sha256(decoded.encode()).hexdigest()!=profile['text-sha256']
            or raw['trace/decode.log'] or raw['trace/watch.log']):raise ValueError('invalid trace integrity/decode/guard')
    traced=decode(raw['trace/kdump.log'],int(profile['pid']))
    packets=D.packets(base64.b64decode(''.join(raw['diagnostic.pcap.b64']),validate=True))
    matched=correlate(traced,packets)
    writes=[c for c in traced['calls'] if c['name'] in IO_WRITE and any(i['fd']==2 and i['completed'] for i in c['io'])]
    timers=[]
    for i in traced['io']:
        if i['completed'] and i['fd']==2 and i['direction']=='wrote':
            for m in re.finditer(rb'serviced query UDP timeout=([0-9]+) msec',i['wire']):
                timers.append({'time_us':i['time_us'],'timer_ms':int(m[1])})
    if not matched['unique_captured_replies_read'] or not writes or not timers:raise ValueError('missing reply-read/log-write/timer coverage')
    a.update(syscall_characterization_complete=True,trace_profile=profile,trace_records=traced['records'],
             trace_first_record_us=traced['first_record_us'],trace_last_record_us=traced['last_record_us'],
             completed_syscalls=len(traced['calls']),edge_initial_returns=traced['initial_returns'],edge_terminal_calls=traced['terminal_calls'],
             syscall_counts={n:sum(c['name']==n for c in traced['calls']) for n in sorted({c['name'] for c in traced['calls']})},
             stderr_write_calls=len(writes),max_stderr_write_call_us=max(c['duration_us'] for c in writes),
             observed_udp_timers=timers,**matched,
             scope='Bounded owned resolver syscall/I/O trace around initial queries and first publication; exact unique reply bytes correlate packet arrival with completed reads. No original-failure, file-blocking, timer-callback or scheduling causation; tracing perturbs timings.')
    unsuccessful=[c for c in traced['calls'] if c['io'] and not all(i['completed'] for i in c['io'])]
    if unsuccessful:
        a['unsuccessful_io_returns']=[{'name':c['name'],'tid':c['tid'],'result':c['result'],
            'started_us':c['started_us'],'finished_us':c['finished_us'],
            'io':[{'fd':i['fd'],'direction':i['direction'],'bytes':i['bytes'],'time_us':i['time_us'],
                   'displayed_bytes':len(i['wire']),'displayed_sha256':hashlib.sha256(i['wire']).hexdigest(),
                   'completed':False} for i in c['io']]} for c in unsuccessful]
    return a
