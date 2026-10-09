# SPDX-License-Identifier: BSD-3-Clause
"""Retrospective single-thread fixture exchanges; never infer timer identity."""
import base64
import importlib.util
from pathlib import Path

SPEC=importlib.util.spec_from_file_location('syscall',Path(__file__).with_name('syscall-diagnostic-report.py'))
S=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(S)


def decode(lines,pid):
    # Include attachment/detachment edges when enforcing the thread model.
    threads={int(m[2]) for line in lines if (m:=S.HEADER.fullmatch(line))}
    if len(threads)!=1:raise ValueError('exchange analysis requires one observed trace thread')
    return S.decode(lines,pid)


def exchanges(trace,packets):
    calls=trace['calls']
    if len({c['tid'] for c in calls})!=1:
        raise ValueError('exchange analysis requires one observed syscall thread')
    live={};lifetimes=[];generation={};unknown_io=0
    for c in calls:
        # This narrow fixture has no descriptor duplication or replacement. Do
        # not silently apply its lifetime model to an expanded syscall corpus.
        if c['name'] not in ('socket','accept','accept4','close','fcntl','bind','connect',
                             'clock_gettime','gettimeofday','getpid','kbind','kevent',*S.IO_READ,*S.IO_WRITE):
            raise ValueError('unsupported descriptor lifetime operation')
        if c['name']=='fcntl':
            args=c['args'].split(',')
            if len(args)!=3 or args[1].strip() not in ('3','4'):
                raise ValueError('unsupported descriptor fcntl operation')
        if c['name'] in ('socket','accept','accept4') and c['result'].isdigit():
            fd=int(c['result'])
            if fd>=6144:raise ValueError('unexpected allocated descriptor')
            if fd in live:raise ValueError('descriptor reallocated without observed close')
            generation[fd]=generation.get(fd,0)+1
            life={'fd':fd,'generation':generation[fd],'opened_us':c['finished_us'],
                  'udp':c['name']=='socket' and c['args']=='2,2,0','sends':[],'reads':[],'closed_us':None}
            live[fd]=life;lifetimes.append(life)
        elif c['name']=='close' and c['result']=='0':
            life=live.pop(int(c['args']),None)
            if life:life['closed_us']=c['finished_us']
        for i in c['io']:
            life=live.get(i['fd'])
            if not life or not life['udp']:
                if i['fd']!=2:unknown_io+=1
                continue
            item={**i,'call_started_us':c['started_us'],'call_finished_us':c['finished_us']}
            if c['name']=='sendto' and i['direction']=='wrote':life['sends'].append(item)
            elif c['name']=='recvfrom' and i['direction']=='read':life['reads'].append(item)
            else:raise ValueError('unsupported observed UDP I/O operation')
    packet_wires={};io_wires={}
    for p in packets:packet_wires.setdefault(base64.b64decode(p['wire'],validate=True),[]).append(p)
    for i in trace['io']:
        if i['completed']:io_wires[i['wire']]=io_wires.get(i['wire'],0)+1
    rows=[];omitted=0
    for life in lifetimes:
        if not life['udp']:continue
        if life['closed_us'] is None or len(life['sends'])!=1 or len(life['reads'])!=1:
            omitted+=1;continue
        send=life['sends'][0];read=life['reads'][0]
        if not send['completed'] or not read['completed']:
            omitted+=1;continue
        candidates=[packet_wires.get(i['wire'],[]) if i['bytes']<=128 and io_wires.get(i['wire'])==1 else [] for i in (send,read)]
        if any(len(p)!=1 for p in candidates):omitted+=1;continue
        request=candidates[0][0];reply=candidates[1][0]
        if (request['response'] or not reply['response'] or request['source']!=reply['target']
                or any(request[k]!=reply[k] for k in ('id','name','type'))
                or read['call_started_us']<send['call_finished_us']):
            omitted+=1;continue
        rows.append({'fd':life['fd'],'generation':life['generation'],'id':request['id'],
                     'name':request['name'],'type':request['type'],'client_port':request['source'],
                     'socket_opened_us':life['opened_us'],'socket_closed_us':life['closed_us'],
                     'send_started_us':send['call_started_us'],'send_finished_us':send['call_finished_us'],
                     'request_packet_us':request['time_us'],'reply_packet_us':reply['time_us'],
                     'read_io_us':read['time_us'],'read_finished_us':read['call_finished_us'],
                     'send_start_to_read_finish_us':read['call_finished_us']-send['call_started_us'],
                     'packet_exchange_us':reply['time_us']-request['time_us'],
                     'send_io_to_request_capture_us':request['time_us']-send['time_us'],
                     'reply_capture_to_read_finish_us':read['call_finished_us']-reply['time_us']})
    return {'exchanges':rows,'omitted_udp_lifetimes':omitted,'observed_udp_lifetimes':sum(l['udp'] for l in lifetimes),
            'io_outside_observed_udp_lifetimes':unknown_io,
            'scope':'Retrospective exact unique sends/reads and capture within observed, closed IPv4 UDP socket lifetimes. Single-thread fixture only; boundary, repeated, incomplete and unsupported cases cannot supply an exchange. Signed capture offsets retained. No timer association, callback completion, failed-request reproduction or acceptance.'}


def analyze(text):
    original=S.analyze(text)
    raw=S.D.A.CONTINUITY.blocks(text,S.D.BLOCKS+('diagnostic-reset.log',)+S.D.TRACE_BLOCKS)
    trace=decode(raw['trace/kdump.log'],int(original['receipts']['resolver-pid']))
    packets=S.D.packets(base64.b64decode(''.join(raw['diagnostic.pcap.b64']),validate=True))
    return exchanges(trace,packets)
