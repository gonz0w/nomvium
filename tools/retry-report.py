# SPDX-License-Identifier: BSD-3-Clause
"""Strict analysis of the fixed synthetic retry/delay matrix, not qualification."""
import base64
from collections import Counter, deque
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import re
import struct

SPEC = importlib.util.spec_from_file_location('diagnostic', Path(__file__).with_name('authority-diagnostic-report.py'))
D = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(D)
C = D.A.CONTINUITY
PROFILES = ('retry-1-500', 'retry-5-500', 'retry-1-2000', 'retry-5-2000')
DISCARD_PROFILES = ('retry-discard-1900', 'retry-discard-5000')
CLIENT_BLOCKS = ('client-udp.pcap.b64', 'client-udp-capture.log')
SCENARIOS = ('immediate', 'delay-250', 'delay-750', 'drop-first', 'blackhole', 'cached-recovery', 'flushed-recovery')
BLOCKS = ('launch-limits', 'resources.tsv', 'resolver.log', 'update-observations.log', 'cache-observations.log',
          'retries.jsonl', 'retry-events.tsv', 'retry-profile.tsv', 'retry-probe.log', 'retry-infra.log',
          'diagnostic.pcap.b64', 'diagnostic-capture.log')
CASES = ('service-login-class', 'retry-complete', 'retry-cleanup')


def trials():
    result = []
    for _ in range(2):
        for stream in C.STREAMS:
            hole = None
            for scenario in SCENARIOS:
                seq = len(result)+1
                name = f't{seq:02d}.retry.test.'
                if scenario == 'blackhole':hole = name
                if scenario in ('cached-recovery', 'flushed-recovery'):name = hole
                result.append({'sequence':seq, 'stream':stream, 'scenario':scenario, 'name':name})
    return result


def question(name):
    return b''.join(bytes([len(label)])+label.encode() for label in name.rstrip('.').split('.'))+b'\x00\x00\x01\x00\x01'


def stamp(text):
    if not isinstance(text, str) or not text.endswith('Z'):raise ValueError('invalid retry timestamp')
    return datetime.fromisoformat(text).timestamp()


def decode(value):
    if not isinstance(value, str):raise ValueError('missing retry wire')
    data = base64.b64decode(value, validate=True)
    if not 12 <= len(data) <= 4096:raise ValueError('invalid retry wire size')
    return data


def peer_question(wire, allowed):
    for name in allowed:
        q = question(name)
        if wire[12:12+len(q)] == q:
            _, flags, count, answers, authority, additional = struct.unpack('!6H', wire[:12])
            if flags & 0xf800 or (count, answers, authority) != (1, 0, 0) or additional not in (0, 1):
                raise ValueError('invalid upstream question header')
            return name, q
    raise ValueError('nonfixture upstream question')


def peer_reply(wire, q):
    flags = 0x8400 | (struct.unpack('!H',wire[2:4])[0] & 0x100)
    return wire[:2]+struct.pack('!5H',flags,1,1,0,0)+q+b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x04\xc0\x00\x02\x0a'


def analyze(text, profile):
    if profile not in PROFILES+DISCARD_PROFILES or len(text.encode()) > 32*1024*1024:raise ValueError('invalid retry profile/size')
    discard = profile in DISCARD_PROFILES
    raw = C.blocks(text, BLOCKS+CLIENT_BLOCKS if discard else BLOCKS)
    receipts = C.verify_receipts(text)
    if raw['launch-limits'] != ['6144 6144'] or raw['retry-probe.log'] or raw['update-observations.log'] or raw['cache-observations.log']:
        raise ValueError('retry launch/probe failure')
    fields = dict(line.split('\t') for line in raw['retry-profile.tsv'])
    retry, maximum = ('5','2000') if discard else profile.split('-')[1:]
    expected = {'arm':profile, 'config-sha256':fields.get('config-sha256'), 'verbosity':'3', 'log-servfail':'yes',
                'outbound-msg-retry':retry, 'infra-cache-min-rtt':'50', 'infra-cache-max-rtt':maximum, 'val-max-restart':'1'}
    if discard:expected.update({'discard-timeout':profile.split('-')[-1], 'unknown-server-time-limit':'376'})
    if len(raw['retry-profile.tsv']) != len(expected) or fields != expected or not re.fullmatch('[0-9a-f]{64}',fields.get('config-sha256','')):
        raise ValueError('retry profile mismatch')
    log = '\n'.join(raw['resolver.log'])
    if len(log.encode()) >= 16777216 or sum('info: start of service (unbound ' in l for l in raw['resolver.log']) != 1 or re.search(
            r'cannot increase|max open fds|too many open files|reducing.*(ports|fds)|Restart of unbound',log,re.IGNORECASE):
        raise ValueError('retry resolver initialization/resources')
    planned = trials()
    infra = C.observations(raw['retry-infra.log'],'OBSERVATION',tuple(str(i) for i in range(1,57)))
    if any(len(raw[k]) != 56 for k in ('retries.jsonl','resources.tsv','retry-events.tsv')):raise ValueError('missing retry trial')
    requests = Counter();responses = Counter();rows = [];failures = [];known = set();peer_records = []
    for t, line, event, resource in zip(planned, raw['retries.jsonl'], raw['retry-events.tsv'], raw['resources.tsv']):
        s = json.loads(line)
        if not isinstance(s,dict) or set(s) != set(t)|{'started','completed','duration_us','request','wire','answer','error','upstream'} or type(s['sequence']) is not int or any(s[k]!=v for k,v in t.items()):
            raise ValueError('retry trial identity/order mismatch')
        if type(s['duration_us']) is not int or not 0 <= s['duration_us'] <= 13_000_000 or not isinstance(s['error'],str) or len(s['error']) > 1024 or not isinstance(s['answer'],str):
            raise ValueError('invalid retry client result')
        elapsed = stamp(s['completed'])-stamp(s['started'])
        if elapsed < 0 or abs(elapsed*1e6-s['duration_us']) > 10000:raise ValueError('retry timing mismatch')
        fields = event.split('\t')
        reset = 'no' if t['scenario']=='cached-recovery' else 'yes'
        observed_infra=C.observations(infra[str(t['sequence'])],'CONTROL',('before','after'))
        if reset=='yes' and observed_infra['after']:raise ValueError('cold infrastructure reset not observed')
        if len(fields)!=5 or fields[:4]!=[str(t['sequence']),t['stream'],t['scenario'],reset]:raise ValueError('retry control mismatch')
        if stamp(fields[4]) > stamp(s['started'])+1:raise ValueError('retry control follows client')
        if not re.fullmatch(str(t['sequence'])+r'\t[1-9][0-9]*\t[1-9][0-9]*',resource):raise ValueError('missing retry resource receipt')
        q = question(t['name'])
        if decode(s['request']) != struct.pack('!6H',t['sequence'],0x100,1,0,0,0)+q:raise ValueError('wrong client question')
        if not s['error']:
            if s['answer']!='192.0.2.10':raise ValueError('wrong retry answer')
            C.verify_wire(s,q,t['sequence'])
            if struct.unpack('!H',decode(s['wire'])[2:4])[0]!=0x8180:raise ValueError('wrong resolver provenance')
            outcome = 'success'
        elif s['wire'] is None or s['wire']=='' and t['stream'].startswith('udp'):
            if s['answer']:raise ValueError('transport failure claims answer')
            outcome = 'transport-error'
        else:
            wire = decode(s['wire'])
            if wire!=struct.pack('!6H',t['sequence'],0x8182,1,0,0,0)+q or s['answer'] or s['error']!='invalid DNS response flags: 8182':
                raise ValueError('forged retry SERVFAIL evidence')
            outcome = 'servfail'
        if not isinstance(s['upstream'],list) or len(s['upstream'])>64:raise ValueError('invalid upstream request bound')
        count = 0;late = 0;delays = []
        for p in s['upstream']:
            if not isinstance(p,dict) or set(p)!= {'received','sent','action','wire','response'}:raise ValueError('invalid peer receipt')
            wire = decode(p['wire']);name, pq = peer_question(wire,known|{t['name']});requests[p['wire']]+=1
            received = stamp(p['received'])
            if not stamp(s['started'])-0.1 <= received <= stamp(s['started'])+14:raise ValueError('peer receipt outside trial')
            peer_records.append((p,t['scenario']))
            if name != t['name']:
                if p['action']!='late' or p['sent'] or p['response'] is not None:raise ValueError('unverified late request')
                late+=1;continue
            count+=1
            drop = t['scenario']=='blackhole' or t['scenario']=='drop-first' and count==1
            if drop:
                if p['action']!='drop' or p['sent'] or p['response'] is not None:raise ValueError('controlled drop was answered')
            else:
                if p['action']!='reply' or decode(p['response'])!=peer_reply(wire,pq):raise ValueError('wrong peer response')
                delay = (stamp(p['sent'])-received)*1e6
                minimum = {'delay-250':250000,'delay-750':750000}.get(t['scenario'],0)
                if delay < minimum-1000 or delay > 14_000_000:raise ValueError('peer delay not observed')
                delays.append(round(delay));responses[p['response']]+=1
        known.add(t['name'])
        if t['scenario'] not in ('cached-recovery',) and count==0:raise ValueError('reset trial never reached controlled peer')
        if outcome=='success' and not any(p['action']=='reply' and stamp(p['sent'])<=stamp(s['completed'])+0.1 for p in s['upstream']):
            raise ValueError('successful client has no preceding peer reply')
        row={**t,'outcome':outcome,'duration_us':s['duration_us'],'upstream_requests':count,'late_requests':late,'peer_reply_delays_us':delays}
        rows.append(row)
        if s['error']:failures.append(s)
    captured = base64.b64decode(''.join(raw['diagnostic.pcap.b64']),validate=True)
    packets = D.packets(captured,'retry')
    captured_requests=Counter(p['wire'] for p in packets if not p['response'])
    captured_responses=Counter(p['wire'] for p in packets if p['response'])
    if any(captured_requests[k]<v for k,v in requests.items()) or captured_responses!=responses:
        raise ValueError('peer receipts/capture disagree')
    request_times={k:deque(p['time_us'] for p in packets if not p['response'] and p['wire']==k) for k in requests}
    response_times={k:deque(p['time_us'] for p in packets if p['response'] and p['wire']==k) for k in responses}
    capture_write_offsets=[];capture_read_offsets=[]
    for p,scenario in peer_records:
        arrived=request_times[p['wire']].popleft()
        capture_read_offsets.append(round(stamp(p['received'])*1e6-arrived))
        if p['action']=='reply':
            sent=response_times[p['response']].popleft()
            minimum={'delay-250':250000,'delay-750':750000}.get(scenario,0)
            if sent-arrived < minimum-1000:raise ValueError('captured delay disagrees')
            # A completed send syscall is distinct from kernel capture/delivery.
            # Retain offsets; neither wall-clock synchronization nor a 1 ms skew
            # budget has been established in this TCG fixture.
            capture_write_offsets.append(round(sent-stamp(p['sent'])*1e6))
    capture_log='\n'.join(raw['diagnostic-capture.log'])
    if re.findall(r'^([0-9]+) packets dropped by kernel$',capture_log,re.MULTILINE)!=['0']:raise ValueError('retry capture loss')
    summary={scenario:{outcome:sum(t['scenario']==scenario and t['outcome']==outcome for t in rows) for outcome in ('success','servfail','transport-error')} for scenario in SCENARIOS}
    result = {'characterization_complete':True,'profile':profile,'native_profile':expected,
            'receipts':receipts,'queries':56,'errors':len(failures),'all_queries_succeeded':not failures,
            'bounded_blackhole_servfail':summary['blackhole']['servfail']==8,
            'immediate_and_flushed_recovery_passed':all(t['outcome']=='success' for t in rows if t['scenario'] in ('immediate','flushed-recovery')),
            'scenario_counts':summary,'trials':rows,'failure_samples':failures,
            'capture_sha256':D.hashlib.sha256(captured).hexdigest(),'capture_packets':len(packets),
            'capture_pairs':D.packet_pairs(packets),'peer_received_requests':sum(requests.values()),
            'peer_sent_replies':sum(responses.values()),'captured_unread_requests':sum((captured_requests-requests).values()),
            'cold_infrastructure_resets_observed':48,
            'capture_minus_peer_write_us':capture_write_offsets,'peer_read_minus_capture_us':capture_read_offsets,
            'scope':'Two trials per scenario/transport; cold infrastructure except cached recovery; fixed IPv4 UDP peer; TCG/logging overhead; not failure rate, DNSSEC, production tuning or continuity qualification'}
    if discard:result['client_udp_capture'] = analyze_client_capture(raw, rows)
    return result


def analyze_client_capture(raw, rows):
    spec = importlib.util.spec_from_file_location('client_udp_capture', Path(__file__).with_name('client-udp-capture.py'))
    capture_module = importlib.util.module_from_spec(spec);spec.loader.exec_module(capture_module)
    data = base64.b64decode(''.join(raw['client-udp.pcap.b64']),validate=True)
    parsed = capture_module.packets(data)
    if re.findall(r'^([0-9]+) packets dropped by kernel$', '\n'.join(raw['client-udp-capture.log']), re.MULTILINE) != ['0']:
        raise ValueError('client capture loss/unverified capture')
    samples = {s['sequence']:s for s in map(json.loads, raw['retries.jsonl']) if s['stream'].startswith('udp')}
    captured = {seq: {'request':[], 'response':[]} for seq in samples}
    for packet in parsed:
        s = samples.get(packet['id'])
        if s is None or packet['stream'] != s['stream']:raise ValueError('nonfixture client capture')
        captured[s['sequence']]['response' if packet['response'] else 'request'].append(packet)
    observations = []
    for row in rows:
        if not row['stream'].startswith('udp'):continue
        s = samples[row['sequence']];p = captured[row['sequence']]
        if len(p['request']) != 1 or len(p['response']) > 1 or p['request'][0]['wire'] != s['request']:
            raise ValueError('missing/duplicate/forged client request or reply')
        request = p['request'][0];response = p['response'][0] if p['response'] else None
        elapsed = None;rcode = None
        if response:
            wire = decode(response['wire']);q = question(s['name'])
            fail = struct.pack('!6H',s['sequence'],0x8182,1,0,0,0)+q
            answer = struct.pack('!6H',s['sequence'],0x8180,1,1,0,0)+q+peer_reply(decode(s['request']),q)[12+len(q):]
            if wire not in (fail,answer) or response['target'] != request['source']:
                raise ValueError('wrong client response wire/port')
            elapsed = response['time_us']-request['time_us']
            if elapsed < 0:raise ValueError('client capture response precedes request')
            rcode = struct.unpack('!H',wire[2:4])[0] & 15
        if s['wire'] not in (None,'') and (not response or response['wire'] != s['wire']):
            raise ValueError('client raw response/capture disagreement')
        observations.append({**{k:row[k] for k in ('sequence','stream','scenario','outcome')},
                             'request_observed':True, 'reply_observed':bool(response),
                             'captured_rcode':rcode, 'capture_exchange_us':elapsed})
    return {'sha256':D.hashlib.sha256(data).hexdigest(), 'packets':len(parsed), 'requests':len(observations),
            'responses':sum(o['reply_observed'] for o in observations),
            'unanswered':sum(not o['reply_observed'] for o in observations),
            'transport_failures_with_captured_reply':sum(o['outcome']=='transport-error' and o['reply_observed'] for o in observations),
            'trials':observations, 'scope':'Client IPv4/IPv6 loopback UDP only; TCP retained in raw probe; no cross-clock timing acceptance'}
