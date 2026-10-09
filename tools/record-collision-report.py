# SPDX-License-Identifier: BSD-3-Clause
"""Disposable record semantics corpus and independent native observation checks."""
import base64
import hashlib
import importlib.util
import ipaddress
import json
import re
import struct
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('authority_report', Path(__file__).with_name('authority-report.py'))
A = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(A)
C = A.CONTINUITY
CANDIDATES = {
    'cname-a': 'switch IN CNAME target.home.arpa.\nswitch IN A 192.0.2.30\n',
    'cname-aaaa': 'switch IN CNAME target.home.arpa.\nswitch IN AAAA 2001:db8::30\n',
    'cname-txt': 'switch IN CNAME target.home.arpa.\nswitch IN TXT "fixture"\n',
    'multiple-cname': 'switch IN CNAME target.home.arpa.\nswitch IN CNAME router.home.arpa.\n',
    'apex-cname': '@ IN CNAME target.home.arpa.\n',
    'case-conflict': 'SWITCH IN CNAME target.home.arpa.\nswitch IN A 192.0.2.30\n',
    'wildcard-conflict': '*.wild IN CNAME target.home.arpa.\n*.wild IN A 192.0.2.40\n',
    'invalid-address': 'switch IN A NOT_AN_ADDRESS\n',
    'duplicate': 'switch IN A 192.0.2.30\nswitch IN A 192.0.2.30\n',
    'ttl-mismatch': 'switch 60 IN A 192.0.2.30\nswitch 120 IN A 192.0.2.31\n',
    'cname-cycle': 'switch IN CNAME loop.home.arpa.\nloop IN CNAME switch.home.arpa.\n',
    'outside-owner': 'outside.example. IN A 192.0.2.30\n',
}
CONFLICTS = tuple(CANDIDATES)[:8]
LIVE = {'baseline': (1, 1), 'prepared-cut': (1, 1), 'cname-published': (2, 2),
        'published-cut': (3, 2), 'address-recovered': (3, 3), 'acklost-cut': (4, 4),
        'acklost-recovered': (4, 4), 'wildcard-cname': (5, 5), 'restored-address': (6, 6)}
PHASES = ('baseline', *(f'candidate-{k}' for k in CANDIDATES), *tuple(LIVE)[1:])
LOOKUPS = (('switch.home.arpa.', 'A'), ('switch.home.arpa.', 'AAAA'), ('switch.home.arpa.', 'CNAME'),
           ('new.wild.home.arpa.', 'A'), ('occupied.wild.home.arpa.', 'A'), ('new.branch.wild.home.arpa.', 'A'))
CASES = ('service-login-class', 'record-collision-complete', 'record-collision-cleanup')
BLOCKS = ('launch-limits', 'queries.jsonl', 'resources.tsv', 'events.tsv', 'resolver.log', 'nsd/nsd.log',
          'record-corpus.log', 'record-validation.log', 'record-observations.tsv', 'record-types.log',
          'record-serial.log', 'record-profile.tsv', 'record-probe.log', 'record-nsd.conf', 'record-unbound.conf')


def base(serial):
    last = 10 if serial % 2 else 20
    return (f'$ORIGIN home.arpa.\n$TTL 0\n@ 120 IN SOA ns.home.arpa. hostmaster.home.arpa. ( {serial} 60 60 86400 120 )\n'
            f'@ IN NS ns.home.arpa.\nns IN A 127.0.0.1\nrouter IN A 192.0.2.{last}\n'
            'target IN A 192.0.2.40\ntarget IN AAAA 2001:db8::40\noccupied.wild IN AAAA 2001:db8::50\n'
            'leaf.branch.wild IN A 192.0.2.60\n')


def zone(index):
    switch = ('switch IN CNAME target.home.arpa.\n' if index == 2 else
              'switch IN A 192.0.2.30\nswitch IN A 192.0.2.31\nswitch IN AAAA 2001:db8::30\n' if index in (1, 6) else
              'switch IN A 192.0.2.32\nswitch IN AAAA 2001:db8::32\n')
    wildcard = '' if index == 4 else '*.wild IN CNAME target.home.arpa.\n' if index == 5 else '*.wild IN A 192.0.2.40\n'
    return base(2026100900+index)+switch+wildcard


def corpus():
    return {**{f'record-zone.{i}': zone(i) for i in range(1, 7)},
            **{f'candidate.{name}': base(2026100999)+value for name, value in CANDIDATES.items()}}


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def expected(index, name, kind):
    if name == 'switch.home.arpa.':
        if index == 2:
            records = [(name, 'CNAME', 'target.home.arpa.')]
            if kind != 'CNAME': records.append(('target.home.arpa.', kind, '192.0.2.40' if kind == 'A' else '2001:db8::40'))
            return 'NOERROR', records
        if kind == 'CNAME': return 'NOERROR', []
        last = 30 if index in (1, 6) else 32
        values = [f'192.0.2.{last}'] if kind == 'A' else [f'2001:db8::{last}']
        if kind == 'A' and index in (1, 6):values.append('192.0.2.31')
        return 'NOERROR', [(name, kind, value) for value in values]
    if name == 'occupied.wild.home.arpa.': return 'NOERROR', []
    if name == 'new.branch.wild.home.arpa.' or index == 4:return 'NXDOMAIN', []
    if index == 5:return 'NOERROR', [(name, 'CNAME', 'target.home.arpa.'), ('target.home.arpa.', 'A', '192.0.2.40')]
    return 'NOERROR', [(name, 'A', '192.0.2.40')]


def check_query(lines, index, stream, name, kind):
    text = '\n'.join(lines)
    status, records = expected(index, name, kind)
    if (re.findall(r'status: ([A-Z]+),', text) != [status]
            or re.findall(r'flags: ([^;]+);', text) != ['qr aa rd' if stream.startswith('nsd-') else 'qr rd ra']
            or re.findall(r'^;([^;\s]+)\s+IN\s+(A|AAAA|CNAME)\s*$', text, re.MULTILINE) != [(name, kind)]):
        raise ValueError('record query status/question/provenance mismatch')
    parsed = [];negative = []
    for line in lines:
        if not line or line.startswith(';'):continue
        parts = line.split()
        if len(parts) < 5 or parts[2] != 'IN' or not parts[1].isdigit():raise ValueError('malformed record output')
        owner, ttl, rtype = parts[0].lower(), int(parts[1]), parts[3]
        if rtype in ('A', 'AAAA', 'CNAME'):
            if len(parts) != 5 or ttl != 0:raise ValueError('unexpected record TTL/shape')
            value = parts[4].lower() if rtype == 'CNAME' else str(ipaddress.ip_address(parts[4]))
            parsed.append((owner, rtype, value))
        elif rtype == 'SOA':
            if parts[0] != 'home.arpa.' or not 0 <= ttl <= 120 or parts[4:] != ['ns.home.arpa.', 'hostmaster.home.arpa.', str(2026100900+index), '60', '60', '86400', '120']:
                raise ValueError('negative authority generation mismatch')
            negative.append((owner, rtype))
        else:raise ValueError('unexpected record type')
    counts = re.findall(r'QUERY: ([0-9]+), ANSWER: ([0-9]+), AUTHORITY: ([0-9]+), ADDITIONAL: ([0-9]+)', text)
    if (len(counts) != 1 or tuple(map(int, counts[0][:3])) != (1, len(records), 0 if records else 1)
            or int(counts[0][3]) not in (0, 1) or sorted(parsed) != sorted(records)
            or len(negative) != (0 if records else 1)):
        raise ValueError('record answer/negative semantics mismatch')


def analyze(text):
    if len(text.encode()) > 32*1024*1024:raise ValueError('oversized record trace')
    raw = C.blocks(text, BLOCKS);receipts=C.verify_receipts(text)
    if raw['launch-limits'] != ['6144 6144'] or raw['record-probe.log']:raise ValueError('record launch/probe failure')
    if sum('info: start of service (unbound ' in line for line in raw['resolver.log']) != 1:raise ValueError('resolver reinitialized')
    profile={};cuts=[]
    for line in raw['record-profile.tsv']:
        parts=line.split('\t')
        if parts[0]=='CUT':
            if len(parts)!=4 or parts[1] not in ('prepare','published','acklost') or parts[3]!='137' or not re.fullmatch('[1-9][0-9]*',parts[2]):raise ValueError('invalid publisher cut')
            cuts.append(parts[1:])
        else:
            if len(parts)!=2 or parts[0] in profile:raise ValueError('invalid record profile')
            profile[parts[0]]=parts[1]
    if (set(profile)!={'nsd-version','nsd-pid','nsd-config','resolver-config'} or profile['nsd-version']!='NSD version 4.15.2'
            or not re.fullmatch('[1-9][0-9]*',profile['nsd-pid']) or [v[0] for v in cuts]!=['prepare','published','acklost']
            or len({v[1] for v in cuts})!=3 or any(v[1] in (profile['nsd-pid'],receipts['resolver-pid']) for v in cuts)):
        raise ValueError('missing native record profile/cuts')
    for file,key in [('record-nsd.conf','nsd-config'),('record-unbound.conf','resolver-config')]:
        if sha('\n'.join(raw[file])+'\n')!=profile[key]:raise ValueError('record configuration hash mismatch')
    files=C.observations(raw['record-corpus.log'],'FILE',tuple(corpus()))
    if any('\n'.join(files[name])+'\n'!=value for name,value in corpus().items()):raise ValueError('altered record corpus')
    validation=C.observations(raw['record-validation.log'],'CANDIDATE',tuple(CANDIDATES))
    outcomes={}
    for key,lines in validation.items():
        if not lines or lines[0] not in ('EXIT\t0','EXIT\t1') or len(lines)<2:raise ValueError('missing native validation result')
        outcomes[key]={'exit':int(lines[0][-1]),'diagnostic':lines[1:]}
    observations=raw['record-observations.tsv']
    if len(observations)!=len(PHASES):raise ValueError('missing record states')
    serials=C.observations(raw['record-serial.log'],'SERIAL',PHASES)
    for phase,line in zip(PHASES,observations):
        disk,served=LIVE.get(phase,(1,1))
        expected_line=[phase,str(disk),sha(zone(disk)),str(2026100900+served),profile['nsd-pid'],receipts['resolver-pid'],profile['nsd-config'],profile['resolver-config'],'1']
        if line.split('\t')!=expected_line:raise ValueError('record disk/served generation mismatch')
        A.serial_observation(serials[phase],2026100900+served)
    labels=tuple(f'{phase}:{stream}:{name}:{kind}' for phase in LIVE for stream in A.STREAMS for name,kind in LOOKUPS)
    queries=C.observations(raw['record-types.log'],'QUERY',labels)
    for phase,(_,served) in LIVE.items():
        for stream in A.STREAMS:
            for name,kind in LOOKUPS:check_query(queries[f'{phase}:{stream}:{name}:{kind}'],served,stream,name,kind)
    resources={}
    for line in raw['resources.tsv']:
        parts=line.split('\t')
        if len(parts)!=3 or parts[0] in resources or parts[0] not in PHASES or any(not re.fullmatch('[1-9][0-9]*',v) for v in parts[1:]):raise ValueError('invalid record resource sample')
        resources[parts[0]]=parts[1:]
    if set(resources)!=set(PHASES):raise ValueError('missing record resources')
    events=[line.split('\t') for line in raw['events.tsv']]
    if [v[1] for v in events if len(v)==2]!=list(PHASES):raise ValueError('invalid record phase events')
    times=[C.datetime.fromisoformat(v[0]) for v in events]
    if times!=sorted(times):raise ValueError('reordered record phases')
    groups={p:{s:[] for s in A.STREAMS} for p in PHASES};sequences=dict.fromkeys(A.STREAMS,0);seen={s:[] for s in A.STREAMS};failures=[]
    for line in raw['queries.jsonl']:
        q=json.loads(line);stream=q.get('stream');phase=q.get('phase')
        if (set(q)!={'stream','sequence','phase','started','duration_us','wire','answer','error'} or stream not in A.STREAMS or phase not in PHASES
                or type(q['sequence']) is not int or q['sequence']!=sequences[stream]+1 or q['sequence']>3000
                or type(q['duration_us']) is not int or not 0<=q['duration_us']<=3_000_000 or not isinstance(q['error'],str) or len(q['error'])>1024):raise ValueError('invalid continuous record query')
        sequences[stream]+=1
        C.datetime.fromisoformat(q['started'])
        if not seen[stream] or seen[stream][-1]!=phase:seen[stream].append(phase)
        ident=q['sequence']*8+A.STREAMS.index(stream)
        if q['error']:
            if q['answer']!='':raise ValueError('record failure claims answer')
            if q['wire'] not in (None,'') and len(base64.b64decode(q['wire'],validate=True))>4096:raise ValueError('oversized failed record response')
            failures.append(q)
        else:
            if q['answer'] not in ('192.0.2.10','192.0.2.20'):raise ValueError('wrong record sentinel value')
            C.verify_wire(q,expected_id=ident)
            flags=struct.unpack('!H',base64.b64decode(q['wire'])[2:4])[0]
            if flags != (0x8500 if stream.startswith('nsd-') else 0x8180):raise ValueError('wrong sentinel provenance')
        groups[phase][stream].append(q)
    for streams in groups.values():
        for stream,samples in streams.items():
            if len(samples)<8 or seen[stream]!=list(PHASES):raise ValueError('missing record transport coverage')
    accepted_conflicts=[name for name in CONFLICTS if outcomes[name]['exit']==0]
    return {'characterization_complete':True,'continuity_passed':not failures,'native_conflict_rejection_passed':not accepted_conflicts,
            'queries':sum(sequences.values()),'errors':len(failures),'failure_samples':failures,
            'accepted_conflicts':accepted_conflicts,'validation':outcomes,'typed_observations':len(labels),
            'phases':{p:{s:{'queries':len(v),'errors':sum(bool(q['error']) for q in v)} for s,v in streams.items()} for p,streams in groups.items()},
            'receipts':receipts,'profile':profile,'publisher_cuts':cuts,
            'scope':'unsigned single-zone record semantics; candidates classified without publication; fixed stub and explicit namespace flush on replacements; no concurrent/durable product recovery or stability acceptance'}
