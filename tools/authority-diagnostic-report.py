# SPDX-License-Identifier: BSD-3-Clause
"""Bounded comparison of fresh and repaired authority fixtures, not qualification."""
import base64
from collections import deque
import hashlib
import importlib.util
import json
import re
import struct
from datetime import datetime
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('authority_report', Path(__file__).with_name('authority-report.py'))
A = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(A)
PHASES = ('baseline', *(f'history-{i}' for i in range(2, 6)), 'fault', 'repaired',
          *(f'update-{i}' for i in range(1, 9)), 'flush-zone', 'flush-infra')
BLOCKS = tuple(b for b in A.BLOCKS if b != 'authority-serial.log') + (
    'diagnostic-observations.log', 'diagnostic-cache.log', 'diagnostic-profile.tsv',
    'diagnostic.pcap.b64', 'diagnostic-capture.log')
CASES = ('service-login-class', 'diagnostic-complete', 'diagnostic-cleanup')
TIMING_ARMS = ('short-fresh', 'short-repaired', 'bounded-fresh', 'bounded-repaired')
LOGGING_ARMS = ('log3-first', 'log4-first', 'log4-second', 'log3-second')
TRACE_ARMS = ('trace4',)
TRACE_BLOCKS = ('trace/profile.tsv','trace/native.ktrace.b64','trace/kdump.log','trace/decode.log','trace/watch.log')


def packets(data, fixture='authority'):
    """Only microsecond PCAP, OpenBSD IPv4 loopback UDP and this public DNS corpus."""
    if fixture not in ('authority', 'retry'):raise ValueError('unknown capture fixture')
    port = 15454 if fixture == 'authority' else 15554
    if not 24 <= len(data) <= 8*1024*1024 or data[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'):
        raise ValueError('invalid capture size/magic')
    endian = '<' if data[0] == 0xd4 else '>'
    major, minor, zone, accuracy, snap, link = struct.unpack(endian+'HHiIII', data[4:24])
    # OpenBSD's native DLT_LOOP is 12; portable savefiles also use 108.
    if (major, minor, zone, accuracy, snap) != (2, 4, 0, 0, 4096) or link not in (0, 12, 108):
        raise ValueError('unsupported capture profile')
    result = [];offset = 24
    while offset < len(data):
        if len(result) >= 15000 or offset+16 > len(data):
            raise ValueError('capture limit/truncation')
        sec, usec, size, original = struct.unpack(endian+'4I', data[offset:offset+16]);offset += 16
        if usec >= 1_000_000 or size != original or not 44 <= size <= 4096 or offset+size > len(data):
            raise ValueError('truncated or invalid capture packet')
        frame = data[offset:offset+size];offset += size
        family = struct.unpack(('>' if link in (12, 108) else endian)+'I', frame[:4])[0]
        ip = frame[4:];ihl = (ip[0] & 15)*4
        if (family != 2 or ip[0] >> 4 != 4 or not 20 <= ihl <= 60 or len(ip) < ihl+8
                or struct.unpack('!H', ip[2:4])[0] != len(ip) or ip[9] != 17
                or struct.unpack('!H', ip[6:8])[0] & 0x3fff
                or ip[12:20] != b'\x7f\x00\x00\x01'*2):
            raise ValueError('unexpected loopback/IP packet')
        source, target, length, _ = struct.unpack('!4H', ip[ihl:ihl+8])
        wire = ip[ihl+8:]
        if length != len(wire)+8 or len(wire) < 12 or (source == port) == (target == port):
            raise ValueError('unexpected UDP fixture packet')
        ident, flags, questions, answers, authority, additional = struct.unpack('!6H', wire[:12])
        if questions != 1 or bool(flags & 0x8000) != (source == port):
            raise ValueError('unexpected DNS direction/question')
        labels = [];position = 12
        while True:
            if position >= len(wire) or len(labels) > 4:
                raise ValueError('invalid captured DNS name')
            count = wire[position];position += 1
            if not count:break
            if count > 63 or position+count > len(wire):raise ValueError('compressed/truncated capture question')
            labels.append(wire[position:position+count].decode('ascii').lower());position += count
        name = '.'.join(labels)+'.'
        if position+4 > len(wire):raise ValueError('missing capture question type')
        kind, qclass = struct.unpack('!2H', wire[position:position+4])
        allowed = (kind == 1 and re.fullmatch(r't(?:0[1-9]|[1-4][0-9]|5[0-6])\.retry\.test\.', name)) if fixture == 'retry' else (kind in (1, 5, 6, 28) and name in (
                'home.arpa.', 'router.home.arpa.', 'cache.home.arpa.', 'added.home.arpa.', 'host.home.arpa.', 'alias.home.arpa.'))
        if qclass != 1 or not allowed:
            raise ValueError('nonfixture capture question')
        result.append({'time_us': sec*1_000_000+usec, 'source': source, 'target': target,
                       'id': ident, 'name': name, 'type': kind, 'response': bool(flags & 0x8000),
                       'rcode': flags & 15, 'answers': answers, 'authority': authority, 'additional': additional,
                       'wire': base64.b64encode(wire).decode()})
    if not result or len(result) >= 15000:raise ValueError('empty/capped capture')
    return result


def query_output(lines, kind, expected_serial=None, expected_answer=None, authoritative=False):
    text = '\n'.join(lines)
    status = re.findall(r'status: ([A-Z]+),', text)
    count = re.findall(r'ANSWER: ([0-9]+),', text)
    flags = re.findall(r'flags: ([^;]+);', text)
    if len(status) != 1 or status[0] not in ('NOERROR', 'SERVFAIL') or len(count) != 1 or len(flags) != 1 or 'ad' in flags[0].split():
        raise ValueError('invalid diagnostic DNS output')
    if flags != [('qr aa rd' if status == ['NOERROR'] else 'qr rd') if authoritative else 'qr rd ra']:
        raise ValueError('wrong diagnostic response provenance')
    if status == ['SERVFAIL']:
        if count != ['0'] or re.search(r'^\S+\s+[0-9]+\s+IN\s+', text, re.MULTILINE):
            raise ValueError('SERVFAIL claims answer data')
        return {'status': 'SERVFAIL', 'answer': None}
    name = 'home.arpa.' if kind == 'SOA' else 'router.home.arpa.'
    found = re.findall(rf'^{re.escape(name)}\s+[0-9]+\s+IN\s+{kind}\s+(.+)$', text, re.MULTILINE)
    if count != ['1'] or len(found) != 1:raise ValueError('missing diagnostic answer')
    answer = found[0]
    if kind == 'A':
        if answer not in ('192.0.2.10', '192.0.2.20'):raise ValueError('wrong diagnostic A')
        if expected_answer is not None and answer != expected_answer:raise ValueError('wrong authoritative generation')
    else:
        match = re.fullmatch(r'ns.home.arpa. hostmaster.home.arpa. (20261008[0-9]{2}) 60 60 86400 120', answer)
        if not match or not 2026100801 <= int(match[1]) <= 2026100814:raise ValueError('wrong diagnostic SOA')
        answer = int(match[1])
        if expected_serial is not None and answer != expected_serial:raise ValueError('wrong authoritative serial')
    return {'status': 'NOERROR', 'answer': answer}


def packet_pairs(parsed):
    pending = {};elapsed = [];unmatched = 0
    for packet in parsed:
        key = (packet['target'] if packet['response'] else packet['source'], packet['id'], packet['name'], packet['type'])
        if not packet['response']:
            pending.setdefault(key, deque()).append(packet['time_us'])
        elif key in pending and pending[key]:
            duration = packet['time_us']-pending[key].popleft()
            if duration < 0:raise ValueError('capture reply precedes request')
            elapsed.append(duration)
        else:unmatched += 1
    return {'matched_pairs': len(elapsed), 'pending_requests': sum(len(v) for v in pending.values()),
            'unmatched_replies': unmatched, 'max_exchange_us': max(elapsed, default=None)}


def analyze(text, arm, verbosity=3, timing_profile=None, logging_arm=None):
    tracing = logging_arm in TRACE_ARMS
    if arm not in ('fresh', 'repaired') or verbosity not in (3, 4) or timing_profile not in (None,'short','bounded') or len(text.encode()) > (64 if tracing else 32)*1024*1024:raise ValueError('invalid diagnostic arm/size')
    if logging_arm is not None and (logging_arm not in LOGGING_ARMS+TRACE_ARMS or timing_profile or arm != 'fresh' or verbosity != (4 if tracing else int(logging_arm[3]))):
        raise ValueError('invalid logging comparison')
    cold_profile = timing_profile is not None or logging_arm is not None
    raw = A.CONTINUITY.blocks(text, BLOCKS+('diagnostic-reset.log',)+(TRACE_BLOCKS if tracing else ()) if cold_profile else BLOCKS);receipts = A.CONTINUITY.verify_receipts(text)
    if raw['launch-limits'] != ['6144 6144'] or raw['authority-probe.log']:raise ValueError('diagnostic launch/probe failure')
    profile = dict(line.split('\t') for line in raw['diagnostic-profile.tsv'])
    expected_profile = {
            'arm': 'diagnostic-'+arm, 'verbosity': str(verbosity), 'log-servfail': 'yes', 'outbound-msg-retry': '1',
            'infra-cache-min-rtt': '50', 'infra-cache-max-rtt': '500', 'val-max-restart': '1'}
    if timing_profile:
        if verbosity != 3:raise ValueError('timing comparison requires matched verbosity')
        expected_profile.update({'arm':'diagnostic-'+timing_profile+'-'+arm,'discard-timeout':'1900', 'unknown-server-time-limit':'376'})
        if timing_profile == 'bounded':expected_profile.update({'outbound-msg-retry':'5','infra-cache-max-rtt':'2000','discard-timeout':'5000'})
    if logging_arm:
        expected_profile.update({'arm':'diagnostic-'+logging_arm,'discard-timeout':'1900','unknown-server-time-limit':'376','logfile':'','use-syslog':'no'})
    if len(raw['diagnostic-profile.tsv']) != len(expected_profile) or profile != expected_profile:
        raise ValueError('diagnostic profile mismatch')
    log = '\n'.join(raw['resolver.log'])
    if cold_profile and len(log.encode()) >= 16777216:raise ValueError('oversized diagnostic log')
    if sum('info: start of service (unbound ' in line for line in raw['resolver.log']) != 1 or re.search(
            r'cannot increase|max open fds|too many open files|reducing.*(ports|fds)|Restart of unbound', log, re.IGNORECASE):
        raise ValueError('resolver restarted or reduced FDs')
    if re.findall(r'NSD version ([0-9.]+)', text) != ['4.15.2']:raise ValueError('wrong authority build')
    authority_profile = dict(line.split('\t') for line in raw['authority-profile.tsv'])
    if (len(raw['authority-profile.tsv']) != 6 or set(authority_profile) != {
            'nsd-fd-soft', 'nsd-fd-hard', 'nsd-control-sha256', 'nsd-checkzone-sha256', 'unbound-config-sha256', 'nsd-master-pid'}
            or any(not re.fullmatch('[0-9a-f]{64}', authority_profile[key]) for key in ('nsd-control-sha256', 'nsd-checkzone-sha256', 'unbound-config-sha256'))
            or any(not re.fullmatch('[1-9][0-9]*', authority_profile[key]) for key in ('nsd-fd-soft', 'nsd-fd-hard', 'nsd-master-pid'))):
        raise ValueError('missing native diagnostic identity')
    fixtures = A.CONTINUITY.observations(raw['authority-fixtures.log'], 'FILE', A.FILES)
    expected = {f'zone.{i}': A.zone(i) for i in range(1, 15)}
    expected['bad.zone'] = A.zone(1).replace('router IN A 192.0.2.10', 'router IN A NOT_A_VALID_IP')
    if {k: '\n'.join(v)+'\n' for k, v in fixtures.items()} != expected:raise ValueError('wrong diagnostic corpus')
    observed = A.CONTINUITY.observations(raw['diagnostic-observations.log'], 'OBSERVATION', PHASES)
    postconditions = {}
    for phase, lines in observed.items():
        index = 1 if phase == 'baseline' else int(phase[-1]) if phase.startswith('history-') else 5 if phase == 'fault' else 6 if phase == 'repaired' else int(phase.split('-')[1])+6 if phase.startswith('update-') else 14
        file = 'bad.zone' if phase == 'fault' and arm == 'repaired' else f'zone.{index}'
        checksum = hashlib.sha256(expected[file].encode()).hexdigest()
        if lines[:3] != ['FILE\t'+checksum, 'zone:\thome.arpa.', '\tstate: primary']:raise ValueError('published/control state mismatch')
        queries = A.CONTINUITY.observations(lines[3:], 'QUERY', ('15454\tSOA', '15454\tA', '15353\tSOA', '15353\tA'))
        last = 20 if index in (2, 4) or index >= 7 and index % 2 else 10
        fault = phase == 'fault' and arm == 'repaired'
        values = {key: query_output(value, key.split('\t')[1],
                  2026100800+index if key == '15454\tSOA' and not fault else None,
                  f'192.0.2.{last}' if key == '15454\tA' and not fault else None,
                  key.startswith('15454\t')) for key, value in queries.items()}
        for key in ('15454\tSOA', '15454\tA'):
            if values[key]['status'] != ('SERVFAIL' if fault else 'NOERROR'):raise ValueError('unexpected authority availability')
        if fault and values['15353\tA']['status'] != 'SERVFAIL':raise ValueError('fault missing from resolver observation')
        postconditions[phase] = values
    events = raw['events.tsv']
    fields = [line.split('\t') for line in events]
    if (len(events) != len(PHASES) or any(len(f) != 2 or not f[0].endswith('Z') for f in fields)
            or [f[1] for f in fields] != list(PHASES)):raise ValueError('missing diagnostic phases')
    for f in fields:datetime.fromisoformat(f[0])
    if len(raw['resources.tsv']) != len(PHASES):raise ValueError('missing diagnostic resources')
    for phase, line in zip(PHASES, raw['resources.tsv']):
        if not re.fullmatch(re.escape(phase)+r'\t[1-9][0-9]*\t[1-9][0-9]*', line):raise ValueError('invalid diagnostic resources')
    caches = A.CONTINUITY.observations(raw['diagnostic-cache.log'], 'CACHE', ('fault', 'repaired', 'after-updates', 'flush-zone', 'flush-infra'))
    for lines in caches.values():A.CONTINUITY.observations(lines, 'CONTROL', ('dump_cache', 'dump_infra', 'stats_noreset'))
    groups = {p: {s: [] for s in A.STREAMS} for p in PHASES};sequences = dict.fromkeys(A.STREAMS, 0);seen = {s: [] for s in A.STREAMS};failures = []
    for line in raw['queries.jsonl']:
        q = json.loads(line)
        if (not isinstance(q, dict) or set(q) != {'stream', 'sequence', 'phase', 'started', 'duration_us', 'wire', 'answer', 'error'}
                or q['stream'] not in A.STREAMS or q['phase'] not in PHASES or type(q['sequence']) is not int
                or type(q['duration_us']) is not int or not 0 <= q['duration_us'] <= 5_000_000
                or not isinstance(q['started'], str) or not q['started'].endswith('Z')
                or not isinstance(q['answer'], str) or not isinstance(q['error'], str) or len(q['error']) > 1024
                or q['wire'] is not None and not isinstance(q['wire'], str)):raise ValueError('invalid diagnostic sample')
        datetime.fromisoformat(q['started']);stream = q['stream'];phase = q['phase'];sequences[stream] += 1
        if q['sequence'] != sequences[stream] or sequences[stream] > 3000:raise ValueError('missing diagnostic sequence')
        if not seen[stream] or seen[stream][-1] != phase:seen[stream].append(phase)
        ident = q['sequence']*8+A.STREAMS.index(stream)
        if q['error']:
            if q['answer']:raise ValueError('failed diagnostic query claims answer')
            if q['wire'] is not None and not (cold_profile and q['wire']=='' and 'udp' in stream):
                wire = base64.b64decode(q['wire'], validate=True)
                flags = 0x8102 if stream.startswith('nsd-') else 0x8182
                if wire != struct.pack('!6H', ident, flags, 1, 0, 0, 0)+A.CONTINUITY.QUESTION or q['error'] != f'invalid DNS response flags: {flags:04x}':raise ValueError('unexpected diagnostic error response')
            failures.append(q)
        else:
            if q['answer'] not in ('192.0.2.10', '192.0.2.20'):raise ValueError('wrong diagnostic answer')
            A.CONTINUITY.verify_wire(q, expected_id=ident)
            flags = struct.unpack('!H', base64.b64decode(q['wire'])[2:4])[0]
            if flags & 0x20 or not flags & (0x400 if stream.startswith('nsd-') else 0x80):raise ValueError('wrong diagnostic provenance')
        groups[phase][stream].append(q)
    for phase, streams in groups.items():
        for stream, samples in streams.items():
            if len(samples) < 8 or seen[stream] != list(PHASES):raise ValueError('missing diagnostic transport coverage')
            if phase == 'fault' and arm == 'repaired' and not any(s['error'] for s in samples):raise ValueError('missing injected fault sample')
    capture = base64.b64decode(''.join(raw['diagnostic.pcap.b64']), validate=True);parsed = packets(capture)
    if re.findall(r'^([0-9]+) packets dropped by kernel$', '\n'.join(raw['diagnostic-capture.log']), re.MULTILINE) != ['0']:raise ValueError('capture loss/unverified capture')
    unexpected = [q for q in failures if not (arm == 'repaired' and q['phase'] == 'fault')]
    result = {'characterization_complete': True, 'arm': arm, 'queries': sum(sequences.values()), 'errors': len(failures),
            'unexpected_errors': len(unexpected), 'continuity_passed': not failures, 'validated_update_continuity_passed': not unexpected,
            'failure_samples': failures, 'postconditions': postconditions, 'receipts': receipts, 'profile': profile, 'authority_profile': authority_profile,
            'phases': {p: {s: {'queries': len(v), 'errors': sum(bool(q['error']) for q in v)} for s, v in streams.items()} for p, streams in groups.items()},
            'capture_sha256': hashlib.sha256(capture).hexdigest(), 'capture_packets': len(parsed),
            'capture_pairs': packet_pairs(parsed),
            'captured_response_rcodes': {str(code): sum(q['response'] and q['rcode'] == code for q in parsed) for code in range(16)},
            'scope': 'paired low-rate unsigned private-zone diagnostics with verbosity overhead; IPv4 UDP capture includes direct clients and upstream; not load, failure rate or backend acceptance'}
    if cold_profile:
        resets = A.CONTINUITY.observations(raw['diagnostic-reset.log'],'RESET',('initial','flush-infra'))
        resets = {k:A.CONTINUITY.observations(v,'CONTROL',('before','after')) for k,v in resets.items()}
        if resets['initial']['after']:raise ValueError('initial cold infrastructure reset not observed')
        result.update(initial_cold_infrastructure_reset_observed=True,
                      final_flush_scope='all infrastructure in disposable resolver',
                      final_post_flush_infrastructure_empty=not resets['flush-infra']['after'],
                      resolver_log_bytes=len(log.encode()))
        if timing_profile:result['timing_profile']=timing_profile
    if logging_arm:
        latencies = {}
        for stream in A.STREAMS:
            durations = sorted(q['duration_us'] for streams in groups.values() for q in streams[stream])
            # Nearest-rank percentiles include failed requests; these are fixture measurements.
            latencies[stream] = {str(p):durations[(len(durations)*p+99)//100-1] for p in (50,95,99,100)}
        timeouts=sum('upstream server timeout' in line for line in raw['resolver.log'])
        snapshot_errors=sum(v['status']!='NOERROR' for phase in postconditions.values() for v in phase.values())
        result.update(logging_arm=logging_arm, client_exchange_us_percentiles=latencies,
                      upstream_timeout_decisions=timeouts, snapshot_errors=snapshot_errors,
                      resolver_log_lines=len(raw['resolver.log']),
                      continuity_passed=not failures and not snapshot_errors and not timeouts,
                      validated_update_continuity_passed=not unexpected and not snapshot_errors and not timeouts)
    return result
