# SPDX-License-Identifier: BSD-3-Clause
"""Independent raw-evidence checks for native private-zone publication research."""
import base64
import hashlib
import importlib.util
import json
import math
import re
import struct
from datetime import datetime
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('continuity_report', Path(__file__).with_name('continuity-report.py'))
CONTINUITY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTINUITY)
STREAMS = tuple(prefix+stream for prefix in ('nsd-', 'resolver-') for stream in CONTINUITY.STREAMS)
PHASES = ('baseline', 'invalid-candidate', 'prepare-kill', 'published-kill', 'reload',
          'cache-flush', 'rollback', 'acklost-kill', 'recovered', 'native-invalid', 'repaired',
          *(f'repeat-{i}' for i in range(1, 9)))
CASES = ('service-login-class', 'authority-baseline', 'authority-invalid-preserves',
         'authority-prepare-kill', 'authority-published-drift', 'authority-reload',
         'authority-aaaa-alias', 'authority-cache-drift-observed', 'authority-cache-reconciled',
         'authority-rollback', 'authority-lost-acknowledgement', 'authority-recovered',
         'authority-native-invalid-unloads', 'authority-repaired',
         'authority-repeated-publication', 'authority-resolver-independent', 'authority-cleanup')
BLOCKS = ('launch-limits', 'queries.jsonl', 'resources.tsv', 'events.tsv', 'resolver.log',
          'update-observations.log', 'cache-observations.log', 'authority-observations.tsv',
          'authority-cache.log', 'authority-fixtures.log', 'authority-profile.tsv',
          'authority-probe.log', 'authority-types.log', 'authority-serial.log',
          'zone-status', 'soa-observed', 'nsd/nsd.log')
FILES = tuple(f'zone.{i}' for i in range(1, 15))+('bad.zone',)
OBSERVED = ((1, 1, 10), (1, 1, 10), (1, 1, 10), (2, 1, 10), (2, 2, 20), (2, 2, 20),
            (3, 3, 10), (4, 4, 20), (5, 5, 10), ('bad', None, None), (6, 6, 10),
            *((i, i, 20 if i % 2 else 10) for i in range(7, 15)))
CACHE = {f'{prefix}-{kind}': ('NXDOMAIN' if kind == 'negative' and prefix in ('prime', 'stale') else 'NOERROR',
                             0 if kind in ('negative', 'nodata') and prefix in ('prime', 'stale') else 1,
                             10 if prefix in ('prime', 'stale') else 20,
                             {'positive': 'cache', 'negative': 'added', 'nodata': 'host'}[kind])
         for prefix in ('prime', 'stale', 'direct', 'flushed') for kind in ('positive', 'negative', 'nodata')}


def zone(index):
    last = 20 if index in (2, 4) or index >= 7 and index % 2 else 10
    text = (f'$ORIGIN home.arpa.\n$TTL 0\n'
            f'@ 120 IN SOA ns.home.arpa. hostmaster.home.arpa. ( {2026100800+index} 60 60 86400 120 )\n'
            f'@ IN NS ns.home.arpa.\nns IN A 127.0.0.1\nrouter IN A 192.0.2.{last}\n'
            f'cache 120 IN A 192.0.2.{last}\nhost IN AAAA 2001:db8::{last}\nalias IN CNAME router.home.arpa.\n')
    if last == 20:
        text += 'added IN A 192.0.2.20\nhost IN A 192.0.2.20\n'
    return text


def serial_observation(lines, serial):
    """Primary control metadata does not contain the served generation."""
    text = '\n'.join(lines)
    if (re.findall(r'^zone:\s+(\S+)$', text, re.MULTILINE) != ['home.arpa.']
            or re.findall(r'^\s+state:\s+(\S+)$', text, re.MULTILINE) != ['primary']
            or re.findall(r'status: ([A-Z]+),', text) != ['SERVFAIL' if serial is None else 'NOERROR']
            or re.findall(r'ANSWER: ([0-9]+),', text) != ['0' if serial is None else '1']
            or re.findall(r'flags: ([^;]+);', text) != ['qr rd' if serial is None else 'qr aa rd']
            or re.findall(r'^home\.arpa\.\s+[0-9]+\s+IN\s+SOA\s+(.+)$', text, re.MULTILINE)
                != ([] if serial is None else [f'ns.home.arpa. hostmaster.home.arpa. {serial} 60 60 86400 120'])):
        raise ValueError('primary status/authoritative served SOA mismatch')


def analyze(text):
    if len(text.encode()) > 32*1024*1024:
        raise ValueError('oversized authority evidence')
    raw = CONTINUITY.blocks(text, BLOCKS)
    receipts = CONTINUITY.verify_receipts(text)
    if raw['launch-limits'] != ['6144 6144'] or raw['authority-probe.log']:
        raise ValueError('authority launch/probe failure')
    resolver_log = '\n'.join(raw['resolver.log'])
    if (sum('info: start of service (unbound ' in line for line in raw['resolver.log']) != 1
            or re.search(r'cannot increase|max open fds|too many open files|reducing|Restart of unbound', resolver_log, re.IGNORECASE)):
        raise ValueError('resolver reloaded or FD diagnostics')
    if re.findall(r'NSD version ([0-9.]+)', text) != ['4.15.2']:
        raise ValueError('authority build mismatch')
    profile = {}
    for line in raw['authority-profile.tsv']:
        fields = line.split('\t')
        if len(fields) != 2 or fields[0] in profile:
            raise ValueError('invalid authority profile')
        profile[fields[0]] = fields[1]
    if (set(profile) != {'nsd-fd-soft', 'nsd-fd-hard', 'nsd-control-sha256', 'nsd-checkzone-sha256',
                         'nsd-master-pid', 'unbound-config-sha256'}
            or any(not re.fullmatch('[0-9a-f]{64}', profile[key]) for key in ('nsd-control-sha256', 'nsd-checkzone-sha256', 'unbound-config-sha256'))
            or any(not re.fullmatch('[1-9][0-9]*', profile[key]) for key in ('nsd-fd-soft', 'nsd-fd-hard', 'nsd-master-pid'))):
        raise ValueError('missing authority profile')
    fixtures = CONTINUITY.observations(raw['authority-fixtures.log'], 'FILE', FILES)
    fixture_text = {key: '\n'.join(lines)+'\n' for key, lines in fixtures.items()}
    expected_files = {f'zone.{i}': zone(i) for i in range(1, 15)}
    expected_files['bad.zone'] = zone(1).replace('router IN A 192.0.2.10', 'router IN A NOT_A_VALID_IP')
    if fixture_text != expected_files:
        raise ValueError('wrong authority zone corpus')
    observations = raw['authority-observations.tsv']
    if len(observations) != len(PHASES):
        raise ValueError('missing authority publication observations')
    serials = CONTINUITY.observations(raw['authority-serial.log'], 'SERIAL', PHASES)
    for phase, observation, (file_index, serial_index, last) in zip(PHASES, observations, OBSERVED):
        file = 'bad.zone' if file_index == 'bad' else f'zone.{file_index}'
        checksum = hashlib.sha256(expected_files[file].encode()).hexdigest()
        serial = None if serial_index is None else 2026100800+serial_index
        expected = [phase, file, checksum, 'unloaded' if serial is None else str(serial),
                    'SERVFAIL' if serial is None else f'192.0.2.{last}',
                    'SERVFAIL' if serial is None else f'192.0.2.{last}', '1']
        if observation.split('\t') != expected:
            raise ValueError('published/served/resolver state mismatch')
        serial_observation(serials[phase], serial)
    serial_observation(raw['zone-status']+raw['soa-observed'], 2026100814)
    cache = CONTINUITY.observations(raw['authority-cache.log'], 'CACHE', CACHE)
    for label, (status, count, last, name) in CACHE.items():
        output = '\n'.join(cache[label])
        if (re.findall(r'status: ([A-Z]+),', output) != [status]
                or re.findall(r'ANSWER: ([0-9]+),', output) != [str(count)]
                or re.search(r'flags: [^;]*\bad\b', output)):
            raise ValueError('authority cache status mismatch')
        if count:
            if not re.search(rf'^{name}\.home\.arpa\.\s+[0-9]+\s+IN\s+A\s+192\.0\.2\.{last}$', output, re.MULTILINE):
                raise ValueError('authority cache answer mismatch')
        elif not re.search(r'^home\.arpa\.\s+[0-9]+\s+IN\s+SOA\s', output, re.MULTILINE):
            raise ValueError('negative authority provenance missing')
    expected_types = []
    for address in ('@127.0.0.1', '@::1'):
        for port in (15454, 15353):
            expected_types.extend([f'TYPES\t{address}\t{port}', '2001:db8::20', 'router.home.arpa.'])
    if raw['authority-types.log'] != expected_types:
        raise ValueError('authority AAAA/alias mismatch')
    if not re.search(r'bad.*address|syntax error|invalid.*address|failed.*zone|cannot.*zone|could.*zone|zone.*error', '\n'.join(raw['nsd/nsd.log']), re.IGNORECASE):
        raise ValueError('native zone rejection not observed')
    resources = {}
    for phase, line in zip(PHASES, raw['resources.tsv']):
        fields = line.split('\t')
        if len(fields) != 3 or fields[0] != phase or any(not re.fullmatch('[1-9][0-9]*', v) for v in fields[1:]):
            raise ValueError('invalid authority resources')
        resources[phase] = {'fds': int(fields[1]), 'rss_kib': int(fields[2])}
    if len(resources) != len(PHASES) or len(raw['resources.tsv']) != len(PHASES):
        raise ValueError('missing authority resources')
    events = []
    for line in raw['events.tsv']:
        fields = line.split('\t')
        if len(fields) != 2 or not fields[0].endswith('Z'):
            raise ValueError('invalid authority event')
        datetime.fromisoformat(fields[0]);events.append(fields[1])
    if events != list(PHASES):
        raise ValueError('missing/reordered authority events')
    groups = {phase: {stream: [] for stream in STREAMS} for phase in PHASES}
    sequences = dict.fromkeys(STREAMS, 0)
    seen = {stream: [] for stream in STREAMS}
    failures = []
    for line in raw['queries.jsonl']:
        sample = json.loads(line)
        if (not isinstance(sample, dict) or set(sample) != {'stream', 'sequence', 'phase', 'started', 'duration_us', 'wire', 'answer', 'error'}
                or sample['stream'] not in STREAMS or sample['phase'] not in PHASES
                or type(sample['sequence']) is not int or type(sample['duration_us']) is not int
                or not 0 <= sample['duration_us'] <= 5_000_000
                or not isinstance(sample['error'], str) or len(sample['error']) > 1024
                or not isinstance(sample['started'], str) or not sample['started'].endswith('Z')):
            raise ValueError('invalid authority continuous sample')
        datetime.fromisoformat(sample['started'])
        stream, phase = sample['stream'], sample['phase']
        if not sample['sequence'] == sequences[stream]+1 <= 3000:
            raise ValueError('missing authority query sequence')
        sequences[stream] += 1
        if not seen[stream] or seen[stream][-1] != phase:
            seen[stream].append(phase)
        if sample['error']:
            if sample['answer']:
                raise ValueError('failed authority query claims answer')
            if sample['wire'] is not None:
                wire = base64.b64decode(sample['wire'], validate=True)
            if phase == 'native-invalid':
                flags = 0x8102 if stream.startswith('nsd-') else 0x8182
                expected_wire = struct.pack('!6H', sample['sequence']*8+STREAMS.index(stream), flags, 1, 0, 0, 0)+CONTINUITY.QUESTION
                if sample['wire'] is None or wire != expected_wire or sample['error'] != f'invalid DNS response flags: {flags:04x}':
                    raise ValueError('injected invalid zone did not retain exact SERVFAIL')
            failures.append(sample)
        else:
            if sample['answer'] not in ('192.0.2.10', '192.0.2.20') or phase in PHASES[:4] and sample['answer'] != '192.0.2.10':
                raise ValueError('wrong authority answer')
            CONTINUITY.verify_wire(sample, expected_id=sample['sequence']*8+STREAMS.index(stream))
            flags = struct.unpack('!H', base64.b64decode(sample['wire'])[2:4])[0]
            if flags & 0x20 or stream.startswith('nsd-') and not flags & 0x400 or stream.startswith('resolver-') and not flags & 0x80:
                raise ValueError('authority/resolver provenance mismatch')
        groups[phase][stream].append(sample)
    summary = {}
    for phase in PHASES:
        summary[phase] = {}
        for stream in STREAMS:
            samples = groups[phase][stream]
            if len(samples) < 8 or seen[stream] != list(PHASES):
                raise ValueError('missing authority transport/phase coverage')
            if phase == 'native-invalid' and not any(s['error'] for s in samples):
                raise ValueError('injected zone outage missing from transport trace')
            durations = sorted(s['duration_us'] for s in samples)
            summary[phase][stream] = {'queries': len(samples), 'errors': sum(bool(s['error']) for s in samples),
                                     'max_us': durations[-1], 'p95_us': durations[math.ceil(len(durations)*0.95)-1]}
    return {'characterization_complete': True, 'continuity_passed': not failures,
            'validated_publication_continuity_passed': not any(s['phase'] != 'native-invalid' for s in failures),
            'injected_invalid_zone_errors': sum(s['phase'] == 'native-invalid' for s in failures),
            'queries': sum(sequences.values()), 'errors': len(failures), 'failure_samples': failures,
            'phases': summary, 'resources': resources, 'receipts': receipts, 'authority_profile': profile,
            'sampled_max_fds': max(v['fds'] for v in resources.values()),
            'sampled_max_rss_kib': max(v['rss_kib'] for v in resources.values()),
            'resolver_reload_count': 0, 'cache_reconciliation': 'stale positive/NXDOMAIN/NODATA observed; scoped zone flush reconciled',
            'scope': 'unsigned single private zone, low-rate closed-loop direct NSD and resolver queries; not guaranteed in-flight NSD queries, load, atomic multi-zone publication or product recovery'}
