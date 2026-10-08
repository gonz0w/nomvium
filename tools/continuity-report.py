# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed analysis of the bounded native continuity fixture's raw trace."""
import base64
import json
import math
import re
import struct
from datetime import datetime

PHASES = ('baseline', 'prepare-kill', 'published-kill', 'reload', 'rollback',
          'acklost-kill', 'recovered')
STREAMS = ('udp4', 'tcp4', 'udp6', 'tcp6')
CASES = ('service-login-class', 'controller-prepare-kill', 'controller-published-drift',
         'controller-reload', 'controller-rollback', 'controller-lost-acknowledgement',
         'controller-recovered', 'service-fd-diagnostics', 'continuity-cleanup')
BLOCKS = ('launch-limits', 'queries.jsonl', 'resources.tsv', 'events.tsv', 'resolver.log')
QUESTION = b'\x06router\x04home\x04arpa\x00\x00\x01\x00\x01'


def verify_wire(sample):
    """Independent narrow check for this fixed one-A-answer corpus, not a DNS library."""
    wire = base64.b64decode(sample['wire'], validate=True)
    if not 12 <= len(wire) <= 4096:
        raise ValueError('missing DNS response evidence')
    ident, flags, questions, answers, authority, additional = struct.unpack('!6H', wire[:12])
    expected_id = sample['sequence']*4 + STREAMS.index(sample['stream'])
    if (ident != expected_id or flags & 0x8000 == 0 or flags & 0x7a0f
            or (questions, answers, authority, additional) != (1, 1, 0, 0)
            or wire[12:12+len(QUESTION)] != QUESTION):
        raise ValueError('response header or question mismatch')
    record = wire[12+len(QUESTION):]
    if record.startswith(b'\xc0\x0c'):
        record = record[2:]
    elif record.startswith(QUESTION[:-4]):
        record = record[len(QUESTION)-4:]
    else:
        raise ValueError('response owner mismatch')
    if (len(record) != 14 or record[:4] != b'\x00\x01\x00\x01'
            or record[8:10] != b'\x00\x04'
            or '.'.join(str(b) for b in record[10:]) != sample['answer']):
        raise ValueError('response address mismatch')


def blocks(text):
    result = {}
    current = None
    for line in text.splitlines():
        if line.startswith('BEGIN\t'):
            name = line.removeprefix('BEGIN\t')
            if current is not None or name not in BLOCKS or name in result:
                raise ValueError('invalid continuity block')
            current = name
            result[name] = []
        elif line.startswith('END\t'):
            if current is None or line != 'END\t' + current:
                raise ValueError('invalid continuity block ending')
            current = None
        elif current is not None:
            result[current].append(line)
    if current is not None or set(result) != set(BLOCKS):
        raise ValueError('missing continuity trace')
    return result


def analyze(text):
    if len(text.encode()) > 32 * 1024 * 1024:
        raise ValueError('oversized continuity evidence')
    raw = blocks(text)
    if raw['launch-limits'] != ['6144 6144']:
        raise ValueError('service launch class not applied')
    if re.search(r'cannot increase|max open fds|too many open files|reducing',
                 '\n'.join(raw['resolver.log']), re.IGNORECASE):
        raise ValueError('resolver FD diagnostics')
    receipts = {}
    for line in text.splitlines():
        if line.startswith('RESEARCH\t'):
            fields = line.split('\t')
            if len(fields) != 3 or fields[1] in receipts:
                raise ValueError('invalid continuity receipt')
            receipts[fields[1]] = fields[2]
    if (set(receipts) != {'rc-subr-sha256', 'installed-login-conf-sha256',
                         'resolver-pid', 'outgoing-range', 'kernel-maxfiles', 'daemon-login-class'}
            or any(not re.fullmatch('[0-9a-f]{64}', receipts[key])
                   for key in ('rc-subr-sha256', 'installed-login-conf-sha256'))
            or not re.fullmatch('[1-9][0-9]*', receipts['resolver-pid'])
            or not re.fullmatch('[1-9][0-9]*', receipts['kernel-maxfiles'])
            or int(receipts['kernel-maxfiles']) < 6144
            or receipts['daemon-login-class'] != 'dns_lab_continuity'
            or receipts['outgoing-range'] != '4096'):
        raise ValueError('missing service profile receipt')
    resources = {}
    for line in raw['resources.tsv']:
        fields = line.split('\t')
        if (len(fields) != 3 or fields[0] not in PHASES or fields[0] in resources
                or not all(re.fullmatch('[1-9][0-9]*', v) for v in fields[1:])):
            raise ValueError('invalid resource sample')
        resources[fields[0]] = {'fds': int(fields[1]), 'rss_kib': int(fields[2])}
    if set(resources) != set(PHASES):
        raise ValueError('missing resource observations')
    events = []
    for line in raw['events.tsv']:
        fields = line.split('\t')
        if len(fields) != 2 or not fields[0].endswith('Z'):
            raise ValueError('invalid phase event')
        datetime.fromisoformat(fields[0])
        events.append(fields[1])
    if events != list(PHASES):
        raise ValueError('missing or reordered phase events')
    groups = {phase: {stream: [] for stream in STREAMS} for phase in PHASES}
    sequences = dict.fromkeys(STREAMS, 0)
    seen_phases = {stream: [] for stream in STREAMS}
    count = 0
    for line in raw['queries.jsonl']:
        sample = json.loads(line)
        if (not isinstance(sample, dict) or set(sample) != {
                'stream', 'sequence', 'phase', 'started', 'duration_us', 'wire', 'answer', 'error'}
                or sample['stream'] not in STREAMS or sample['phase'] not in PHASES
                or type(sample['sequence']) is not int or type(sample['duration_us']) is not int
                or sample['duration_us'] < 0 or sample['error'] != ''
                or sample['answer'] not in ('192.0.2.10', '192.0.2.20')
                or not isinstance(sample['started'], str) or not sample['started'].endswith('Z')):
            raise ValueError('failed or invalid continuous query')
        datetime.fromisoformat(sample['started'])
        stream, phase = sample['stream'], sample['phase']
        if (sample['sequence'] != sequences[stream] + 1 or sample['sequence'] > 3000
                or (phase in ('baseline', 'prepare-kill')
                    and sample['answer'] != '192.0.2.10')):
            raise ValueError('missing sequence or wrong pre-reload answer')
        verify_wire(sample)
        sequences[stream] += 1
        if not seen_phases[stream] or seen_phases[stream][-1] != phase:
            seen_phases[stream].append(phase)
        groups[phase][stream].append(sample['duration_us'])
        count += 1
    summary = {}
    for phase in PHASES:
        summary[phase] = {}
        for stream in STREAMS:
            durations = sorted(groups[phase][stream])
            if len(durations) < 8 or seen_phases[stream] != list(PHASES):
                raise ValueError('missing phase or transport coverage')
            summary[phase][stream] = {'queries': len(durations),
                                     'p95_us': durations[math.ceil(len(durations)*0.95)-1],
                                     'max_us': durations[-1]}
    return {'queries': count, 'errors': 0, 'phases': summary, 'resources': resources,
            'sampled_max_fds': max(v['fds'] for v in resources.values()),
            'sampled_max_rss_kib': max(v['rss_kib'] for v in resources.values()),
            'launch_fd_soft_limit': 6144, 'launch_fd_hard_limit': 6144,
            'scope': 'fixture rc.d and publication worker; low-rate local-record trace, not LOAD-01',
            'receipts': receipts}
