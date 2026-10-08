# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed analysis of the bounded native continuity fixture's raw trace."""
import base64
import json
import math
import re
import struct
from datetime import datetime

PHASES = ('baseline', 'prepare-kill', 'published-kill', 'reload', 'rollback',
          'acklost-kill', 'recovered', 'runtime-add', 'runtime-append',
          'runtime-specific-remove', 'runtime-name-remove', 'runtime-readd',
          'keep-cache', 'reload-flush', 'cache-recovered', 'runtime-persisted')
STREAMS = ('udp4', 'tcp4', 'udp6', 'tcp6')
CASES = ('service-login-class', 'controller-prepare-kill', 'controller-published-drift',
         'controller-reload', 'controller-rollback', 'controller-lost-acknowledgement',
         'controller-recovered', 'service-fd-diagnostics', 'continuity-cleanup',
         'runtime-add-drift', 'runtime-add-is-additive', 'runtime-specific-remove',
         'runtime-name-remove-all-types', 'runtime-readd-drift',
         'keep-cache-authenticated-positive', 'keep-cache-authenticated-negative',
         'keep-cache-authenticated-nodata', 'keep-cache-reconciles-runtime-drift',
         'ordinary-reload-drops-positive-cache', 'cache-authority-recovered',
         'update-validation-remains-enforced', 'published-runtime-record-reconciled')
BLOCKS = ('launch-limits', 'queries.jsonl', 'resources.tsv', 'events.tsv', 'resolver.log',
          'update-observations.log', 'cache-observations.log')
QUESTION = b'\x06router\x04home\x04arpa\x00\x00\x01\x00\x01'
RUNTIME_PHASES = ('runtime-add', 'runtime-append', 'runtime-specific-remove',
                  'runtime-name-remove', 'runtime-readd', 'keep-cache', 'runtime-persisted')
CACHE_EXPECTATIONS = {
    **{f'{prefix}-{kind}': status for prefix in ('prime', 'recovered')
       for kind, status in (('positive', 'NOERROR'), ('negative', 'NXDOMAIN'), ('nodata', 'NOERROR'))},
    **{f'{phase}-cached': 'NOERROR' for phase in RUNTIME_PHASES[:5]},
    'retained-positive': 'NOERROR', 'retained-negative': 'NXDOMAIN', 'retained-nodata': 'NOERROR',
    'flushed-positive': 'SERVFAIL', 'recovered-bogus': 'SERVFAIL',
}


def observations(lines, marker, expected):
    result = {}
    current = None
    for line in lines:
        if line.startswith(marker + '\t'):
            current = line.removeprefix(marker + '\t')
            if current not in expected or current in result:
                raise ValueError('unknown or duplicate update observation')
            result[current] = []
        elif current is None:
            raise ValueError('unlabelled update observation')
        else:
            result[current].append(line)
    if set(result) != set(expected):
        raise ValueError('missing update observations')
    return result


def verify_updates(raw):
    runtime = observations(raw['update-observations.log'], 'OBSERVATION', RUNTIME_PHASES)
    a10, a20, aaaa = ('A 192.0.2.10', 'A 192.0.2.20', 'AAAA 2001:db8::20')
    expected = ((a10,), (a10, a20, aaaa), (a20, aaaa), (), (a20,), (), (a20,))
    for phase, values in zip(RUNTIME_PHASES, expected):
        found = []
        router = 0
        for line in runtime[phase]:
            fields = line.split()
            if len(fields) != 5 or fields[1:3] != ['60', 'IN']:
                raise ValueError('malformed runtime record observation')
            if fields[0] == 'runtime.home.arpa.':
                found.append(' '.join(fields[3:]))
            elif fields != ['router.home.arpa.', '60', 'IN', 'A', '192.0.2.10']:
                raise ValueError('unexpected runtime namespace observation')
            else:
                router += 1
        if router != 1 or sorted(found) != sorted(values):
            raise ValueError('runtime RRset semantics mismatch')
    cache = observations(raw['cache-observations.log'], 'CACHE', CACHE_EXPECTATIONS)
    for label, status in CACHE_EXPECTATIONS.items():
        text = '\n'.join(cache[label])
        statuses = re.findall(r'status: ([A-Z]+),', text)
        ad = bool(re.search(r'flags: [^;]*\bad\b', text))
        if statuses != [status] or ad != (status != 'SERVFAIL'):
            raise ValueError('cache status or DNSSEC authentication mismatch')
        if 'nodata' in label or status != 'NOERROR':
            if not re.search(r'ANSWER: 0,', text):
                raise ValueError('unexpected data in negative response')
        elif not re.search(r'^cache\.secure\.test\.\s+[0-9]+\s+IN\s+A\s+192\.0\.2\.34$', text, re.MULTILINE):
            raise ValueError('cached positive answer mismatch')
    return {'runtime_phases': list(runtime), 'cache_cases': CACHE_EXPECTATIONS,
            'runtime_changes_persist_without_publication': False,
            'local_data_add_is_rrset_replacement': False,
            'reload_keep_cache_retains_validated_positive_negative_nodata': True}


def verify_wire(sample, question=QUESTION, expected_id=None):
    """Independent narrow check for this fixed one-A-answer corpus, not a DNS library."""
    wire = base64.b64decode(sample['wire'], validate=True)
    if not 12 <= len(wire) <= 4096:
        raise ValueError('missing DNS response evidence')
    ident, flags, questions, answers, authority, additional = struct.unpack('!6H', wire[:12])
    if expected_id is None:
        expected_id = sample['sequence']*4 + STREAMS.index(sample['stream'])
    if (ident != expected_id or flags & 0x8000 == 0 or flags & 0x7a0f
            or (questions, answers, authority, additional) != (1, 1, 0, 0)
            or wire[12:12+len(question)] != question):
        raise ValueError('response header or question mismatch')
    record = wire[12+len(question):]
    if record.startswith(b'\xc0\x0c'):
        record = record[2:]
    elif record.startswith(question[:-4]):
        record = record[len(question)-4:]
    else:
        raise ValueError('response owner mismatch')
    if (len(record) != 14 or record[:4] != b'\x00\x01\x00\x01'
            or record[8:10] != b'\x00\x04'
            or '.'.join(str(b) for b in record[10:]) != sample['answer']):
        raise ValueError('response address mismatch')


def blocks(text, expected=BLOCKS):
    result = {}
    current = None
    for line in text.splitlines():
        if line.startswith('BEGIN\t'):
            name = line.removeprefix('BEGIN\t')
            if current is not None or name not in expected or name in result:
                raise ValueError('invalid continuity block')
            current = name
            result[name] = []
        elif line.startswith('END\t'):
            if current is None or line != 'END\t' + current:
                raise ValueError('invalid continuity block ending')
            current = None
        elif current is not None:
            result[current].append(line)
    if current is not None or set(result) != set(expected):
        raise ValueError('missing continuity trace')
    return result


def verify_receipts(text):
    receipts = {}
    for line in text.splitlines():
        if line.startswith('RESEARCH\t'):
            fields = line.split('\t')
            if len(fields) != 3 or fields[1] in receipts:
                raise ValueError('invalid continuity receipt')
            receipts[fields[1]] = fields[2]
    if (set(receipts) != {'rc-subr-sha256', 'installed-login-conf-sha256',
                         'resolver-pid', 'outgoing-range', 'kernel-maxfiles', 'daemon-login-class', 'nsd-sha256'}
            or any(not re.fullmatch('[0-9a-f]{64}', receipts[key])
                   for key in ('rc-subr-sha256', 'installed-login-conf-sha256', 'nsd-sha256'))
            or not re.fullmatch('[1-9][0-9]*', receipts['resolver-pid'])
            or not re.fullmatch('[1-9][0-9]*', receipts['kernel-maxfiles'])
            or int(receipts['kernel-maxfiles']) < 6144
            or receipts['daemon-login-class'] != 'dns_lab_continuity'
            or receipts['outgoing-range'] != '4096'):
        raise ValueError('missing service profile receipt')
    return receipts


def analyze(text):
    if len(text.encode()) > 32 * 1024 * 1024:
        raise ValueError('oversized continuity evidence')
    raw = blocks(text)
    if raw['launch-limits'] != ['6144 6144']:
        raise ValueError('service launch class not applied')
    if re.search(r'cannot increase|max open fds|too many open files|reducing',
                 '\n'.join(raw['resolver.log']), re.IGNORECASE):
        raise ValueError('resolver FD diagnostics')
    updates = verify_updates(raw)
    receipts = verify_receipts(text)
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
            'receipts': receipts, 'updates': updates}
