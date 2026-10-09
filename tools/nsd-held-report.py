# SPDX-License-Identifier: BSD-3-Clause
"""Verify connection survival and generations without claiming an admitted query."""
import base64
import hashlib
import importlib.util
import ipaddress
import json
import re
import struct
from datetime import datetime, timedelta
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('authority_report', Path(__file__).with_name('authority-report.py'))
AUTHORITY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUTHORITY)
C = AUTHORITY.CONTINUITY
MODES = ('baseline', 'reload', 'prepare-kill', 'published-kill', 'acklost-kill', 'rejected')
STREAMS = ('tcp4', 'tcp6')
CASES = ('service-login-class', 'nsd-held-trials', 'nsd-held-cleanup')
BLOCKS = ('launch-limits', 'resolver.log', 'nsd/nsd.log', 'nsd-held.jsonl',
          'nsd-held-events.tsv', 'nsd-held-observations.tsv', 'nsd-held-corpus.log',
          'nsd-held-profile.tsv', 'nsd-held-probe.log', 'nsd-held-validation.log',
          'nsd-held-direct.log', 'nsd-held-nsd.conf', 'nsd-held-unbound.conf')
FIELDS = {'mode', 'stream', 'sequence', 'started', 'warm_completed', 'partial_sent',
          'released', 'completed', 'local', 'remote', 'prefix', 'warm_request',
          'warm_wire', 'warm_answer', 'request', 'wire', 'answer', 'error',
          'fresh_request', 'fresh_wire', 'fresh_answer', 'fresh_error'}


def plan():
    serial, last = 2026100801, 10
    sequence = 0
    for mode in MODES:
        for round_number in range(1, 9):
            for stream in STREAMS:
                sequence += 1
                candidate = 2026100801+sequence
                candidate_last = 20 if last == 10 else 10
                old = (serial, last)
                control_disk = (candidate, candidate_last) if mode in ('reload', 'published-kill', 'acklost-kill') else old
                control_served = (candidate, candidate_last) if mode in ('reload', 'acklost-kill') else old
                if mode not in ('baseline', 'rejected'):
                    serial, last = candidate, candidate_last
                yield {'sequence': sequence, 'mode': mode, 'stream': stream,
                       'token': f'{mode}-{stream}-{round_number}', 'old': old,
                       'candidate': (candidate, candidate_last), 'control_disk': control_disk,
                       'control_served': control_served, 'recovery': (serial, last)}


def zone(serial, last):
    value = AUTHORITY.zone(1).replace('2026100801', str(serial))
    if last == 20:
        value = value.replace('192.0.2.10', '192.0.2.20').replace('2001:db8::10', '2001:db8::20')
        value += 'added IN A 192.0.2.20\nhost IN A 192.0.2.20\n'
    return value


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def timestamp(value):
    if not isinstance(value, str) or not value.endswith('Z'):
        raise ValueError('invalid NSD held timestamp')
    return datetime.fromisoformat(value)


def wire(sample, prefix, ident, expected=None):
    answer = sample[prefix+'answer']
    if answer not in ('192.0.2.10', '192.0.2.20') or expected is not None and answer != f'192.0.2.{expected}':
        raise ValueError('wrong NSD connection generation')
    data = base64.b64decode(sample[prefix+'wire'], validate=True)
    if len(data) < 12 or struct.unpack('!H', data[2:4])[0] != 0x8500:
        raise ValueError('wrong authoritative connection provenance')
    C.verify_wire({'wire': sample[prefix+'wire'], 'answer': answer}, expected_id=ident)


def endpoint(value, stream, remote=False):
    expected_ip = '127.0.0.1' if stream == 'tcp4' else '::1'
    match = re.fullmatch(r'(127\.0\.0\.1|\[::1\]):([0-9]+)', value) if isinstance(value, str) else None
    if match is None or str(ipaddress.ip_address(match[1].strip('[]'))) != expected_ip:
        raise ValueError('non-loopback held endpoint')
    if not 1 <= int(match[2]) <= 65535 or remote and int(match[2]) != 15454:
        raise ValueError('wrong held endpoint port')


def analyze(text):
    if len(text.encode()) > 8*1024*1024:
        raise ValueError('oversized NSD held evidence')
    raw = C.blocks(text, BLOCKS)
    receipts = C.verify_receipts(text)
    if raw['launch-limits'] != ['6144 6144'] or raw['nsd-held-probe.log']:
        raise ValueError('held launcher/probe failure')
    if (sum('info: start of service (unbound ' in line for line in raw['resolver.log']) != 1
            or re.search(r'cannot increase|max open fds|too many open files|reducing|Restart of unbound', '\n'.join(raw['resolver.log']), re.IGNORECASE)):
        raise ValueError('resolver restart or limits failure')
    profile_lines = raw['nsd-held-profile.tsv']
    profile = dict(line.split('\t') for line in profile_lines[:5])
    if (len(profile) != 5 or set(profile) != {'nsd-version', 'tcp-timeout', 'nsd-pid', 'nsd-config', 'resolver-config'}
            or profile['nsd-version'] != 'NSD version 4.15.2' or profile['tcp-timeout'] != '15'
            or not re.fullmatch('[1-9][0-9]*', profile['nsd-pid'])):
        raise ValueError('missing NSD held profile')
    for name, key in (('nsd', 'nsd-config'), ('unbound', 'resolver-config')):
        if profile[key] != digest('\n'.join(raw['nsd-held-'+name+'.conf'])+'\n'):
            raise ValueError('native configuration hash mismatch')
    # Native NSD accepts multiple options per line; retain option/value and
    # exact-file hash checks rather than assuming one option on each line.
    if re.findall(r'(?:^|[ \t])tcp-timeout:\s*([0-9]+)(?=[ \t]|$)', '\n'.join(raw['nsd-held-nsd.conf']), re.MULTILINE) != ['15']:
        raise ValueError('missing bounded NSD TCP timeout')
    plans = list(plan())
    corpus = C.observations(raw['nsd-held-corpus.log'], 'FILE', tuple(str(i) for i in range(2026100801, 2026100898)))
    expected_corpus = {2026100801: 10, **{p['candidate'][0]: p['candidate'][1] for p in plans}}
    if any('\n'.join(corpus[str(serial)])+'\n' != zone(serial, last) for serial, last in expected_corpus.items()):
        raise ValueError('altered NSD publication corpus')
    samples = [json.loads(line) for line in raw['nsd-held.jsonl']]
    if len(samples) != 96 or len(raw['nsd-held-observations.tsv']) != 192 or len(raw['nsd-held-events.tsv']) != 480:
        raise ValueError('missing NSD held coverage')
    native = C.observations(raw['nsd-held-direct.log'], 'OBSERVATION', tuple(p['token']+'-'+stage for p in plans for stage in ('control', 'recovery')))
    failures, stale, cuts = [], [], []
    groups = {mode: {stream: {'trials': 0, 'errors': 0, 'old_generation': 0} for stream in STREAMS} for mode in MODES}
    expected_profile = []
    for index, (p, sample) in enumerate(zip(plans, samples)):
        seq, token = p['sequence'], p['token']
        if (not isinstance(sample, dict) or set(sample) != FIELDS
                or type(sample['sequence']) is not int or sample['sequence'] != seq
                or (sample['mode'], sample['stream']) != (p['mode'], p['stream'])):
            raise ValueError('wrong NSD held trial identity')
        endpoint(sample['local'], p['stream'])
        endpoint(sample['remote'], p['stream'], remote=True)
        times = [timestamp(sample[key]) for key in ('started', 'warm_completed', 'partial_sent', 'released', 'completed')]
        if times != sorted(times) or (times[-1]-times[0]).total_seconds() > 16:
            raise ValueError('invalid NSD held chronology')
        for prefix, ident in (('warm_', seq*3), ('', seq*3+1), ('fresh_', seq*3+2)):
            request = struct.pack('!6H', ident, 0x100, 1, 0, 0, 0)+C.QUESTION
            if base64.b64decode(sample[prefix+'request'], validate=True) != request:
                raise ValueError('wrong NSD held request')
        request = base64.b64decode(sample['request'], validate=True)
        frame = struct.pack('!H', len(request))+request
        if base64.b64decode(sample['prefix'], validate=True) != frame[:18] or len(frame) <= 18:
            raise ValueError('not a held partial TCP frame')
        wire(sample, 'warm_', seq*3, p['old'][1])
        for key in ('error', 'fresh_error'):
            if not isinstance(sample[key], str) or len(sample[key]) > 1024:
                raise ValueError('invalid held error')
        if sample['fresh_error']:
            raise ValueError('fresh connection recovery failed')
        wire(sample, 'fresh_', seq*3+2, p['recovery'][1])
        if sample['error']:
            if sample['answer'] != '' or sample['wire'] is not None and len(base64.b64decode(sample['wire'], validate=True)) > 4096:
                raise ValueError('invalid failed held response')
            failures.append(sample)
        else:
            wire(sample, '', seq*3+1)
            if p['old'] != p['recovery'] and sample['answer'] == f"192.0.2.{p['old'][1]}":
                stale.append(sample)
        group = groups[p['mode']][p['stream']]
        group['trials'] += 1
        group['errors'] += bool(sample['error'])
        group['old_generation'] += bool(stale and stale[-1] is sample)
        events = []
        for step, line in zip(('PENDING', 'CONTROL_OBSERVED', 'RECOVERY_OBSERVED', 'RELEASE', 'DONE'), raw['nsd-held-events.tsv'][index*5:index*5+5]):
            fields = line.split('\t')
            if len(fields) != 3 or fields[:2] != [token, step]:
                raise ValueError('missing/reordered NSD barriers')
            events.append(timestamp(fields[2]))
        # Native date receipts have second precision; interpret each as an
        # interval, without imposing a syscall-to-controller skew budget.
        if events != sorted(events) or not (times[2] <= events[0]+timedelta(seconds=1)
                                           and times[3] >= events[2] and times[3] >= events[3]
                                           and times[4] <= events[4]+timedelta(seconds=1)):
            raise ValueError('NSD barrier ordering disagrees with client')
        for stage_index, stage in enumerate(('control', 'recovery')):
            disk = p['control_disk'] if stage == 'control' else p['recovery']
            served = p['control_served'] if stage == 'control' else p['recovery']
            expected = [token, stage, str(disk[0]), f'192.0.2.{disk[1]}', digest(zone(*disk)), str(served[0]),
                        f'192.0.2.{served[1]}', profile['nsd-pid'], receipts['resolver-pid'], profile['nsd-config'], profile['resolver-config'], '1']
            if raw['nsd-held-observations.tsv'][index*2+stage_index].split('\t') != expected:
                raise ValueError('disk/served/recovery generation mismatch')
            lines = native[token+'-'+stage]
            if lines.count('DIRECT') != 1 or lines.count('RESOLVER') != 1:
                raise ValueError('missing native direct/resolver observations')
            split, split2 = lines.index('DIRECT'), lines.index('RESOLVER')
            AUTHORITY.serial_observation(lines[:split], served[0])
            for part, flags in ((lines[split+1:split2], 'qr aa rd'), (lines[split2+1:], 'qr rd ra')):
                value = '\n'.join(part)
                if (re.findall(r'status: ([A-Z]+),', value) != ['NOERROR']
                        or re.findall(r'flags: ([^;]+);', value) != [flags]
                        or re.findall(r'^router\.home\.arpa\.\s+0\s+IN\s+A\s+(\S+)$', value, re.MULTILINE) != [f'192.0.2.{served[1]}']):
                    raise ValueError('raw native answer disagreement')
        if p['mode'].endswith('-kill'):
            if len(profile_lines) <= 5+len(expected_profile):
                raise ValueError('missing cut receipt')
            line = profile_lines[5+len(expected_profile)].split('\t')
            if (len(line) != 4 or line[:2] != [token, 'KILLED'] or line[3] != '137'
                    or not re.fullmatch('[1-9][0-9]*', line[2]) or line[2] in (profile['nsd-pid'], receipts['resolver-pid'])):
                raise ValueError('unproven publisher death')
            cuts.append(line[2]); expected_profile.append('\t'.join(line))
        elif p['mode'] == 'rejected':
            expected_profile.append(token+'\tREJECTED')
    if profile_lines[5:] != expected_profile or len(set(cuts)) != 48:
        raise ValueError('incomplete publisher/rejection receipts')
    return {'characterization_complete': True, 'connection_continuity_passed': not failures,
            'trials': 96, 'errors': len(failures), 'old_generation_answers': len(stale),
            'modes': groups, 'failure_samples': failures, 'old_generation_samples': stale,
            'publisher_cuts': 48, 'rejected_candidates': 16, 'receipts': receipts, 'profile': profile,
            'scope': 'same accepted connection, second request only partially sent at control barrier; unsigned single zone, no admitted-query, load, soak or backend acceptance'}
