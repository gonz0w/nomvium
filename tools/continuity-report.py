# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed analysis of the bounded native continuity fixture's raw trace."""
import base64
import hashlib
import json
import math
import os
import stat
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


def fixture_rrsig(owner, kind, fields):
    if (len(fields) < 9 or fields[:4] != [kind, '15', str(owner.count('.')), '120']
            or any(not re.fullmatch(r'[0-9]{14}', value) for value in fields[4:6])
            or not re.fullmatch(r'[0-9]{1,5}', fields[6]) or int(fields[6]) > 65535
            or fields[7] != 'secure.test.'):
        raise ValueError('unexpected fixture RRSIG metadata')
    signature = ''.join(fields[8:])
    if (len(signature) != 88 or not re.fullmatch('[A-Za-z0-9+/]{86}==', signature)
            or base64.b64encode(base64.b64decode(signature)).decode('ascii') != signature):
        raise ValueError('expected a 64-byte Ed25519 fixture signature')
    return (*fields[:8], signature)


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


# Fixed public zone from dns-fixture. The apex-to-bogus interval excludes both
# absent.secure.test and *.secure.test. The ok bitmap excludes AAAA and CNAME.
DENIAL_DATA = {
    ('secure.test.', 'SOA'): 'ns.secure.test. hostmaster.secure.test. 2026100801 60 60 86400 60',
    ('secure.test.', 'NSEC'): 'bogus.secure.test. NS SOA RRSIG NSEC DNSKEY',
    ('ok.secure.test.', 'NSEC'): 'unsigned.secure.test. A RRSIG NSEC',
}
DENIAL_CASES = tuple(f'{phase}-{kind}' for phase in ('prime', 'retained', 'recovered')
                     for kind in ('negative', 'nodata'))


def pinned_bytes(path, expected, limit):
    with open(path, 'rb', opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK)) as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError('expected a regular evidence file')
        raw = source.read(limit + 1)
    if len(raw) > limit or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('evidence size or SHA-256 mismatch')
    return raw


def cache_denial_zone(path, digest):
    raw = pinned_bytes(path, digest, 65536)
    signatures = {}
    records = set()
    for line in raw.decode('ascii').splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        owner, ttl, rrclass, kind = fields[:4]
        signed = kind == 'RRSIG'
        key = (owner, fields[4] if signed else kind)
        if key not in DENIAL_DATA:
            continue
        if ttl != '120' or rrclass != 'IN' or (signed, key) in records:
            raise ValueError('invalid or duplicate denial fixture record')
        records.add((signed, key))
        if signed:
            signatures[key] = fixture_rrsig(*key, fields[4:])
        elif fields[4:] != DENIAL_DATA[key].split():
            raise ValueError('unexpected denial fixture data')
    if len(records) != 2 * len(DENIAL_DATA):
        raise ValueError('incomplete denial fixture')
    return signatures


def check_cache_denial(lines, label, signatures):
    phase, kind = label.split('-')
    nodata = kind == 'nodata'
    question = 'ok.secure.test AAAA' if nodata else 'absent.secure.test A'
    nsec_owner = 'ok.secure.test.' if nodata else 'secure.test.'
    peer = '@::1' if phase == 'retained' else '@127.0.0.1'
    transport = ' +tcp' if phase == 'retained' and nodata else ''
    args = f'{peer}{transport} -p 15353 {question} +dnssec +tries=1 +time=10 +noall +comments +answer +authority'
    output = [line for line in lines if line]
    status = 'NOERROR' if nodata else 'NXDOMAIN'
    if (len(output) != 13 or not re.fullmatch(r'; <<>> dig [^ ]+ <<>> ' + re.escape(args), output[0])
            or output[1:4] != ['; (1 server found)', ';; global options: +cmd', ';; Got answer:']):
        raise ValueError(f'{label}: unexpected dig query or section layout')
    header = re.fullmatch(r';; ->>HEADER<<- opcode: QUERY, status: ' + status + r', id: ([0-9]{1,5})', output[4])
    edns = re.fullmatch(r'; EDNS: version: 0, flags: do; udp: ([0-9]{1,5})', output[7])
    if (not header or int(header[1]) > 65535
            or output[5] != ';; flags: qr rd ra ad; QUERY: 1, ANSWER: 0, AUTHORITY: 4, ADDITIONAL: 1'
            or output[6] != ';; OPT PSEUDOSECTION:'
            or not edns or not 512 <= int(edns[1]) <= 65535
            or output[8] != ';; AUTHORITY SECTION:'):
        raise ValueError(f'{label}: unexpected negative response header or flags')
    seen = set()
    for line in output[9:]:
        fields = line.split()
        if len(fields) < 5:
            raise ValueError(f'{label}: malformed authority record')
        owner, ttl, rrclass, rrtype = fields[:4]
        signed = rrtype == 'RRSIG'
        key = (owner, fields[4] if signed else rrtype)
        if (rrclass != 'IN' or key not in (('secure.test.', 'SOA'), (nsec_owner, 'NSEC'))
                or (signed, key) in seen or not re.fullmatch(r'[0-9]{1,3}', ttl)
                or int(ttl) > (60 if key[1] == 'SOA' else 120)):
            raise ValueError(f'{label}: unexpected authority record or TTL')
        seen.add((signed, key))
        if signed:
            if fixture_rrsig(*key, fields[4:]) != signatures[key]:
                raise ValueError(f'{label}: RRSIG differs from fixture')
        elif fields[4:] != DENIAL_DATA[key].split():
            raise ValueError(f'{label}: denial data differs from fixture')


def cache_denial_evidence(raw, zone, digest):
    signatures = cache_denial_zone(zone, digest)
    cache = observations(raw['cache-observations.log'], 'CACHE', CACHE_EXPECTATIONS)
    if tuple(label for label in cache if label in DENIAL_CASES) != DENIAL_CASES:
        raise ValueError('unexpected cache denial phase order')
    for label in DENIAL_CASES:
        check_cache_denial(cache[label], label, signatures)
    return {'zone_sha256': digest, 'matched_denials': list(DENIAL_CASES)}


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


# A single stream completes one query before reading the next phase label.
# Except for its last sample, a run of identical labels brackets completion
# within that phase without relying on second-resolution shell timestamps.
EXPECTED_SERVED_ADDRESS = {
    'baseline': '192.0.2.10', 'prepare-kill': '192.0.2.10', 'published-kill': '192.0.2.10',
    'reload': '192.0.2.20', 'rollback': '192.0.2.10', 'acklost-kill': '192.0.2.20',
    'recovered': '192.0.2.10',
}


def publication_observation(phase, samples):
    target = EXPECTED_SERVED_ADDRESS[phase]
    stable = phase in ('baseline', 'prepare-kill', 'published-kill')
    first_target = None
    inconsistent = []
    counts = {'192.0.2.10': 0, '192.0.2.20': 0}
    for sample in samples[:-1]:
        if sample['error']:
            continue
        answer = sample['answer']
        counts[answer] += 1
        if answer == target:
            if first_target is None:
                first_target = sample['sequence']
        elif stable or first_target is not None:
            inconsistent.append(sample['sequence'])
    return {'expected_address': target, 'answer_counts': counts, 'first_expected_sequence': first_target,
            'inconsistent_sequences': inconsistent, 'boundary_sequence': samples[-1]['sequence']}


def query_evidence(lines):
    groups = {phase: {stream: [] for stream in STREAMS} for phase in PHASES}
    sequences = dict.fromkeys(STREAMS, 0)
    seen_phases = {stream: [] for stream in STREAMS}
    count = 0
    failures = []
    for line in lines:
        sample = json.loads(line)
        if (not isinstance(sample, dict) or set(sample) != {
                'stream', 'sequence', 'phase', 'started', 'duration_us', 'wire', 'answer', 'error'}
                or sample['stream'] not in STREAMS or sample['phase'] not in PHASES
                or type(sample['sequence']) is not int or type(sample['duration_us']) is not int
                or sample['duration_us'] < 0 or not isinstance(sample['error'], str) or len(sample['error']) > 1024
                or not isinstance(sample['started'], str) or not sample['started'].endswith('Z')):
            raise ValueError('failed or invalid continuous query')
        datetime.fromisoformat(sample['started'])
        stream, phase = sample['stream'], sample['phase']
        if sample['sequence'] != sequences[stream] + 1 or sample['sequence'] > 3000:
            raise ValueError('missing continuous query sequence')
        if sample['error']:
            if sample['answer'] != '':
                raise ValueError('failed query claims an answer')
            wire = sample['wire']
            if wire is not None and (not isinstance(wire, str) or len(base64.b64decode(wire, validate=True)) >
                                     (4096 if stream.startswith('tcp') else 4097)):
                raise ValueError('invalid failed-query response buffer')
            failures.append({key: sample[key] for key in ('stream', 'sequence', 'phase', 'started', 'duration_us', 'error')})
        else:
            if (sample['answer'] not in ('192.0.2.10', '192.0.2.20')
                    or (phase in ('baseline', 'prepare-kill') and sample['answer'] != '192.0.2.10')):
                raise ValueError('wrong continuous query answer')
            verify_wire(sample)
        sequences[stream] += 1
        if not seen_phases[stream] or seen_phases[stream][-1] != phase:
            seen_phases[stream].append(phase)
        groups[phase][stream].append(sample)
        count += 1
    summary = {}
    observations = {}
    states_observed = True
    for phase in PHASES:
        summary[phase] = {}
        for stream in STREAMS:
            samples = groups[phase][stream]
            if len(samples) < 8 or seen_phases[stream] != list(PHASES):
                raise ValueError('missing phase or transport coverage')
            durations = sorted(s['duration_us'] for s in samples if not s['error'])
            summary[phase][stream] = {'queries': len(samples),
                                     'p95_us': durations[math.ceil(len(durations)*0.95)-1] if durations else None,
                                     'max_us': durations[-1] if durations else None}
            if phase in EXPECTED_SERVED_ADDRESS:
                result = publication_observation(phase, samples)
                observations.setdefault(phase, {})[stream] = result
                if result['first_expected_sequence'] is None or result['inconsistent_sequences']:
                    states_observed = False
    return ({'queries': count, 'verified_replies': count - len(failures), 'failed_queries': failures,
             'publication_states_observed': states_observed, 'publication_phases': observations}, summary)


def analyze(text, *, denial_fixture=None):
    if len(text.encode()) > 32 * 1024 * 1024:
        raise ValueError('oversized continuity evidence')
    raw = blocks(text)
    if raw['launch-limits'] != ['6144 6144']:
        raise ValueError('service launch class not applied')
    if re.search(r'cannot increase|max open fds|too many open files|reducing',
                 '\n'.join(raw['resolver.log']), re.IGNORECASE):
        raise ValueError('resolver FD diagnostics')
    updates = verify_updates(raw)
    if denial_fixture is not None:
        updates['cache_denials'] = cache_denial_evidence(raw, *denial_fixture)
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
    queries, summary = query_evidence(raw['queries.jsonl'])
    if queries['failed_queries']:
        raise ValueError('failed or invalid continuous query')
    if not queries['publication_states_observed']:
        raise ValueError('missing or inconsistent served publication state')
    return {'queries': queries['queries'], 'errors': 0, 'phases': summary, 'resources': resources,
            'sampled_max_fds': max(v['fds'] for v in resources.values()),
            'sampled_max_rss_kib': max(v['rss_kib'] for v in resources.values()),
            'launch_fd_soft_limit': 6144, 'launch_fd_hard_limit': 6144,
            'scope': 'fixture rc.d and publication worker; low-rate local-record trace, not LOAD-01',
            'receipts': receipts, 'updates': updates, 'publication_phases': queries['publication_phases']}

if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='Replay M1 cache-denial or fresh publication observations.')
    parser.add_argument('--publication', action='store_true', help='check fresh queries across publisher operations')
    parser.add_argument('log')
    parser.add_argument('log_sha256')
    parser.add_argument('zone', nargs='?')
    parser.add_argument('zone_sha256', nargs='?')
    args = parser.parse_args()
    if args.publication and (args.zone or args.zone_sha256):
        parser.error('--publication uses only LOG LOG_SHA256')
    if not args.publication and not (args.zone and args.zone_sha256):
        parser.error('cache denial replay requires ZONE ZONE_SHA256')
    try:
        log = pinned_bytes(args.log, args.log_sha256, 32 * 1024 * 1024)
        raw = blocks(log.decode('utf-8'))
        if args.publication:
            kind = 'publication_query_replay'
            result, _ = query_evidence(raw['queries.jsonl'])
        else:
            kind = 'cache_denial_replay'
            result = cache_denial_evidence(raw, args.zone, args.zone_sha256)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, f'{error}\n')
    print(json.dumps({'kind': kind, 'log_sha256': args.log_sha256, **result}))
