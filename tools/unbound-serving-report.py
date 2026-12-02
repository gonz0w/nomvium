# SPDX-License-Identifier: BSD-3-Clause
"""Fresh-state DNS behavior and measured fixture confinement, separate from build identity."""
import base64
import hashlib
import importlib.util
import re
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('build_report', Path(__file__).with_name('unbound-build-report.py'))
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)
C = BUILD.SOURCE.C
BLOCKS = ('serving-profile.tsv', 'serving-driver.log', 'stock-protocol.log', 'stock-security.log',
          'rebuilt-protocol.log', 'rebuilt-security.log', 'serving-source-after.log')
PROTOCOL = ('udp4', 'tcp4', 'udp6', 'tcp6', 'aaaa', 'alias', 'negative', 'reverse', 'invalid-preserves', 'reload', 'rollback')
SECURITY = ('dnssec-valid', 'dnssec-tcp', 'dnssec-ipv6', 'dnssec-bogus', 'dnssec-expired',
            'dnssec-future', 'dnssec-unsigned', 'dnssec-negative', 'dnssec-nodata', 'dnssec-tcp-fallback',
            'dnssec-wrong-anchor', 'dnssec-trust-restored', 'dnssec-clock-override', 'upstream-cache',
            'upstream-unavailable', 'upstream-recovered')
QUERIES = {
    **{name: ('NOERROR', True, 'ok.secure.test.', 'A', '192.0.2.30') for name in ('valid', 'tcp', 'ip6', 'trust-restored')},
    **{name: ('SERVFAIL', False, None, None, None) for name in ('bogus', 'expired', 'future', 'trust', 'clock', 'unavailable')},
    'unsigned': ('NOERROR', False, 'ok.unsigned.secure.test.', 'A', '192.0.2.40'),
    'negative': ('NXDOMAIN', True, None, None, None), 'nodata': ('NOERROR', True, None, None, None),
    'large': ('NOERROR', True, 'large.secure.test.', 'TXT', ' '.join(['"'+'x'*200+'"']*4)),
    **{name: ('NOERROR', True, 'cache.secure.test.', 'A', '192.0.2.34') for name in ('cache-prime', 'cache')},
    'recovered': ('NOERROR', True, 'cold.secure.test.', 'A', '192.0.2.35'),
}


def check_client_fallback(lines):
    retry = ';; Truncated, retrying in TCP mode.'
    # The fixed +noall +comments +answer command prints the retry first,
    # followed by the final DNS response. EDNS has its own unrelated flags.
    output = [line for line in lines if line]
    header = re.fullmatch(r';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: ([0-9]{1,5})',
                          output[2]) if len(output) >= 4 else None
    if (not header or int(header[1]) > 65535 or output[:2] != [retry, ';; Got answer:']
            or output.count(retry) != 1 or output.count(';; Got answer:') != 1):
        raise ValueError('missing or misplaced large TXT client TCP retry')
    flags = re.fullmatch(r';; flags: ([a-z ]+); QUERY: 1, ANSWER: [0-9]+, AUTHORITY: [0-9]+, ADDITIONAL: [0-9]+', output[3])
    if not flags or 'tc' in flags[1].split():
        raise ValueError('incomplete large TXT response after client TCP retry')


# tcpdump -n on the fixture's lo0 capture prints numeric endpoints and
# sequence ranges. Only unprefixed packet summaries belong to that output.
LOOPBACK_TCP = re.compile(
    r'^[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6} 127\.0\.0\.1\.([0-9]{1,5}) > '
    r'127\.0\.0\.1\.([0-9]{1,5}): ([SFRPWE.]+) ')
TCP_DATA = re.compile(r'([0-9]{1,10}):([0-9]{1,10})\(([0-9]{1,5})\) ack [0-9]{1,10} win [0-9]+(?: |$)')


def upstream_tcp_payload(rows):
    # The producer prints resolver diagnostics followed by tcpdump between
    # the last case and its post-run process observation.
    begin = rows.index('RESULT\tupstream-recovered\tPASS') + 1
    end = next((i for i, row in enumerate(rows) if row.startswith('IDENTITY\tafter\t')), len(rows))
    if end <= begin or rows[begin] != 'Synthetic diagnostic log follows.':
        raise ValueError('missing upstream capture output')
    sent = {}
    for row in rows[begin + 1:end]:
        packet = LOOPBACK_TCP.match(row)
        if not packet:
            continue
        src, dst = int(packet[1]), int(packet[2])
        port = src if dst == 15454 else dst
        if 15454 not in (src, dst) or port == 15454 or not 1 <= port <= 65535:
            continue
        flags = packet[3]
        if 'S' in flags or 'R' in flags:
            sent.pop(port, None)
            continue
        data = TCP_DATA.match(row, packet.end())
        if data:
            start, end, size = map(int, data.groups())
            if (max(start, end) < 2**32 and 0 < size <= 65535
                    and (end - start) % 2**32 == size):
                if dst == 15454:
                    sent[port] = size
                elif port in sent:
                    return dict(client_port=port, to_authority_segment_bytes=sent[port],
                                from_authority_segment_bytes=size)
        if 'F' in flags and src == 15454:
            sent.pop(port, None)
    raise ValueError('missing bidirectional TCP payload at the loopback authority')


# The synthetic serving zone uses only direct Ed25519 signatures and TTL 120
# for the authenticated A and TXT controls. dig can split the base64 field.
def serving_rrsig(owner, kind, fields):
    if (len(fields) < 9 or fields[:4] != [kind, '15', str(owner.count('.')), '120']
            or any(not re.fullmatch(r'[0-9]{14}', value) for value in fields[4:6])
            or not re.fullmatch(r'[0-9]{1,5}', fields[6]) or int(fields[6]) > 65535
            or fields[7] != 'secure.test.'):
        raise ValueError('unexpected serving RRSIG metadata')
    signature = ''.join(fields[8:])
    if (len(signature) != 88 or not re.fullmatch('[A-Za-z0-9+/]{86}==', signature)
            or base64.b64encode(base64.b64decode(signature)).decode('ascii') != signature):
        raise ValueError('expected a 64-byte Ed25519 serving signature')
    return (*fields[:8], signature)


def serving_zone_signatures(path, digest):
    # Only the four positive fixture RRsets are needed. This is the fixed
    # single-line presentation from dns-fixture, not an arbitrary zone import.
    with path.open('rb') as source:
        raw = source.read(65537)
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('serving zone size or SHA-256 mismatch')
    required = {(owner, kind) for _, ad, owner, kind, _ in QUERIES.values() if ad and owner}
    signatures = {}
    for line in raw.decode('ascii').splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[2:4] != ['IN', 'RRSIG']:
            continue
        key = fields[0], fields[4]
        if key in required:
            if key in signatures or fields[1] != '120':
                raise ValueError('duplicate serving fixture signature or wrong TTL')
            signatures[key] = serving_rrsig(*key, fields[4:])
    if signatures.keys() != required:
        raise ValueError('missing serving fixture signature')
    return signatures


def dig_queries(rows, expectations, *, authoritative=False, signatures=None):
    grouped = {}
    for row in rows:
        if row.startswith('QUERY\t'):
            _, name, body = row.split('\t', 2)
            if name not in expectations:
                raise ValueError('unexpected serving query')
            grouped.setdefault(name, []).append(body)
    if set(grouped) != set(expectations):
        raise ValueError('missing independent serving answers')
    for name, (status, ad, owner, kind, value) in expectations.items():
        lines = grouped[name]
        if name == 'large':
            check_client_fallback(lines)
        headers = [line for line in lines if line.startswith(';; ->>HEADER<<-')]
        if (len(headers) != 1 or not (header := re.fullmatch(
                r';; ->>HEADER<<- opcode: QUERY, status: ([A-Z]+), id: ([0-9]{1,5})', headers[0]))
                or header[1] != status or int(header[2]) > 65535):
            raise ValueError('unexpected serving DNS header')
        flag_lines = [line for line in lines if line.startswith(';; flags:')]
        flags = re.fullmatch(r';; flags: ([a-z ]+); QUERY: 1, ANSWER: ([0-9]{1,5}), AUTHORITY: [0-9]{1,5}, ADDITIONAL: 1',
                             flag_lines[0]) if len(flag_lines) == 1 else None
        expected = ['qr', 'rd', 'ra'] + (['ad'] if ad else []) + (['aa'] if authoritative else [])
        if not flags or sorted(flags[1].split()) != sorted(expected):
            raise ValueError('serving answer status/authentication/provenance')
        if not authoritative:
            edns = [line for line in lines if line.startswith('; EDNS:')]
            if len(edns) != 1 or not re.fullmatch(r'; EDNS: version: 0, flags: do; udp: [0-9]{1,5}', edns[0]):
                raise ValueError('missing serving DNSSEC EDNS observation')
        data_lines = [line for line in lines if line and not line.startswith(';')]
        marker = ';; ANSWER SECTION:'
        if owner is not None:
            if lines.count(marker) != 1:
                raise ValueError('missing or repeated serving answer section')
            start = lines.index(marker) + 1
            if lines[start:start + len(data_lines)] != data_lines:
                raise ValueError('record outside serving answer section')
        answers = [line.split(None, 4) for line in data_lines]
        if (int(flags[2]) != len(answers) or any(len(a) != 5 or not re.fullmatch(r'[0-9]{1,3}', a[1])
                or int(a[1]) > 120 or a[2] != 'IN' or a[0] != owner for a in answers)):
            raise ValueError('malformed serving answer')
        if owner is None:
            if answers:
                raise ValueError('failed/negative query returned data')
            continue
        values = [a[4] for a in answers if a[3] == kind]
        if values != [value] or len(answers) != 1 + int(ad):
            raise ValueError('serving RRset mismatch')
        if ad:
            records = [a[4] for a in answers if a[3] == 'RRSIG']
            if len(records) != 1:
                raise ValueError('expected one serving answer RRSIG')
            sig = serving_rrsig(owner, kind, records[0].split())
            if signatures is not None and sig != signatures[owner, kind]:
                raise ValueError('serving RRSIG differs from the pinned zone')
    return len(grouped)


def protocol_short_answers(rows):
    """Match the receipt order emitted by the native unbound-smoke fixture."""
    answers = [r.removeprefix('SHORTQUERY\t') for r in rows if r.startswith('SHORTQUERY\t')]
    original = '@127.0.0.1 router.home.arpa A\t192.0.2.10'
    published = '@127.0.0.1 router.home.arpa A\t192.0.2.20'
    fixed = [
        original,  # Readiness succeeds, then the explicit UDP4 check runs.
        original,
        '+tcp @127.0.0.1 router.home.arpa A\t192.0.2.10',
        '@::1 router.home.arpa A\t192.0.2.10',
        '+tcp @::1 router.home.arpa A\t192.0.2.10',
        '@127.0.0.1 router.home.arpa AAAA\t2001:db8::10',
        '@127.0.0.1 alias.home.arpa CNAME\trouter.home.arpa.',
        '@127.0.0.1 10.2.0.192.in-addr.arpa PTR\trouter.home.arpa.',
        original,  # The invalid candidate must preserve the original answer.
    ]
    if answers[:len(fixed)] != fixed:
        raise ValueError('protocol query sequence or preserved answer')
    index = len(fixed)
    for previous, expected in ((original, published), (published, original)):
        # Each reload loop permits at most 15 queries including the success.
        for _ in range(15):
            if index == len(answers):
                raise ValueError('missing protocol query at reload or rollback')
            value = answers[index]
            index += 1
            if value == expected:
                break
            if value != previous:
                raise ValueError('unexpected protocol query during reload or rollback')
        else:
            raise ValueError('protocol query exceeded reload or rollback poll bound')
    if index != len(answers):
        raise ValueError('extra protocol query after rollback')
    return len(answers)


def suite(rows, arm, name, *, root, objects, binaries, corpus, signatures):
    cases = PROTOCOL if name == 'protocol' else SECURITY
    if [r for r in rows if r.startswith('RESULT\t')] != ['RESULT\t'+c+'\tPASS' for c in cases]:
        raise ValueError('missing/failed/reordered serving cases')
    profile = BUILD.pairs([r.removeprefix('SERVING\t') for r in rows if r.startswith('SERVING\t')])
    fixed = {'binary-dir': '/usr/sbin' if arm == 'stock' else objects, 'lab': root+'/'+name}
    keys = set(fixed) | {'parent', 'fd-soft', 'fd-hard', 'file-umask', 'account-class', 'account-uid', 'account-gid', 'login-conf', 'baseline-config'} | {'binary:'+b for b in BUILD.BINARIES}
    if (set(profile) != keys or any(profile[k] != v for k, v in fixed.items())
            or any(not re.fullmatch('[1-9][0-9]*', profile[k]) for k in ('parent', 'account-uid', 'account-gid'))
            or any(not re.fullmatch(r'[0-9]+|unlimited', profile[k]) for k in ('fd-soft', 'fd-hard'))
            or not re.fullmatch(r'0?022', profile['file-umask'])
            or any(not re.fullmatch('[0-9a-f]{64}', profile[k]) for k in ('login-conf', 'baseline-config'))
            or any(profile['binary:'+b] != binaries[b] for b in BUILD.BINARIES)
            or not profile['account-class']):
        raise ValueError('serving launch provenance')
    found_corpus = BUILD.pairs([r.removeprefix('CORPUS\t') for r in rows if r.startswith('CORPUS\t')])
    if found_corpus != corpus:
        raise ValueError('serving corpus drift')
    identities, observations = {}, {'before': {}, 'after': {}}
    for row in rows:
        if row.startswith('IDENTITY\t'):
            _, cut, body = row.split('\t', 2)
            fields = body.split()
            if cut not in observations or cut in identities or len(fields) != 11:
                raise ValueError('missing/duplicate native identity')
            if (any(not f.isdigit() for f in fields[:8]) or fields[1] != profile['parent']
                    or fields[2:5] != [profile['account-uid']]*3 or fields[5:8] != [profile['account-gid']]*3
                    or fields[8] != profile['account-gid']
                    or any(not re.fullmatch(r'(?:0x)?[0-9a-fA-F]+', f) for f in fields[9:])
                    or int(fields[9], 16) & (0x100000 | 0x1000000 | 0x200 | 0x40000)
                    or int(fields[10], 16) != 0):
                raise ValueError('unexpected native IDs/groups/confinement/tracing')
            identities[cut] = fields
        elif row.startswith('OBSERVE\t'):
            _, cut, key, value = row.split('\t', 3)
            if cut not in observations or key in observations[cut]:
                raise ValueError('duplicate native observation')
            observations[cut][key] = value
    if set(identities) != {'before', 'after'} or identities['before'][:9] != identities['after'][:9]:
        raise ValueError('daemon identity changed')
    expected = {'pledge': '<empty>', 'config': profile['baseline-config'], 'config-mode': '-rw-r--r--', 'login-conf': profile['login-conf'],
                **{'binary:'+b: binaries[b] for b in BUILD.BINARIES}}
    for obs in observations.values():
        if (set(obs) != set(expected) | {'state', 'modules'} or any(obs[k] != v for k, v in expected.items())
                or not re.fullmatch(r'modules:\s*2\s*\[\s*validator\s+iterator\s*\]', obs['modules'])
                or not re.fullmatch(r'[IRS](?:[<>Ns]*)(?:/[0-9]+)?', obs['state'])):
            raise ValueError('active module/configuration/confinement drift')
    processes = [r for r in rows if r.startswith('SERVINGPROCESS\t')]
    if (len(processes) != (1 if name == 'protocol' else 4)
            or any(not re.fullmatch(r'SERVINGPROCESS\t[1-9][0-9]*\tABSENT', r) for r in processes)
            or len(set(processes)) != len(processes)
            or 'SERVINGPROCESS\t'+identities['before'][0]+'\tABSENT' not in processes
            or [r for r in rows if r.startswith('SERVINGPATH\t')] != ['SERVINGPATH\t'+root+'/'+name+'\tABSENT']):
        raise ValueError('serving child/path cleanup')
    if name == 'security':
        count = dig_queries(rows, QUERIES, signatures=signatures)
        matched = sum(bool(ad and owner) for _, ad, owner, _, _ in QUERIES.values()) if signatures is not None else None
        fallback = upstream_tcp_payload(rows)
        metrics = [r for r in rows if r.startswith('METRIC\t')]
        if len(metrics) != 1 or not re.fullmatch(r'METRIC\tupstream-failure-seconds\t(?:[0-9]|1[0-2])', metrics[0]):
            raise ValueError('unbounded upstream failure')
        metadata = BUILD.pairs([r.removeprefix('SECURITYRECEIPT\t') for r in rows if r.startswith('SECURITYRECEIPT\t')])
        if (set(metadata) != {'nsd-sha256', 'fd-soft-limit', 'fd-hard-limit'}
                or not re.fullmatch('[0-9a-f]{64}', metadata['nsd-sha256'])
                or metadata['fd-soft-limit'] != profile['fd-soft'] or metadata['fd-hard-limit'] != profile['fd-hard']
                or [r for r in rows if r.startswith('NSD version ')] != ['NSD version 4.15.2']):
            raise ValueError('security authority identity/limits')
    else:
        count = dig_queries(rows, {'negative': ('NXDOMAIN', False, None, None, None)}, authoritative=True)
        count += protocol_short_answers(rows)
    return {'profile': profile, 'identity': identities, 'observations': observations,
            'cases': list(cases), 'independent_answers': count,
            **({'authority': metadata, 'fallback_tcp': fallback,
                'fixture_rrsigs_matched': matched} if name == 'security' else {})}


def analyze(text, *, corpus, secure_zone=None, **build_args):
    if len(text.encode()) >= 32*1024*1024:
        raise ValueError('serving transport bound')
    raw = C.blocks(text, BUILD.SOURCE.BLOCKS+BUILD.BLOCKS+BLOCKS)
    outside, current = [], False
    for line in text.splitlines():
        if line.startswith('BEGIN\t'): current = True
        elif line.startswith('END\t'): current = False
        elif not current: outside.append(line)
    cases = ('unbound-source-authenticated', 'unbound-source-reconstructed', 'unbound-private-build',
             'unbound-serving-comparison', 'unbound-source-cleanup', 'unbound-build-cleanup', 'unbound-serving-cleanup')
    if [r for r in outside if r.startswith('RESULT\t')] != ['RESULT\t'+c+'\tPASS' for c in cases]:
        raise ValueError('serving gate/cleanup sequence')
    compile_text = '\n'.join(sum((['BEGIN\t'+k]+raw[k]+['END\t'+k] for k in BUILD.SOURCE.BLOCKS+BUILD.BLOCKS), []))+'\n'
    compile_text += 'BUILDPATHS\tABSENT\n'+'\n'.join('RESULT\t'+c+'\tPASS' for c in cases if c not in ('unbound-serving-comparison', 'unbound-serving-cleanup'))
    built = BUILD.analyze(compile_text, **build_args)
    p = BUILD.pairs(raw['serving-profile.tsv'])
    root = p.get('root', '')
    expected = {'root': root, **{'corpus:'+k: v for k, v in corpus.items()},
                **{'stock-after:'+b: build_args['stock_binaries'][b] for b in BUILD.BINARIES},
                **{'rebuilt-after:'+b: built['artifacts'][b]['sha256'] for b in BUILD.BINARIES}}
    if (p != expected or not re.fullmatch(r'/var/dns-lab-serving\.[a-zA-Z0-9]{8}', root)
            or raw['serving-source-after.log'] != raw['patched-after.log']
            or [r for r in outside if r.startswith('BUILDPATHS\t')] != ['BUILDPATHS\tABSENT']
            or [r for r in outside if r.startswith('SERVINGROOT\t')] != ['SERVINGROOT\t'+root+'\tABSENT']):
        raise ValueError('serving source/binary/path drift')
    processes = raw['serving-driver.log']
    if (len(processes) != 4 or any(not re.fullmatch(r'BUILDPROCESS\t[1-9][0-9]*\tABSENT', r) for r in processes)
            or len(set(processes)) != 4):
        raise ValueError('serving process group cleanup')
    signatures = serving_zone_signatures(secure_zone, corpus.get('secure.zone')) if secure_zone is not None else None
    arms = {}
    for arm in ('stock', 'rebuilt'):
        binaries = build_args['stock_binaries'] if arm == 'stock' else {b: built['artifacts'][b]['sha256'] for b in BUILD.BINARIES}
        arms[arm] = {name: suite(raw[arm+'-'+name+'.log'], arm, name, root=root,
                                objects=built['profile']['makeobjdir'], binaries=binaries, corpus=corpus, signatures=signatures)
                     for name in ('protocol', 'security')}
    for name in ('protocol', 'security'):
        a, b = (arms[arm][name]['profile'] for arm in ('stock', 'rebuilt'))
        for key in ('lab', 'fd-soft', 'fd-hard', 'file-umask', 'account-class', 'account-uid', 'account-gid', 'login-conf', 'baseline-config'):
            if a[key] != b[key]:
                raise ValueError('stock/rebuilt fixture profile mismatch')
    if arms['stock']['security']['authority'] != arms['rebuilt']['security']['authority']:
        raise ValueError('stock/rebuilt authority identity mismatch')
    return {'serving_comparison_passed': True, 'build': built, 'arms': arms,
            'confinement': {'chroot': False, 'pledge_promises': [], 'supplementary_groups': 'daemon primary group only',
                            'scope': 'Measured direct-launch loopback fixture; production confinement unqualified.'},
            'scope': '27 functional cases per fresh stock/rebuilt arm; no instrumentation, load/soak, historical failure resolution or production acceptance.',
            'block_sha256': {k: hashlib.sha256(('\n'.join(raw[k])+'\n').encode()).hexdigest() for k in BLOCKS}}
