# SPDX-License-Identifier: BSD-3-Clause
"""Independent bounded parsing of the fixed unsigned-child native experiment."""
import re

ARMS = ('cold', 'original', 'ds-primed')
TARGETS = tuple('target-'+str(n) for n in range(1, 5))
WARM = ('warm-valid', 'warm-tcp', 'warm-ip6', 'warm-bogus', 'warm-expired', 'warm-future')
POST = ('parent-ds', 'parent-key', 'child-soa', 'child-answer', 'resolver-ds', 'control-valid', 'control-bogus')
AUX = ('infra-before', 'infra-after', 'resolver-log')
META = ('resolver-pid', 'authority-pid', 'config-sha256', 'secure.zone-sha256', 'unsigned.zone-sha256', 'anchor-sha256')


def answer(text, exit_status, question):
    headers = re.findall(r'^;; ->>HEADER<<- opcode: QUERY, status: ([A-Z]+), id: ([0-9]+)$', text, re.M)
    if not headers:
        if exit_status == 0:
            raise ValueError('successful dig lacks DNS header')
        return {'exit_status': exit_status, 'rcode': None, 'ad': False, 'aa': False, 'records': []}
    flags = re.findall(r'^;; flags: ([^;]*); QUERY: [0-9]+, ANSWER: [0-9]+, AUTHORITY: [0-9]+, ADDITIONAL: [0-9]+$', text, re.M)
    questions = re.findall(r'^;([^;\s]+)\s+IN\s+(A|DS|DNSKEY|SOA)$', text, re.M)
    if len(headers) != 1 or len(flags) != 1 or questions != [question] or exit_status != 0:
        raise ValueError('ambiguous or wrong query/header/status')
    records = []
    for line in text.splitlines():
        if not line or line.startswith(';'):
            continue
        rr = re.fullmatch(r'(\S+)\s+([0-9]+)\s+IN\s+([A-Z]+)\s+(.+)', line)
        if not rr:
            raise ValueError('unexpected DNS answer line')
        name, ttl, kind, data = rr.groups()
        if not data.split():
            raise ValueError('empty DNS record data')
        if not name.endswith('.secure.test.') and name != 'secure.test.':
            raise ValueError('answer outside synthetic namespace')
        records.append({'name': name, 'ttl': int(ttl), 'kind': kind, 'data': data.split()})
    return {'exit_status': exit_status, 'rcode': headers[0][0], 'ad': 'ad' in flags[0].split(),
            'aa': 'aa' in flags[0].split(), 'records': records}


def question(label):
    if label.startswith('target-') or label == 'child-answer':
        return ('ok.unsigned.secure.test.', 'A')
    if label in ('parent-ds', 'resolver-ds', 'prime-ds'):
        return ('unsigned.secure.test.', 'DS')
    if label == 'parent-key':
        return ('secure.test.', 'DNSKEY')
    if label == 'child-soa':
        return ('unsigned.secure.test.', 'SOA')
    name = label.removeprefix('warm-').removeprefix('control-')
    return (('ok' if name in ('valid', 'tcp', 'ip6') else name)+'.secure.test.', 'A')


def analyze(text, fixture, anchor):
    if len(text.encode()) > 4 * 1024 * 1024:
        raise ValueError('oversized unsigned diagnostic')
    blocks, metadata, reaped = {}, {}, set()
    current = None
    lines = []
    cleanup = 0
    order = {a: [] for a in ARMS}
    for line in text.splitlines():
        if cleanup and line.strip():
            raise ValueError('evidence after final cleanup')
        if line.startswith('UNSIGNEDBEGIN\t'):
            parts = line.split('\t')
            if len(parts) != 3 or current is not None or tuple(parts[1:]) in blocks or parts[1] not in ARMS:
                raise ValueError('duplicate/invalid diagnostic block')
            current = tuple(parts[1:]);lines = []
        elif line.startswith('UNSIGNEDEND\t'):
            parts = line.split('\t')
            if len(parts) != 4 or current != tuple(parts[1:3]) or not parts[3].isdigit() or int(parts[3]) > 255:
                raise ValueError('wrong diagnostic block terminator')
            value = '\n'.join(lines).strip()+'\n'
            cap = 1048576 if current[1] == 'resolver-log' else 65536
            if len(value.encode()) > cap:
                raise ValueError('oversized diagnostic block')
            blocks[current] = (value, int(parts[3]));order[current[0]].append(current[1]);current = None
        elif current is not None:
            if line.startswith('UNSIGNED'):
                raise ValueError('marker injected inside diagnostic')
            lines.append(line)
        elif line.startswith('UNSIGNEDMETA\t'):
            parts = line.split('\t')
            if len(parts) != 4 or parts[1] not in ARMS or parts[2] not in META or (parts[1], parts[2]) in metadata:
                raise ValueError('invalid duplicate metadata')
            metadata[(parts[1], parts[2])] = parts[3]
        elif line.startswith('UNSIGNEDREAPED\t'):
            parts = line.split('\t')
            if len(parts) != 3 or parts[1] not in ARMS or parts[2] != 'PASS' or parts[1] in reaped:
                raise ValueError('invalid cleanup receipt')
            if current is not None or not any(a == parts[1] and label == 'resolver-log' for a, label in blocks):
                raise ValueError('cleanup before complete state')
            reaped.add(parts[1])
        elif line == 'UNSIGNEDCLEANUP\tprocesses-paths-base\tPASS':
            cleanup += 1
        elif line.startswith('UNSIGNED'):
            raise ValueError('unknown diagnostic marker')
    if current is not None or cleanup != 1 or reaped != set(ARMS) or len(metadata) != len(ARMS)*len(META):
        raise ValueError('incomplete characterization/cleanup')
    if len({metadata[(a, 'resolver-pid')] for a in ARMS}) != 3 or len({metadata[(a, 'authority-pid')] for a in ARMS}) != 1:
        raise ValueError('fresh process identity mismatch')
    result = {'characterization_complete': True, 'target_behavior_passed': True, 'arms': {}, 'target_observations': 12}
    for arm in ARMS:
        for name in META:
            value = metadata[(arm, name)]
            if name.endswith('-pid'):
                if not value.isdigit() or int(value) < 2:
                    raise ValueError('invalid process identity')
            elif not re.fullmatch('[0-9a-f]{64}', value):
                raise ValueError('invalid digest')
        for file in ('secure.zone', 'unsigned.zone', 'anchor'):
            if metadata[(arm, file+'-sha256')] != fixture['files_sha256'][file]:
                raise ValueError('corpus identity mismatch')
        expected = ([] if arm == 'cold' else list(WARM)) + ([] if arm != 'ds-primed' else ['prime-ds'])
        expected += ['infra-before', *TARGETS, 'infra-after', *POST, 'resolver-log']
        if order[arm] != expected:
            raise ValueError('missing/extra/reordered state evidence')
        observations = {label: answer(blocks[(arm,label)][0], blocks[(arm,label)][1], question(label))
                        for label in expected if label not in AUX}
        for label in AUX:
            if blocks[(arm,label)][1] != 0:
                raise ValueError('failed native observation')
        for label, obs in observations.items():
            if label in ('control-valid', 'warm-valid', 'warm-tcp', 'warm-ip6'):
                if obs['rcode'] != 'NOERROR' or not obs['ad'] or not any(r['kind']=='A' and r['name']=='ok.secure.test.' and r['data']==['192.0.2.30'] for r in obs['records']):
                    raise ValueError('invalid signed-valid control')
            if label in ('control-bogus', 'warm-bogus', 'warm-expired', 'warm-future'):
                if obs['rcode'] != 'SERVFAIL' or obs['ad'] or obs['records']:
                    raise ValueError('invalid deliberately bad control')
        ds = observations['parent-ds']
        nsec = [r for r in ds['records'] if r['kind']=='NSEC' and r['name']=='unsigned.secure.test.']
        sig = [r for r in ds['records'] if r['kind']=='RRSIG' and r['name']=='unsigned.secure.test.' and r['data'][0]=='NSEC']
        if ds['rcode'] != 'NOERROR' or not ds['aa'] or len(nsec)!=1 or not {'NS','RRSIG','NSEC'} <= set(nsec[0]['data'][1:]) or 'DS' in nsec[0]['data'][1:] or not sig or any(len(r['data'])<9 or r['data'][1]!='15' or r['data'][6]!=str(fixture['key_tag']) or r['data'][7]!='secure.test.' for r in sig) or any(r['kind']=='DS' for r in ds['records']):
            raise ValueError('missing authoritative parent DS denial')
        key = observations['parent-key']
        if key['rcode']!='NOERROR' or not key['aa'] or not any(r['kind']=='DNSKEY' and r['name']=='secure.test.' and r['data']==anchor.split()[4:] for r in key['records']):
            raise ValueError('wrong authoritative DNSKEY')
        soa = observations['child-soa'];child = observations['child-answer']
        if soa['rcode']!='NOERROR' or not soa['aa'] or not any(r['kind']=='SOA' and r['name']=='unsigned.secure.test.' for r in soa['records']):
            raise ValueError('wrong unsigned child SOA')
        if child['rcode']!='NOERROR' or not child['aa'] or not any(r['kind']=='A' and r['name']=='ok.unsigned.secure.test.' and r['data']==['192.0.2.40'] for r in child['records']):
            raise ValueError('wrong unsigned child answer')
        good = []
        for label in TARGETS:
            obs=observations[label]
            good.append(obs['rcode']=='NOERROR' and not obs['ad'] and any(r['kind']=='A' and r['name']=='ok.unsigned.secure.test.' and r['data']==['192.0.2.40'] for r in obs['records']))
        result['target_behavior_passed'] &= all(good)
        result['arms'][arm]={'metadata':{k:metadata[(arm,k)] for k in META},'observations':observations,'target_correct':good,
                             'infrastructure_before':blocks[(arm,'infra-before')][0], 'infrastructure_after':blocks[(arm,'infra-after')][0],
                             'resolver_diagnostics':blocks[(arm,'resolver-log')][0]}
    return result
