# SPDX-License-Identifier: BSD-3-Clause
"""Native source preparation evidence; never a rebuild or resolver qualification."""
import hashlib
import importlib.util
import json
import re
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('continuity', Path(__file__).with_name('continuity-report.py'))
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)
BLOCKS = ('profile.tsv', 'authenticate.log', 'tamper-manifest.log', 'tamper-patch.log',
          'release.log', 'extract-patched.log', 'targets.log', 'patch-check.log',
          'patch-apply.log', 'patched.log', 'release-after.log', 'guard.log')
CASES = ('unbound-source-authenticated', 'unbound-source-reconstructed', 'unbound-source-cleanup')


def mapping(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError('duplicate receipt key')
        result[k] = v
    return result


def analyze(text, *, pins, pins_sha256, extractor_sha256, stock_sha256):
    if len(text.encode()) >= 8 * 1024 * 1024:
        raise ValueError('source transport bound')
    raw = C.blocks(text, BLOCKS)
    p = {}
    for row in raw['profile.tsv']:
        fields = row.split('\t')
        if len(fields) != 2 or fields[0] in p:
            raise ValueError('invalid source profile')
        p[fields[0]] = fields[1]
    hashes = {'base-key-sha256': pins['assets']['openbsd-79-base.pub']['sha256'],
              'pins-sha256': pins_sha256, 'extractor-sha256': extractor_sha256,
              'stock-before-sha256': stock_sha256, 'stock-after-sha256': stock_sha256}
    for name, pin in pins['assets'].items():
        hashes[name + '-sha256'] = pin['sha256']
        hashes[name + '-bytes'] = str(pin['bytes'])
    if (set(p) != set(hashes) | {'lab', 'signify-sha256', 'patch-sha256'}
            or any(p[k] != v for k, v in hashes.items())
            or not re.fullmatch(r'/var/dns-lab-source\.[a-zA-Z0-9]{8}', p['lab'])
            or any(not re.fullmatch('[0-9a-f]{64}', p[k]) for k in ('signify-sha256', 'patch-sha256'))):
        raise ValueError('source provenance mismatch')
    if raw['authenticate.log'] != ['manifest-signature\tVERIFIED', 'archive-checksum\tVERIFIED', 'patch-signature\tVERIFIED']:
        raise ValueError('missing native authentication')
    if any(not raw[k] or not any('signature verification failed' in line.lower() for line in raw[k])
           for k in ('tamper-manifest.log', 'tamper-patch.log')):
        raise ValueError('missing native tamper rejection')
    if raw['guard.log'] or raw['targets.log'] != ['256 existing patch targets verified']:
        raise ValueError('guard or target check failed')
    for name in ('patch-check.log', 'patch-apply.log'):
        if (not raw[name] or sum('patching file' in line.lower() or 'checking file' in line.lower() for line in raw[name]) != pins['preparation']['patch_files']
                or re.search(r'offset|fuzz|reject|revers|failed|skip', '\n'.join(raw[name]), re.I)):
            raise ValueError('invalid patch diagnostics/coverage')
    snapshots = {}
    for name in ('release.log', 'extract-patched.log', 'patched.log', 'release-after.log'):
        if len(raw[name]) != 1:
            raise ValueError('missing tree snapshot')
        s = json.loads(raw[name][0], object_pairs_hook=mapping)
        if (set(s) != {'files', 'bytes', 'sha256', 'mode_sha256', 'unbound_sha256', 'unbound_files', 'unbound_bytes'}
                or any(type(s[k]) is not int or s[k] <= 0 for k in ('files', 'bytes', 'unbound_files', 'unbound_bytes'))
                or any(not isinstance(s[k], str) or not re.fullmatch('[0-9a-f]{64}', s[k]) for k in ('sha256', 'mode_sha256', 'unbound_sha256'))):
            raise ValueError('invalid snapshot fields')
        stage = 'patched' if name == 'patched.log' else 'release'
        q = pins['preparation']
        if (s['files'] != q[stage + '_files'] or s['bytes'] != q[stage + '_bytes']
                or s['sha256'] != q[stage + '_tree_sha256'] or s['mode_sha256'] != q['mode_sha256']):
            raise ValueError('source tree mismatch')
        if stage == 'release' and any(s[k] != q[v] for k, v in
                (('unbound_sha256', 'release_unbound_sha256'), ('unbound_files', 'release_unbound_files'), ('unbound_bytes', 'release_unbound_bytes'))):
            raise ValueError('release Unbound subtree mismatch')
        if name == 'patched.log' and any(s[k] != pins['patched_unbound'][v] for k, v in
                (('unbound_sha256', 'tree_sha256'), ('unbound_files', 'regular_files'), ('unbound_bytes', 'regular_bytes'))):
            raise ValueError('Unbound subtree mismatch')
        snapshots[name] = s
    if not snapshots['release.log'] == snapshots['extract-patched.log'] == snapshots['release-after.log']:
        raise ValueError('release tree changed')
    results = [line for line in text.splitlines() if line.startswith('RESULT\t')]
    if results != ['RESULT\t' + name + '\tPASS' for name in CASES]:
        raise ValueError('source result/cleanup sequence')
    return {'source_preparation_passed': True, 'profile': p, 'snapshots': snapshots,
            'scope': 'Native authentication/reconstruction only; no resolver rebuild, instrumentation, failure cause or stability acceptance.',
            'block_sha256': {name: hashlib.sha256(('\n'.join(lines) + ('\n' if lines else '')).encode()).hexdigest() for name, lines in raw.items()}}
