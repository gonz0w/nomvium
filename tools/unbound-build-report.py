# SPDX-License-Identifier: BSD-3-Clause
"""Compilation identity is independent of rebuilt serving behavior."""
import hashlib
import importlib.util
import json
import re
import shlex
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('source_report', Path(__file__).with_name('unbound-source-report.py'))
SOURCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SOURCE)
BLOCKS = ('build-profile.tsv', 'build-inputs.json', 'build-driver.log', 'build-flags.log',
          'compiler.log', 'linker.log', 'build.log', 'config.h', 'config.log', 'config.status',
          'Makefile', 'libtool', 'stock-version.log', 'rebuilt-version.log', 'stock-ldd.log',
          'rebuilt-ldd.log', 'build-artifacts.tsv', 'build-libraries.tsv', 'patched-after.log')
TOOLS = ('/usr/bin/cc', '/usr/bin/ld', '/usr/bin/make', '/usr/bin/ar', '/usr/bin/ranlib',
         '/usr/bin/strip', '/usr/bin/yacc', '/usr/bin/lex', '/bin/ksh', '/bin/sh', '/usr/bin/ldd')
BINARIES = ('unbound', 'unbound-checkconf', 'unbound-control')
ARTIFACTS = BINARIES + ('unbound-host', 'unbound-anchor')
LIBRARIES = ('/usr/lib/libc.so.103.0', '/usr/lib/libcrypto.so.57.2', '/usr/lib/libevent.so.4.1',
             '/usr/lib/libssl.so.60.2', '/usr/libexec/ld.so')

def pairs(rows):
    p = {}
    for row in rows:
        fields = row.split('\t')
        if len(fields) != 2 or fields[0] in p:
            raise ValueError('build profile duplicate/shape')
        p[fields[0]] = fields[1]
    return p

def version(rows):
    text = '\n'.join(rows)
    if (not text.startswith('Version 1.26.1\n') or 'libevent 1.4.15-stable' not in text
            or 'LibreSSL 4.3.0' not in text
            or re.findall(r'^Linked modules: (.*)$', text, re.MULTILINE) != ['dns64 respip validator iterator']):
        raise ValueError('native build feature/version difference')
    return {'version': '1.26.1', 'built_modules': ['dns64', 'respip', 'validator', 'iterator'],
            'event': 'libevent 1.4.15-stable', 'ssl': 'LibreSSL 4.3.0'}

def analyze(text, *, pins, pins_sha256, extractor_sha256, builder_sha256, stock_binaries):
    if len(text.encode()) >= 32*1024*1024:
        raise ValueError('build transport bound')
    raw = SOURCE.C.blocks(text, SOURCE.BLOCKS + BLOCKS)
    expected = ('unbound-source-authenticated', 'unbound-source-reconstructed', 'unbound-private-build',
                'unbound-source-cleanup', 'unbound-build-cleanup')
    if [line for line in text.splitlines() if line.startswith('RESULT\t')] != ['RESULT\t'+c+'\tPASS' for c in expected]:
        raise ValueError('build result/cleanup sequence')
    if [line for line in text.splitlines() if line.startswith('BUILDPATHS\t')] != ['BUILDPATHS\tABSENT']:
        raise ValueError('owned build paths remain')
    # Reuse every source-preparation requirement; exclude only the separate build blocks/results.
    source_text = '\n'.join(sum((['BEGIN\t'+k]+raw[k]+['END\t'+k] for k in SOURCE.BLOCKS), []))+'\n'
    source_text += '\n'.join('RESULT\t'+c+'\tPASS' for c in SOURCE.CASES)
    prepared = SOURCE.analyze(source_text, pins=pins, pins_sha256=pins_sha256,
                              extractor_sha256=extractor_sha256, stock_sha256=stock_binaries['unbound'])
    if raw['patched-after.log'] != raw['patched.log']:
        raise ValueError('source changed during build')
    p = pairs(raw['build-profile.tsv'])
    lab = prepared['profile']['lab']
    fixed = {'builder-sha256': builder_sha256, 'path': '/bin:/usr/bin:/sbin:/usr/sbin', 'locale': 'C',
             'makeobjdir': lab+'/objects', 'bsdsrcdir': lab+'/patched', 'bsdobjdir': lab+'/objects',
             'tmpdir': lab+'/tmp', 'make-overrides': 'absent'}
    for binary in BINARIES:
        fixed.update({f'stock-{cut}:{binary}': stock_binaries[binary] for cut in ('before', 'after')})
    if (set(p) != set(fixed) | {'tool:'+t for t in TOOLS}
            or any(p[k] != v for k, v in fixed.items())
            or any(not re.fullmatch('[0-9a-f]{64}', p['tool:'+t]) for t in TOOLS)):
        raise ValueError('build provenance/stock drift')
    flags = raw['build-flags.log']
    if (len(flags) != 7 or flags[0] != 'cc' or flags[1].strip() != '-O2 -pipe'
            or flags[2].strip() or flags[3].strip() or flags[5:] != [lab+'/patched/usr.sbin/unbound', lab+'/objects']):
        raise ValueError('effective build flags/object location')
    opts = shlex.split(flags[4])
    wanted = ['--enable-allsymbols', '--with-ssl=/usr', '--with-libevent=/usr', '--with-libexpat=/usr',
              '--without-pythonmodule', '--with-chroot-dir=/var/unbound', '--with-pidfile=',
              '--with-rootkey-file=/var/unbound/db/root.key', '--with-conf-file=/var/unbound/etc/unbound.conf',
              '--with-username=_unbound', '--disable-shared', '--disable-explicit-port-randomisation', '--without-pthreads']
    if opts != wanted:
        raise ValueError('configure options differ')
    command = shlex.split(raw['build.log'][0]) if raw['build.log'] else []
    prefix = ['cd', lab+'/objects', '&&', 'PATH=/bin:/usr/bin:/sbin:/usr/sbin', 'CC=cc']
    if (command[:5] != prefix or len(command) != 9+len(wanted)
            or not command[5].startswith('CFLAGS=') or command[5][7:].split() != ['-O2', '-pipe']
            or command[6:9] != ['LDFLAGS=', 'sh', lab+'/patched/usr.sbin/unbound/configure']
            or command[9:] != wanted):
        raise ValueError('actual native configure command/flags differ')
    processes = raw['build-driver.log']
    if (len(processes) != 8 or any(not re.fullmatch(r'BUILDPROCESS\t[1-9][0-9]*\tABSENT', r) for r in processes)
            or len({r.split('\t')[1] for r in processes}) != 8):
        raise ValueError('build process group cleanup')
    for k in ('compiler.log', 'linker.log', 'build.log', 'config.h', 'config.log', 'config.status', 'Makefile', 'libtool'):
        if not raw[k] or len('\n'.join(raw[k]).encode()) >= (8 if k == 'build.log' else 4)*1024*1024:
            raise ValueError('missing/bounded build diagnostics/configuration')
    if ('OpenBSD clang version' not in '\n'.join(raw['compiler.log'])
            or 'LLD' not in '\n'.join(raw['linker.log'])):
        raise ValueError('base compiler/linker identity')
    supplied = json.loads('\n'.join(raw['build-inputs.json']), object_pairs_hook=SOURCE.mapping)
    names = set()
    if not isinstance(supplied, list) or not supplied or len(supplied) > 20000:
        raise ValueError('native input inventory bound')
    for row in supplied:
        if (not isinstance(row, dict) or set(row) != {'path', 'kind', 'value'}
                or not isinstance(row['path'], str) or row['path'] in names
                or not row['path'].startswith(('/usr/include/', '/usr/share/mk/', '/usr/lib/'))
                or '/..' in row['path'] or row['kind'] not in ('file', 'symlink')
                or not isinstance(row['value'], str) or not row['value']):
            raise ValueError('native input inventory identity')
        if row['kind'] == 'file' and not re.fullmatch('[0-9a-f]{64}', row['value']):
            raise ValueError('native input digest')
        names.add(row['path'])
    required = {'/usr/include/event.h', '/usr/include/openssl/ssl.h', '/usr/share/mk/sys.mk', '/usr/share/mk/bsd.own.mk',
                '/usr/share/mk/bsd.obj.mk', '/usr/lib/libevent.a', '/usr/lib/libc.a', '/usr/lib/libssl.a', '/usr/lib/libcrypto.a',
                '/usr/lib/libexpat.a', '/usr/lib/crt0.o', '/usr/lib/crtbegin.o', '/usr/lib/crtend.o'}
    if not required <= names or not any(n.startswith('/usr/lib/clang/') for n in names):
        raise ValueError('missing native header/rule/static inputs')
    artifacts = {}
    for row in raw['build-artifacts.tsv']:
        f = row.split('\t')
        if (len(f) != 3 or f[0] not in ARTIFACTS or f[0] in artifacts
                or not re.fullmatch('[1-9][0-9]*', f[1]) or int(f[1]) > 64*1024*1024
                or not re.fullmatch('[0-9a-f]{64}', f[2])):
            raise ValueError('private executable identity/bound')
        artifacts[f[0]] = {'bytes': int(f[1]), 'sha256': f[2]}
    if set(artifacts) != set(ARTIFACTS):
        raise ValueError('missing private executable')
    libraries = {'stock': {}, 'rebuilt': {}}
    for row in raw['build-libraries.tsv']:
        f = row.split('\t')
        if (len(f) != 3 or f[0] not in libraries or f[1] not in LIBRARIES
                or f[1] in libraries[f[0]] or not re.fullmatch('[0-9a-f]{64}', f[2])):
            raise ValueError('runtime library identity')
        libraries[f[0]][f[1]] = f[2]
    if set(libraries['stock']) != set(LIBRARIES) or libraries['stock'] != libraries['rebuilt']:
        raise ValueError('resolved runtime library difference')
    for arm in ('stock', 'rebuilt'):
        ldd = '\n'.join(raw[arm+'-ldd.log'])
        for name in LIBRARIES:
            if name not in ldd:
                raise ValueError('missing raw runtime library receipt')
    features = {arm: version(raw[arm+'-version.log']) for arm in ('stock', 'rebuilt')}
    return {'compilation_passed': True, 'source': prepared, 'profile': p, 'artifacts': artifacts,
            'features': features, 'libraries': libraries, 'native_input_count': len(supplied),
            'scope': 'Private uninstrumented compilation and built identity only; rebuilt serving, active modules, daemon confinement and stability remain unqualified.',
            'block_sha256': {k: hashlib.sha256(('\n'.join(raw[k])+'\n').encode()).hexdigest() for k in BLOCKS}}
