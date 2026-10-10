# SPDX-License-Identifier: BSD-3-Clause
"""Strict host analysis of authenticated build/copy evidence; no probe coverage."""
import importlib.util
import json
import re
from pathlib import Path
SPEC = importlib.util.spec_from_file_location('official_build_report', Path(__file__).with_name('unbound-build-report.py'))
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)
BLOCKS = ('official-copy-profile.tsv', 'official-copy.log', 'copy-patched-after.log', 'copy-release-after.log', 'copy-build-after.tsv')
CASES = ('accepted', 'patch-tamper', 'link', 'mode', 'drift', 'entry-budget', 'file-budget', 'tree-budget', 'before-create', 'after-four-writes', 'candidate-drift')
RESULTS = ('unbound-source-authenticated', 'unbound-source-reconstructed', 'unbound-private-build',
           'official-source-copy', 'unbound-source-cleanup', 'unbound-build-cleanup', 'official-copy-cleanup')


def check_tests(lines, fixture, profile):
    runs, passes, receipts, process = [], [], {}, []
    for line in lines:
        if line.startswith('=== RUN   '):
            runs.append(line.removeprefix('=== RUN   '))
        elif re.fullmatch(r'\s*--- PASS: [A-Za-z0-9_/-]+ \([0-9.]+s\)', line):
            passes.append(line.strip().split()[2])
        elif line.startswith('OFFICIALPROCESS\t'):
            process.append(line.split('\t'))
        elif line.startswith('OFFICIALCOPY\t'):
            f = line.split('\t')
            if len(f) != 3 or f[1] not in CASES or f[1] in receipts:
                raise ValueError('duplicate/unknown copy observation')
            receipts[f[1]] = json.loads(f[2], object_pairs_hook=BUILD.SOURCE.mapping)
        elif line != 'PASS':
            raise ValueError('failed/skipped/unreviewed native test log')
    expected = ['TestOfficialSourceCopy', *['TestOfficialSourceCopy/'+n for n in CASES]]
    if runs != expected or sorted(passes) != sorted(expected) or lines.count('PASS') != 1 or set(receipts) != set(CASES):
        raise ValueError('incomplete test/receipt coverage')
    if (len(process) != 1 or len(process[0]) != 7 or not re.fullmatch('[1-9][0-9]*', process[0][1])
            or process[0][2:] != [profile['parent'], '0', '0', profile['lab'], str(32*1024*1024)]
            or profile['reaped'] != process[0][1]):
        raise ValueError('native child identity/reaping')
    fields = {'Created', 'Complete', 'OriginalUnchanged', 'FilesWritten', 'BytesWritten', 'Tree'}
    for name, value in receipts.items():
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError('wrong copy result shape')
        if any(type(value[k]) is not bool for k in ('Created', 'Complete', 'OriginalUnchanged')) or any(type(value[k]) is not int or value[k]<0 for k in ('FilesWritten', 'BytesWritten')):
            raise ValueError('invalid typed copy result')
        tree = value['Tree']
        if (not isinstance(tree, dict) or set(tree) != {'Files', 'Bytes', 'SHA256', 'ModeSHA256'}
                or any(type(tree[k]) is not int or tree[k]<0 for k in ('Files', 'Bytes'))
                or any(not isinstance(tree[k], list) or len(tree[k])!=32 or any(type(b) is not int or not 0<=b<=255 for b in tree[k]) for k in ('SHA256', 'ModeSHA256'))):
            raise ValueError('invalid tree result')
        if name == 'accepted':
            want = fixture['after']
            if (not all(value[k] for k in ('Created', 'Complete', 'OriginalUnchanged'))
                    or value['FilesWritten']!=want['files'] or value['BytesWritten']!=want['bytes']
                    or tree['Files']!=want['files'] or tree['Bytes']!=want['bytes']
                    or bytes(tree['SHA256']).hex()!=want['sha256'] or bytes(tree['ModeSHA256']).hex()!=want['mode_sha256']):
                raise ValueError('candidate identity/postcondition mismatch')
        else:
            if value['Complete'] or tree != {'Files':0,'Bytes':0,'SHA256':[0]*32,'ModeSHA256':[0]*32}:
                raise ValueError('rejection promoted partial tree')
            created = name in ('after-four-writes', 'candidate-drift')
            postchecked = name in ('patch-tamper', 'before-create', 'after-four-writes', 'candidate-drift')
            if value['Created'] != created or value['OriginalUnchanged'] != postchecked:
                raise ValueError('dishonest rejected postcondition')
            if not created and (value['FilesWritten'] or value['BytesWritten']):
                raise ValueError('pre-creation rejection wrote files')
            if name == 'after-four-writes' and (value['FilesWritten']!=4 or not value['BytesWritten']):
                raise ValueError('missing retained interruption progress')
            if name == 'candidate-drift' and (value['FilesWritten']!=fixture['after']['files'] or value['BytesWritten']!=fixture['after']['bytes']):
                raise ValueError('post-copy drift was not exercised')
    return receipts


def analyze(text, *, pins, fixture, pins_sha256, extractor_sha256, builder_sha256, copier_sha256, stock_binaries):
    if len(text.encode()) >= 32*1024*1024:
        raise ValueError('copy transport bound')
    raw = BUILD.SOURCE.C.blocks(text, BUILD.SOURCE.BLOCKS+BUILD.BLOCKS+BLOCKS)
    if [v for v in text.splitlines() if v.startswith('RESULT\t')] != ['RESULT\t'+n+'\tPASS' for n in RESULTS]:
        raise ValueError('copy result/cleanup order')
    build_text='\n'.join(sum((['BEGIN\t'+n]+raw[n]+['END\t'+n] for n in BUILD.SOURCE.BLOCKS+BUILD.BLOCKS), []))+'\n'
    build_text+='BUILDPATHS\tABSENT\n'+'\n'.join('RESULT\t'+n+'\tPASS' for n in RESULTS if n not in ('official-source-copy','official-copy-cleanup'))+'\n'
    if [v for v in text.splitlines() if v.startswith('BUILDPATHS\t')] != ['BUILDPATHS\tABSENT']:
        raise ValueError('copy paths not removed')
    build = BUILD.analyze(build_text, pins=pins, pins_sha256=pins_sha256, extractor_sha256=extractor_sha256,
                          builder_sha256=builder_sha256, stock_binaries=stock_binaries)
    if raw['copy-patched-after.log']!=raw['patched.log'] or raw['copy-release-after.log']!=raw['release.log'] or raw['copy-build-after.tsv']!=raw['build-artifacts.tsv']:
        raise ValueError('full original/release/private-build changed after copy')
    p=BUILD.pairs(raw['official-copy-profile.tsv']);lab=build['source']['profile']['lab'];input_dir='/var/dns-lab-source-input/'
    fixed={'lab':lab,'mask':'077','deadline':'180s','patch-kind':'comment-only',
           'file-limit-blocks':'65536','max-log-bytes':'2097152'}
    tools={input_dir+'copier':copier_sha256,input_dir+'extractor':extractor_sha256,input_dir+'builder':builder_sha256,
           '/usr/bin/signify':build['source']['profile']['signify-sha256'],'/usr/bin/patch':build['source']['profile']['patch-sha256'],
           **{'/usr/sbin/'+n:h for n,h in stock_binaries.items()},
           **{path:build['profile']['tool:'+path] for path in BUILD.TOOLS}}
    for path,h in tools.items():
        fixed.update({cut+':'+path:h for cut in ('before','after')})
    if set(p)!=set(fixed)|{'parent','reaped'} or any(p[k]!=v for k,v in fixed.items()) or not re.fullmatch('[1-9][0-9]*',p['parent']) or not re.fullmatch('[1-9][0-9]*',p['reaped']):
        raise ValueError('copier/original/stock/tool provenance')
    if len(('\n'.join(raw['official-copy.log'])+'\n').encode())>=2*1024*1024:
        raise ValueError('copy native log bound')
    receipts=check_tests(raw['official-copy.log'],fixture,p)
    return {'authenticated_copy_passed':True,'private_build':build,'copier_sha256':copier_sha256,
            'test_nodes':len(CASES)+1,'cases':receipts,'profile':p,'probe_placements':False,'candidate_compiled':False,
            'scope':'Authenticated official source / unchanged private compilation / comment-only separate candidate and rejection cases. No actual probe placement, candidate compilation, native emitter or stability qualification.'}
