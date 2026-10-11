# SPDX-License-Identifier: BSD-3-Clause
"""Matched native compilation identity only; no resolver runtime qualification."""
import hashlib
import importlib.util
import json
import re
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('diagnostic_base_build', Path(__file__).with_name('unbound-build-report.py'))
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)
BLOCKS = tuple('diagnostic-'+n for n in BUILD.BLOCKS) + ('diagnostic-release-after.log', 'diagnostic-control-after.tsv', 'diagnostic-header-limits.log', 'diagnostic-tools-after.tsv')
RESULTS = ('unbound-source-authenticated', 'unbound-source-reconstructed', 'unbound-private-build',
           'diagnostic-native-build', 'unbound-source-cleanup', 'unbound-build-cleanup', 'diagnostic-build-cleanup')
CANDIDATE = {'Files':413, 'Bytes':9624821,
             'SHA256': list(bytes.fromhex('21b9da8163bfb88e9c45d553727b9863b83adea05bf24f8e5276073cc51041b2')),
             'ModeSHA256': list(bytes.fromhex('86ca781737925af899ad530cc724c31d6a932097623ea3715f5e730a5650c0b7'))}


def render(raw):
    names=BUILD.SOURCE.BLOCKS+BUILD.BLOCKS
    text='\n'.join(sum((['BEGIN\t'+n]+raw[n]+['END\t'+n] for n in names), []))+'\n'
    return text+'BUILDPATHS\tABSENT\n'+'\n'.join('RESULT\t'+n+'\tPASS' for n in RESULTS if n not in ('diagnostic-native-build','diagnostic-build-cleanup'))+'\n'


def analyze(text, *, pins, pins_sha256, extractor_sha256, builder_sha256, stock_binaries):
    if len(text.encode()) >= 128*1024*1024:
        raise ValueError('diagnostic transport bound')
    raw=BUILD.SOURCE.C.blocks(text, BUILD.SOURCE.BLOCKS+BUILD.BLOCKS+BLOCKS)
    if [r for r in text.splitlines() if r.startswith('RESULT\t')] != ['RESULT\t'+n+'\tPASS' for n in RESULTS]:
        raise ValueError('diagnostic result/cleanup order')
    if [r for r in text.splitlines() if r.startswith('BUILDPATHS\t')] != ['BUILDPATHS\tABSENT']:
        raise ValueError('diagnostic paths remain')
    kwargs=dict(pins=pins,pins_sha256=pins_sha256,extractor_sha256=extractor_sha256,builder_sha256=builder_sha256,stock_binaries=stock_binaries)
    unchanged=BUILD.analyze(render(raw), **kwargs)
    lab=unchanged['source']['profile']['lab']
    tools={'/var/dns-lab-source-input/builder':builder_sha256,'/var/dns-lab-source-input/extractor':extractor_sha256,
           '/usr/bin/signify':unchanged['source']['profile']['signify-sha256'],'/usr/bin/patch':unchanged['source']['profile']['patch-sha256'],
           **{'/usr/sbin/'+n:h for n,h in stock_binaries.items()},**{n:unchanged['profile']['tool:'+n] for n in BUILD.TOOLS}}
    if BUILD.pairs(raw['diagnostic-tools-after.tsv'])!=tools:
        raise ValueError('post-diagnostic native tool/stock/input drift')
    if raw['diagnostic-release-after.log']!=raw['release.log'] or raw['diagnostic-control-after.tsv']!=raw['build-artifacts.tsv']:
        raise ValueError('release/control drift')
    driver=raw['diagnostic-build-driver.log']
    if not driver or not driver[0].startswith('DIAGNOSTICCOPY\t'):
        raise ValueError('missing admitted candidate')
    receipt=json.loads(driver[0].removeprefix('DIAGNOSTICCOPY\t'),object_pairs_hook=BUILD.SOURCE.mapping)
    expected={'Created':True,'Complete':True,'OriginalUnchanged':True,'FilesWritten':413,'BytesWritten':9624821,'Tree':CANDIDATE}
    if receipt!=expected or any(type(receipt[k]) is not bool for k in ('Created','Complete','OriginalUnchanged')):
        raise ValueError('diagnostic copy identity/postcondition')
    if type(receipt['FilesWritten']) is not int or type(receipt['BytesWritten']) is not int:
        raise ValueError('untyped candidate counts')
    tree=receipt['Tree']
    if any(type(tree[k]) is not int for k in ('Files','Bytes')) or any(type(b) is not int for k in ('SHA256','ModeSHA256') for b in tree[k]):
        raise ValueError('untyped candidate identity')
    if len(driver)!=10 or any(not re.fullmatch(r'BUILDPROCESS\t[1-9][0-9]*\tABSENT',r) for r in driver[1:]) or len({r.split('\t')[1] for r in driver[1:]})!=9:
        raise ValueError('diagnostic command group cleanup')
    macros=raw['diagnostic-header-limits.log']
    if not macros or any(not r.startswith('#define ') for r in macros):
        raise ValueError('native header macro diagnostics')
    header_limits={}
    for name,minimum in [('KTR_USER_MAXLEN',128),('KTR_USER_MAXIDLEN',7)]:
        found=[r.removeprefix('#define '+name+' ') for r in macros if r.startswith('#define '+name+' ')]
        if len(found)!=1 or not found[0].isdigit() or int(found[0])<minimum:
            raise ValueError('native trace ABI limits')
        header_limits[name]=int(found[0])
    # Validate actual paths before normalizing their declared layout differences
    # through the existing strict build checker. Never normalize missing receipts.
    profile=BUILD.pairs(raw['diagnostic-build-profile.tsv'])
    if profile.get('makeobjdir')!=lab+'/diagnostic-objects' or profile.get('bsdobjdir')!=lab+'/diagnostic-objects' or profile.get('tmpdir')!=lab+'/diagnostic-tmp' or profile.get('bsdsrcdir')!=lab+'/patched':
        raise ValueError('diagnostic layout/profile')
    flags=raw['diagnostic-build-flags.log']
    if len(flags)!=7 or flags[5:]!=[lab+'/diagnostic',lab+'/diagnostic-objects']:
        raise ValueError('diagnostic actual source/object flags')
    command=raw['diagnostic-build.log'][0] if raw['diagnostic-build.log'] else ''
    if not command.startswith('cd '+lab+'/diagnostic-objects && ') or 'sh '+lab+'/diagnostic/configure ' not in command:
        raise ValueError('diagnostic actual configure path')
    if raw['diagnostic-build-inputs.json']!=raw['build-inputs.json'] or raw['diagnostic-config.h']!=raw['config.h']:
        raise ValueError('matched input/configuration disagreement')
    inventory=json.loads('\n'.join(raw['diagnostic-build-inputs.json']),object_pairs_hook=BUILD.SOURCE.mapping)
    if not any(r['path']=='/usr/include/sys/ktrace.h' and r['kind']=='file' for r in inventory):
        raise ValueError('native trace header identity absent')
    replacements=[(lab+'/diagnostic-objects',lab+'/objects'),(lab+'/diagnostic-tmp',lab+'/tmp'),(lab+'/diagnostic',lab+'/patched/usr.sbin/unbound')]
    admitted={n:raw[n] for n in BUILD.SOURCE.BLOCKS}
    for n in BUILD.BLOCKS:
        rows=raw['diagnostic-'+n]
        if n=='build-driver.log': rows=rows[1:-1]
        admitted[n]=rows.copy()
        for a,b in replacements: admitted[n]=[row.replace(a,b) for row in admitted[n]]
    diagnostic=BUILD.analyze(render(admitted),**kwargs)
    if diagnostic['libraries']!=unchanged['libraries'] or diagnostic['features']!=unchanged['features']:
        raise ValueError('matched library/feature disagreement')
    return {'matched_compilation_passed':True,'unchanged':unchanged,'diagnostic_normalized_check':diagnostic,
            'actual_diagnostic_layout':{'source':lab+'/diagnostic','objects':lab+'/diagnostic-objects','temp':lab+'/diagnostic-tmp','profile':profile},
            'candidate':receipt,'candidate_compiled':True,'resolver_executed':False,
            'native_header_limits':header_limits,
            'block_sha256':{n:hashlib.sha256(('\n'.join(raw[n])+'\n').encode()).hexdigest() for n in BLOCKS},
            'scope':'Authenticated separate cumulative source and two native compilation controls only. No resolver startup, mode/summary/trace or DNS capability acceptance.'}
