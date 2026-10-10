#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Fail-closed analysis of synthetic native owned-copy tests, not source apply."""
import importlib.util
from pathlib import Path
import re

SPEC = importlib.util.spec_from_file_location('copy_continuity', Path(__file__).with_name('continuity-report.py'))
CONTINUITY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTINUITY)
BLOCKS = ('profile.tsv', 'tests-022.log', 'tests-077.log', 'owners.tsv', 'guard.log')
CASES = ('research-copy-022', 'research-copy-077', 'research-copy-cleanup')
BINARIES = ('unbound', 'unbound-control', 'unbound-checkconf')
PARENTS = {
    'TestPrepareSeparateCompleteTree': (),
    'TestPrepareRejectsUnsafeOriginalBeforeCreation': (
        'file symlink', 'internal file symlink', 'hardlink', 'directory symlink', 'FIFO',
        'file mode', 'directory mode', 'root mode', 'non-target content drift',
        'empty directory drift', 'missing target', 'unapproved tree', 'unpinned mode',
        'oversized file', 'aggregate bytes', 'entry bound'),
    'TestPrepareBoundaryAndNoOverwrite': (
        'nil capability', 'ambient root mode', 'source traversal', 'source absolute',
        'source ancestor symlink', 'source control', 'destination traversal', 'destination nested',
        'source overlap', 'destination file', 'destination directory', 'destination dangling symlink',
        'invalid patch', 'invalid tree count'),
    'TestPrepareRetainsFailuresAndRechecksBothTrees': (
        'before creation', 'interrupted fifth write', 'exclusive-create collision',
        'fixture boundary mode drift', 'candidate content drift', 'candidate hardlink',
        'candidate namespace replacement', 'original content drift', 'original namespace replacement',
        'original identical file replacement', 'original modification-time drift', 'write ancestor escape'),
    'TestPrepareConcurrentDistinctCandidates': (),
    'TestPrepareNestedSource': (),
    'TestPrepareInclusiveTreeBudgets': ('entries', 'bytes', 'candidate overflow'),
    'TestOwnershipChecksWithoutChownPrivilege': (),
}
EXPECTED = frozenset(PARENTS) | frozenset(parent+'/'+child.replace(' ', '_')
                                       for parent, children in PARENTS.items() for child in children)


def test_log(lines):
    """Require every reviewed case exactly once, with no skips or extra output."""
    if not lines or lines[-1] != 'PASS':
        raise ValueError('missing test completion')
    run, passed = set(), set()
    for line in lines[:-1]:
        match = re.fullmatch(r'=== RUN   (\S+)', line)
        if match:
            name = match[1]
            if name not in EXPECTED or name in run:
                raise ValueError('unreviewed or duplicate test start')
            if '/' in name and name.split('/')[0] not in run:
                raise ValueError('subtest started before parent')
            run.add(name)
            continue
        match = re.fullmatch(r'(?:    )?--- PASS: (\S+) \([0-9]+\.[0-9]{2}s\)', line)
        if not match or match[1] not in run or match[1] in passed:
            raise ValueError('invalid test outcome')
        passed.add(match[1])
    if run != EXPECTED or passed != EXPECTED:
        raise ValueError('incomplete reviewed test coverage')
    return len(passed)


def analyze(text, *, executable, stock):
    if (len(text.encode()) > 9*1024*1024 or any(len(line) > 4096 for line in text.splitlines())
            or not re.fullmatch('[0-9a-f]{64}', executable) or set(stock) != set(BINARIES)
            or any(not re.fullmatch('[0-9a-f]{64}', v) for v in stock.values())):
        raise ValueError('invalid capability bounds or expected identity')
    raw = CONTINUITY.blocks(text, BLOCKS)
    # Every line outside a framed block must be one of the exact result receipts.
    outside, inside = [], False
    for line in text.splitlines():
        if line.startswith('BEGIN\t'):
            inside = True
        elif line.startswith('END\t'):
            inside = False
        elif not inside:
            outside.append(line)
    if outside != ['RESULT\tresearch-copy-022\tPASS', 'RESULT\tresearch-copy-077\tPASS',
                   'RESULT\tresearch-copy-cleanup\tPASS']:
        raise ValueError('invalid capability completion or cleanup')
    profile = {}
    for line in raw['profile.tsv']:
        pair = line.split('\t')
        if len(pair) != 2 or pair[0] in profile:
            raise ValueError('invalid capability profile')
        profile[pair[0]] = pair[1]
    fixed = {'platform': 'OpenBSD 7.9 amd64', 'uid': '0', 'gid': '0',
             'max-polls': '1000', 'poll-seconds': '0.2', 'max-log-bytes': '4194304',
             'file-limit-blocks': '65536', 'test-timeout': '180s', 'masks': '022,077',
             'executable-before': executable, 'executable-after': executable}
    fixed.update({f'stock-{phase}-{b}': stock[b] for b in BINARIES for phase in ('before', 'after')})
    if (set(profile) != set(fixed) | {'parent', 'lab'}
            or any(profile.get(k) != v for k, v in fixed.items())
            or not re.fullmatch('[1-9][0-9]{0,9}', profile['parent'])
            or not re.fullmatch(r'/var/dns-lab-research-copy\.[A-Za-z0-9]{8}', profile['lab'])):
        raise ValueError('capability profile or binary drift')
    owners = raw['owners.tsv']
    if len(owners) != 6 or len(raw['guard.log']) != 2:
        raise ValueError('missing process, temporary-tree or guard evidence')
    counts, pids = {}, set()
    for index, mask in enumerate(('022', '077')):
        owner = owners[index*3].split('\t')
        if (len(owner) != 7 or owner[:2] != ['OWNER', mask]
                or not re.fullmatch('[1-9][0-9]{0,9}', owner[2])
                or owner[2] == profile['parent'] or owner[2] in pids
                or owner[3:6] != [profile['parent'], '0', '0']
                or owner[6] != profile['lab']+'/copy-tests -test.v -test.run=^Test(Prepare|Ownership) -test.timeout=180s'
                or owners[index*3+1] != 'REAP\t'+mask+'\t'+owner[2]
                or owners[index*3+2] != 'TMP\t'+mask+'\tEMPTY'):
            raise ValueError('invalid child ownership or teardown')
        pids.add(owner[2])
        log = raw['tests-'+mask+'.log']
        size = len(('\n'.join(log)+'\n').encode())
        guard = raw['guard.log'][index].split('\t')
        if (len(guard) != 5 or guard[:2] != ['RUN', mask] or guard[4] != '0'
                or not re.fullmatch('[0-9]{1,4}', guard[2]) or int(guard[2]) > 1000
                or guard[3] != str(size) or size > 4194304):
            raise ValueError('invalid resource guard or native exit')
        counts[mask] = test_log(log)
    return {'synthetic_filesystem_passed': True, 'test_nodes_per_mask': counts,
            'test_nodes_total': sum(counts.values()), 'executable_sha256': executable,
            'stock_binaries_unchanged': True, 'test_children_reaped': True,
            'temporary_trees_removed': True, 'authenticated_source_application': False,
            'unbound_probe_placement': False}
