#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Cumulative pending-lifetime research patch; original sources remain read-only."""
import argparse
import difflib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'
spec = importlib.util.spec_from_file_location('initial_timer', ROOT / 'tools/native/udp-initial-timer-patch.py')
initial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(initial)
DECLARATIONS = '''void nv_research_pending_begin(struct nv_udp_record *, uint64_t, uint32_t, uint32_t *, int);
void nv_research_pending_end(struct nv_udp_record *);
'''


def candidate(name, original):
    text = initial.candidate(name, original)
    replace = initial.service.replace_once
    if name == 'util/netevent.h':
        text = replace(text, '/* END NOMVIUM SERVICE TYPES */',
                       DECLARATIONS + '/* END NOMVIUM SERVICE TYPES */')
    if name == 'util/netevent.c':
        text = replace(text, '/* END NOMVIUM SERVICE IMPLEMENTATION */',
                       (ROOT / 'tools/native/udp-pending-probe.c').read_text() +
                       '\n/* END NOMVIUM SERVICE IMPLEMENTATION */')
    if name == 'services/outside_network.h':
        text = replace(text, '\tuint64_t nv_service;\n\tuint32_t nv_case;\n',
                       '\tuint64_t nv_service;\n\tuint32_t nv_case;\n\tuint32_t nv_attempt;\n')
        text = replace(text, 'struct pending {\n\t/** redblacktree entry, key is the pending struct(id, addr). */\n\trbnode_type node;\n',
                       'struct pending {\n\t/** redblacktree entry, key is the pending struct(id, addr). */\n\trbnode_type node;\n'
                       '\t/* Copied research ancestry; zeroed by original calloc. */\n\tstruct nv_udp_record nv_pending;\n')
    if name == 'services/outside_network.c':
        text = replace(text, '\tsq->nv_case = 0;\n', '\tsq->nv_case = 0;\n\tsq->nv_attempt = 0;\n')
        old = initial.function(text, 'pending_udp_query')
        new = replace(old, '\tif(sq->outnet->unused_fds == NULL) {',
                      '\tnv_research_pending_begin(&pend->nv_pending, sq->nv_service,\n'
                      '\t\tsq->nv_case, &sq->nv_attempt, sq->outnet->unused_fds == NULL);\n\n'
                      '\tif(sq->outnet->unused_fds == NULL) {')
        new = replace(new, '\t\t\tcomm_timer_delete(pend->timer);\n\t\t\tfree(pend);',
                      '\t\t\tcomm_timer_delete(pend->timer);\n'
                      '\t\t\tnv_research_pending_end(&pend->nv_pending);\n\t\t\tfree(pend);')
        text = replace(text, old, new)
        old = initial.function(text, 'pending_delete')
        new = replace(old, '\tfree(p->pkt);\n\tfree(p);',
                      '\tfree(p->pkt);\n\tnv_research_pending_end(&p->nv_pending);\n\tfree(p);')
        text = replace(text, old, new)
    return text


def generate(source):
    originals = {}
    for name, expected in initial.service.PREIMAGES.items():
        before = (source / name).read_bytes()
        if initial.service.digest(before) != expected:
            raise ValueError('Source preimage mismatch: ' + name)
        originals[name] = before
    patch, files, outputs = [], {}, {}
    for name, before in originals.items():
        after = candidate(name, before.decode()).encode()
        outputs[name] = after.decode()
        patch.extend(difflib.unified_diff(before.decode().splitlines(True), after.decode().splitlines(True),
                                        fromfile='a/' + name, tofile='b/' + name, n=6))
        files[name] = {'before': initial.service.PREIMAGES[name], 'after': initial.service.digest(after)}
    data = ''.join(patch).encode()
    original = originals['services/outside_network.c'].decode()
    notice = original[:original.index('/**\n * \\file')]
    header = outputs['services/outside_network.h']
    start = header.index('struct pending {')
    pending = header[start:header.index('\n};', start) + 3]
    funcs = [initial.function(outputs['services/outside_network.c'], name)
             for name in ['pending_udp_query', 'pending_delete']]
    context = notice + '/* PUBLIC PINNED POSTIMAGE EXCERPT FOR PORTABLE TESTS ONLY.\n'
    context += ' * Trailing whitespace stripped; never a native build input. */\n'
    context += pending + '\n' + '\n'.join(funcs)
    context = ('\n'.join(line.rstrip(' \t') for line in context.splitlines()) + '\n').encode()
    manifest = {'scope': 'partial-pending-lifetime-v1', 'patch_sha256': initial.service.digest(data),
                'core_sha256': initial.service.digest((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()),
                'context_sha256': initial.service.digest(context), 'files': files}
    return data, (json.dumps(manifest, indent=2) + '\n').encode(), context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    data, manifest, context = generate(args.source)
    paths = [FIXTURES / 'udp-pending.patch', FIXTURES / 'udp-pending.json',
             ROOT / 'tools/native/udp-pending-context.h']
    if args.check:
        if any(path.read_bytes() != value for path, value in zip(paths, [data, manifest, context])):
            raise SystemExit('Cumulative pending patch/identity mismatch; no output admitted')
        print('Exact six-target pending patch, manifest and normalized postimage excerpt agree; sources read-only.')
    else:
        for path, value in zip(paths, [data, manifest, context]):
            path.write_bytes(value)


if __name__ == '__main__':
    main()
