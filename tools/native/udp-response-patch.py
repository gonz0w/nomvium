#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Cumulative response/delay timer research patch; native source remains read-only."""
import argparse
import difflib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'
spec = importlib.util.spec_from_file_location('pending', ROOT / 'tools/native/udp-pending-patch.py')
pending = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pending)
initial = pending.initial
DECLARATIONS = '''void nv_research_response_timer_tag(struct nv_udp_record *, const struct nv_udp_record *);
void nv_research_delay_role(struct nv_udp_record *);
struct nv_udp_ticket nv_research_pending_timer_enter(const struct nv_udp_record *, unsigned int);
void nv_research_pending_timer_leave(struct nv_udp_ticket);
'''


def candidate(name, original):
    text = pending.candidate(name, original)
    replace = initial.service.replace_once
    if name == 'util/netevent.h':
        text = replace(text, '/* END NOMVIUM SERVICE TYPES */',
                       DECLARATIONS + '/* END NOMVIUM SERVICE TYPES */')
    if name == 'util/netevent.c':
        helpers = (ROOT / 'tools/native/udp-response-probe.c').read_text()
        old = initial.function(text, 'nv_research_timer_arm_enter')
        arm = initial.function(helpers, 'nv_research_timer_arm_enter')
        text = replace(text, old, arm)
        helpers = replace(helpers, arm, '')
        text = replace(text, '/* END NOMVIUM SERVICE IMPLEMENTATION */',
                       helpers + '\n/* END NOMVIUM SERVICE IMPLEMENTATION */')
    if name == 'services/outside_network.c':
        text = replace(text, '\t\tsq->nv_case, &sq->nv_attempt, sq->outnet->unused_fds == NULL);',
                       '\t\tsq->nv_case, &sq->nv_attempt, sq->outnet->unused_fds == NULL);\n'
                       '\tnv_research_response_timer_tag(&pend->timer->nv_timer, &pend->nv_pending);')
        for name, role in [('pending_udp_timer_cb', 2), ('pending_udp_timer_delay_cb', 3)]:
            old = initial.function(text, name)
            new = replace(old, '\tstruct outside_network* outnet = p->outnet;',
                          '\tstruct outside_network* outnet = p->outnet;\n'
                          '\tstruct nv_udp_ticket nv_saved = nv_research_pending_timer_enter(\n'
                          '\t\t&p->timer->nv_timer, ' + str(role) + ');')
            if role == 2:
                new = replace(new, '\t\tp->timer->callback = &pending_udp_timer_delay_cb;',
                              '\t\tp->timer->callback = &pending_udp_timer_delay_cb;\n'
                              '\t\tnv_research_delay_role(&p->timer->nv_timer);')
                new = replace(new, '\t\treturn;', '\t\tnv_research_pending_timer_leave(nv_saved);\n\t\treturn;')
            new = replace(new, '\toutnet_send_wait_udp(outnet);',
                          '\toutnet_send_wait_udp(outnet);\n\tnv_research_pending_timer_leave(nv_saved);')
            text = replace(text, old, new)
    return text


def structure(text, name):
    start = text.index('struct ' + name + ' {')
    return text[start:text.index('\n};', start) + 3]


def notice(text):
    return text[:text.index('/**\n * \\file')]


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
    context = notice(originals['util/netevent.c'].decode())
    context += '/* PUBLIC PINNED POSTIMAGE EXCERPTS FOR PORTABLE TESTS ONLY.\n'
    context += ' * Trailing whitespace stripped; never a native build input. */\n'
    context += structure(outputs['util/netevent.h'], 'comm_timer') + '\n'
    context += structure(originals['util/netevent.c'].decode(), 'internal_timer') + '\n'
    for name in ['comm_timer_create', 'comm_timer_disable', 'comm_timer_set', 'comm_timer_delete', 'comm_timer_callback']:
        context += initial.function(outputs['util/netevent.c'], name) + '\n'
    context += notice(originals['services/outside_network.c'].decode())
    context += structure(outputs['services/outside_network.h'], 'pending') + '\n'
    for name in ['pending_udp_query', 'pending_delete', 'pending_udp_timer_cb', 'pending_udp_timer_delay_cb']:
        context += initial.function(outputs['services/outside_network.c'], name) + '\n'
    context = ('\n'.join(line.rstrip(' \t') for line in context.splitlines()).rstrip('\n') + '\n').encode()
    manifest = {'scope': 'partial-response-timers-v1', 'patch_sha256': initial.service.digest(data),
                'core_sha256': initial.service.digest((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()),
                'context_sha256': initial.service.digest(context), 'files': files}
    return data, (json.dumps(manifest, indent=2) + '\n').encode(), context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    data, manifest, context = generate(args.source)
    paths = [FIXTURES / 'udp-response.patch', FIXTURES / 'udp-response.json', ROOT / 'tools/native/udp-response-context.h']
    if args.check:
        if any(path.read_bytes() != value for path, value in zip(paths, [data, manifest, context])):
            raise SystemExit('Cumulative response patch/identity mismatch; no output admitted')
        print('Exact six-target response patch, manifest and normalized postimage excerpts agree; sources read-only.')
    else:
        for path, value in zip(paths, [data, manifest, context]):
            path.write_bytes(value)


if __name__ == '__main__':
    main()
