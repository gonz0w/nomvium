#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Cumulative initial-timer research diff, with exact original source pins."""
import argparse
import difflib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'
spec = importlib.util.spec_from_file_location('service_patch', ROOT / 'tools/native/udp-service-patch.py')
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
DECLARATIONS = '''void nv_research_initial_timer_tag(struct nv_udp_record *, uint64_t, uint32_t);
struct nv_udp_record nv_research_timer_arm_enter(struct nv_udp_record *, const struct timeval *);
struct nv_udp_record nv_research_timer_cancel_enter(const struct nv_udp_record *);
void nv_research_timer_operation_return(struct nv_udp_record, int);
void nv_research_timer_end(struct nv_udp_record *);
struct nv_udp_ticket nv_research_dispatch_enter(const struct nv_udp_record *, int);
void nv_research_dispatch_leave(struct nv_udp_ticket);
struct nv_udp_ticket nv_research_initial_enter(uint64_t, uint32_t);
void nv_research_initial_leave(struct nv_udp_ticket);
'''


def function(text, name):
    """Only used after complete pinned-source equality, not a general C parser."""
    signature = text.index('\n' + name + '(') + 1
    start = text.rfind('\n', 0, signature - 1) + 1
    end = text.index('\n}\n', signature) + 3
    return text[start:end]


def candidate(name, original):
    text = service.candidate(name, original)
    replace = service.replace_once
    if name == 'util/netevent.h':
        text = replace(text, '/* END NOMVIUM SERVICE TYPES */',
                       'struct timeval;\n' + DECLARATIONS + '/* END NOMVIUM SERVICE TYPES */')
        text = replace(text, 'struct comm_timer {\n\t/** the internal event stuff (derived) */\n'
                       '\tstruct internal_timer* ev_timer;\n',
                       'struct comm_timer {\n\t/** the internal event stuff (derived) */\n'
                       '\tstruct internal_timer* ev_timer;\n'
                       '\t/* Value-only research tag, zeroed by original calloc. */\n'
                       '\tstruct nv_udp_record nv_timer;\n')
    if name == 'util/netevent.c':
        helpers = (ROOT / 'tools/native/udp-initial-timer-probe.c').read_text()
        text = replace(text, '/* END NOMVIUM SERVICE IMPLEMENTATION */',
                       helpers + '\n/* END NOMVIUM SERVICE IMPLEMENTATION */')
        old = function(text, 'comm_timer_disable')
        new = replace(old, '{\n', '{\n\tstruct nv_udp_record nv_saved;\n\tint nv_result;\n')
        new = replace(new, '\tub_timer_del(timer->ev_timer->ev);',
                      '\tnv_saved = nv_research_timer_cancel_enter(&timer->nv_timer);\n'
                      '\tnv_result = ub_timer_del(timer->ev_timer->ev);\n'
                      '\tnv_research_timer_operation_return(nv_saved, nv_result);')
        text = replace(text, old, new)
        old = function(text, 'comm_timer_set')
        new = replace(old, '{\n', '{\n\tstruct nv_udp_record nv_saved;\n\tint nv_result;\n')
        new = replace(new, '\tif(ub_timer_add(',
                      '\tnv_saved = nv_research_timer_arm_enter(&timer->nv_timer, tv);\n'
                      '\tnv_result = ub_timer_add(')
        new = replace(new, '\t\tcomm_timer_callback, timer, tv) != 0)',
                      '\t\tcomm_timer_callback, timer, tv);\n'
                      '\tnv_research_timer_operation_return(nv_saved, nv_result);\n'
                      '\tif(nv_result != 0)')
        text = replace(text, old, new)
        old = function(text, 'comm_timer_delete')
        new = replace(old, '\tfree(timer->ev_timer);',
                      '\tnv_research_timer_end(&timer->nv_timer);\n\tfree(timer->ev_timer);')
        text = replace(text, old, new)
        old = function(text, 'comm_timer_callback')
        new = replace(old, '\tif(!(event&UB_EV_TIMEOUT))\n\t\treturn;',
                      '\tstruct nv_udp_ticket nv_saved = nv_research_dispatch_enter(\n'
                      '\t\t&tm->nv_timer, event);\n'
                      '\tif(!(event&UB_EV_TIMEOUT)) {\n'
                      '\t\tnv_research_dispatch_leave(nv_saved);\n\t\treturn;\n\t}')
        new = replace(new, '\t(*tm->callback)(tm->cb_arg);',
                      '\t(*tm->callback)(tm->cb_arg);\n\tnv_research_dispatch_leave(nv_saved);')
        text = replace(text, old, new)
    if name == 'services/outside_network.c':
        text = replace(text, '\tmemset(&t, 0, sizeof(t));\n\tcomm_timer_set(sq->timer, &t);',
                       '\tnv_research_initial_timer_tag(&sq->timer->nv_timer,\n'
                       '\t\tsq->nv_service, sq->nv_case);\n'
                       '\tmemset(&t, 0, sizeof(t));\n\tcomm_timer_set(sq->timer, &t);')
        old = function(text, 'serviced_timer_cb')
        new = replace(old, '\tstruct outside_network* outnet = sq->outnet;',
                      '\tstruct outside_network* outnet = sq->outnet;\n'
                      '\tstruct nv_udp_ticket nv_saved = nv_research_initial_enter(\n'
                      '\t\tsq->nv_service, sq->nv_case);')
        new = replace(new, '\treturn;\ndelete:',
                      '\tnv_research_initial_leave(nv_saved);\n\treturn;\ndelete:')
        new = replace(new, '\tserviced_callbacks(sq, NETEVENT_CLOSED, NULL, NULL);',
                      '\tserviced_callbacks(sq, NETEVENT_CLOSED, NULL, NULL);\n'
                      '\tnv_research_initial_leave(nv_saved);')
        text = replace(text, old, new)
    return text


def generate(source):
    patch, files = [], {}
    originals = {}
    # Validate every preimage before constructing outputs or writing artifacts.
    for name, expected in service.PREIMAGES.items():
        before = (source / name).read_bytes()
        if service.digest(before) != expected:
            raise ValueError('Source preimage mismatch: ' + name)
        originals[name] = before
    outputs = {}
    for name, before in originals.items():
        after = candidate(name, before.decode()).encode()
        outputs[name] = after.decode()
        patch.extend(difflib.unified_diff(before.decode().splitlines(True),
                                        after.decode().splitlines(True), fromfile='a/' + name,
                                        tofile='b/' + name, n=6))
        files[name] = {'before': service.PREIMAGES[name], 'after': service.digest(after)}
    data = ''.join(patch).encode()
    manifest = {'scope': 'partial-initial-timer-v1', 'patch_sha256': service.digest(data),
                'core_sha256': service.digest((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()),
                'files': files}
    # Development fixture excerpt only, never a native source/build input. Full
    # source --check independently binds it to the exact admitted postimages.
    original = originals['util/netevent.c'].decode()
    notice = original[:original.index('/**\n * \\file')]
    header = outputs['util/netevent.h']
    start = header.index('struct comm_timer {')
    timer = header[start:header.index('\n};', start) + 3]
    start = original.index('struct internal_timer {')
    internal = original[start:original.index('\n};', start) + 3]
    funcs = [function(outputs['util/netevent.c'], name) for name in
             ['comm_timer_create', 'comm_timer_disable', 'comm_timer_set',
              'comm_timer_delete', 'comm_timer_callback']]
    funcs.append(function(outputs['services/outside_network.c'], 'serviced_timer_cb'))
    context = (notice + '/* PUBLIC PINNED SOURCE EXCERPT FOR PORTABLE TESTS ONLY.\n'
               ' * Generated from reviewed postimages; not a native build input. */\n' +
               timer + '\n' + internal + '\n' + '\n'.join(funcs)).encode()
    manifest['context_sha256'] = service.digest(context)
    return data, (json.dumps(manifest, indent=2) + '\n').encode(), context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    data, manifest, context = generate(args.source)
    if args.check:
        if (data != (FIXTURES / 'udp-initial-timer.patch').read_bytes() or
                manifest != (FIXTURES / 'udp-initial-timer.json').read_bytes() or
                context != (ROOT / 'tools/native/udp-initial-timer-context.h').read_bytes()):
            raise SystemExit('Cumulative patch/identity mismatch; no output admitted')
        print('Exact six-target cumulative initial-timer patch and reviewed identities agree; source read-only.')
    else:
        (FIXTURES / 'udp-initial-timer.patch').write_bytes(data)
        (FIXTURES / 'udp-initial-timer.json').write_bytes(manifest)
        (ROOT / 'tools/native/udp-initial-timer-context.h').write_bytes(context)


if __name__ == '__main__':
    main()
