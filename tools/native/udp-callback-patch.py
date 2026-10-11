#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Cumulative service callback research patch; native sources remain read-only."""
import argparse
import difflib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'
spec = importlib.util.spec_from_file_location('reply_patch', ROOT / 'tools/native/udp-reply-patch.py')
reply_patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reply_patch)
initial = reply_patch.initial
DECLARATIONS = 'struct nv_udp_ticket nv_research_serviced_udp_enter(uint64_t, uint32_t, const struct nv_udp_record *, int);\nvoid nv_research_service_action(struct nv_udp_ticket, unsigned int, int);\n'


def candidate(name, original):
    text = reply_patch.candidate(name, original)
    replace = initial.service.replace_once
    if name == 'util/netevent.h':
        text = replace(text, '/* END NOMVIUM SERVICE TYPES */',
                       DECLARATIONS + '/* END NOMVIUM SERVICE TYPES */')
    if name == 'util/netevent.c':
        old = initial.function(text, 'nv_research_delivery_enter')
        text = replace(text, old, (ROOT / 'tools/native/udp-delivery-probe.c').read_text().rstrip())
        text = replace(text, '/* END NOMVIUM SERVICE IMPLEMENTATION */',
                       (ROOT / 'tools/native/udp-callback-probe.c').read_text() +
                       '\n/* END NOMVIUM SERVICE IMPLEMENTATION */')
    if name == 'services/outside_network.c':
        old = initial.function(text, 'serviced_udp_callback')
        new = replace(old, '\tsq->pending = NULL; /* removed after callback */',
                      '\tstruct nv_udp_ticket nv_saved = nv_research_serviced_udp_enter(\n'
                      '\t\tsq->nv_service, sq->nv_case, sq->pending ?\n'
                      '\t\t&((struct pending*)sq->pending)->nv_pending : NULL, error);\n\n'
                      '\tsq->pending = NULL; /* removed after callback */')
        new = replace(new, '\t\t\tsq->status = serviced_query_UDP_EDNS_FRAG;',
                      '\t\t\tsq->status = serviced_query_UDP_EDNS_FRAG;\n'
                      '\t\t\tnv_research_service_action(nv_saved, 10, sq->status);')
        new = replace(new, '\t\tif(sq->retry < OUTBOUND_UDP_RETRY) {',
                      '\t\tif(sq->retry < OUTBOUND_UDP_RETRY) {\n'
                      '\t\t\tnv_research_service_action(nv_saved, 9, sq->status);')
        new = replace(new, '\t\tsq->retry = 0;',
                      '\t\tsq->retry = 0;\n'
                      '\t\tnv_research_service_action(nv_saved, 10, sq->status);')
        new = replace(new, '\t\tserviced_tcp_initiate(sq, c->buffer);',
                      '\t\tnv_research_service_action(nv_saved, 11, sq->status);\n'
                      '\t\tserviced_tcp_initiate(sq, c->buffer);')
        if new.count('return 0;') != 6:
            raise ValueError('Unexpected serviced callback return set')
        lines = new.splitlines(True)
        new = ''.join(line[:len(line)-len(line.lstrip())] + 'nv_research_delivery_leave(nv_saved, 0);\n' + line
                      if line.strip() == 'return 0;' else line for line in lines)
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
    context = reply_patch.send_patch.socket_patch.response.notice(originals['util/netevent.c'].decode())
    context += '/* PUBLIC PINNED POSTIMAGE EXCERPTS FOR PORTABLE TESTS ONLY.\n'
    context += ' * Trailing whitespace stripped; never native build inputs. */\n'
    context += reply_patch.send_patch.socket_patch.response.structure(outputs['util/netevent.h'], 'comm_timer') + '\n'
    context += reply_patch.send_patch.socket_patch.response.structure(originals['util/netevent.c'].decode(), 'internal_timer') + '\n'
    for name in ['comm_timer_create', 'comm_timer_disable', 'comm_timer_set', 'comm_timer_delete', 'comm_timer_callback']:
        context += initial.function(outputs['util/netevent.c'], name) + '\n'
    context += reply_patch.send_patch.socket_patch.response.notice(originals['services/outside_network.c'].decode())
    for name in ['port_if', 'port_comm', 'pending']:
        context += reply_patch.send_patch.socket_patch.response.structure(outputs['services/outside_network.h'], name) + '\n'
    context += reply_patch.send_patch.socket_patch.response.structure(outputs['services/outside_network.h'], 'service_callback') + '\n'
    enum = originals['services/outside_network.h'].decode().split('enum serviced_query_status {', 1)[1].split('}', 1)[0]
    context += 'enum serviced_query_status {' + enum + '};\n'
    for name in ['select_id', 'select_ifport', 'portcomm_loweruse', 'randomize_and_send_udp', 'pending_udp_query', 'pending_delete', 'outnet_send_wait_udp', 'pending_cmp', 'outnet_udp_cb', 'serviced_udp_callback', 'serviced_callbacks']:
        context += initial.function(outputs['services/outside_network.c'], name) + '\n'
    context = ('\n'.join(line.rstrip(' \t') for line in context.splitlines()).rstrip('\n') + '\n').encode()
    manifest = {'scope': 'partial-service-callback-v1', 'patch_sha256': initial.service.digest(data),
                'core_sha256': initial.service.digest((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()),
                'context_sha256': initial.service.digest(context), 'files': files}
    return data, (json.dumps(manifest, indent=2) + '\n').encode(), context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    data, manifest, context = generate(args.source)
    paths = [FIXTURES / 'udp-callback.patch', FIXTURES / 'udp-callback.json', ROOT / 'tools/native/udp-callback-context.h']
    if args.check:
        if any(path.read_bytes() != value for path, value in zip(paths, [data, manifest, context])):
            raise SystemExit('Cumulative callback patch/identity mismatch; no output admitted')
        print('Exact six-target callback patch, manifest and normalized postimage excerpts agree; sources read-only.')
    else:
        for path, value in zip(paths, [data, manifest, context]):
            path.write_bytes(value)


if __name__ == '__main__':
    main()
