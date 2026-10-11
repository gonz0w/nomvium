#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Cumulative send boundary research patch; native sources remain read-only."""
import argparse
import difflib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'
spec = importlib.util.spec_from_file_location('socket_patch', ROOT / 'tools/native/udp-socket-patch.py')
socket_patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(socket_patch)
initial = socket_patch.initial
DECLARATIONS = 'struct nv_udp_record nv_research_send_enter(const struct nv_udp_record *, const struct nv_udp_record *, int, unsigned int, const unsigned char *, size_t);\nvoid nv_research_send_return(struct nv_udp_record, int);\n'


def candidate(name, original):
    text = socket_patch.candidate(name, original)
    replace = initial.service.replace_once
    if name == 'util/netevent.h':
        text = replace(text, '/* END NOMVIUM SERVICE TYPES */',
                       DECLARATIONS + '/* END NOMVIUM SERVICE TYPES */')
    if name == 'util/netevent.c':
        text = replace(text, '/* END NOMVIUM SERVICE IMPLEMENTATION */',
                       (ROOT / 'tools/native/udp-send-probe.c').read_text() +
                       '\n/* END NOMVIUM SERVICE IMPLEMENTATION */')
    if name == 'services/outside_network.c':
        old = initial.function(text, 'randomize_and_send_udp')
        new = replace(old, '\tstruct timeval tv;',
                      '\tstruct timeval tv;\n\tstruct nv_udp_record nv_saved;\n\tint nv_result;')
        new = replace(new, '\tif(!comm_point_send_udp_msg(pend->pc->cp, packet,',
                      '\tnv_saved = nv_research_send_enter(&pend->nv_pending,\n'
                      '\t\t&pend->pc->cp->nv_socket, pend->pc->cp->fd, pend->id,\n'
                      '\t\tsldns_buffer_begin(packet), sldns_buffer_remaining(packet));\n'
                      '\tnv_result = comm_point_send_udp_msg(pend->pc->cp, packet,')
        new = replace(new, '\t\t(struct sockaddr*)&pend->addr, pend->addrlen, outnet->udp_connect)) {',
                      '\t\t(struct sockaddr*)&pend->addr, pend->addrlen, outnet->udp_connect);\n'
                      '\tnv_research_send_return(nv_saved, nv_result);\n\tif(!nv_result) {')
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
    context = socket_patch.response.notice(originals['util/netevent.c'].decode())
    context += '/* PUBLIC PINNED POSTIMAGE EXCERPTS FOR PORTABLE TESTS ONLY.\n'
    context += ' * Trailing whitespace stripped; never native build inputs. */\n'
    context += socket_patch.response.structure(outputs['util/netevent.h'], 'comm_timer') + '\n'
    context += socket_patch.response.structure(originals['util/netevent.c'].decode(), 'internal_timer') + '\n'
    for name in ['comm_timer_create', 'comm_timer_disable', 'comm_timer_set', 'comm_timer_delete', 'comm_timer_callback']:
        context += initial.function(outputs['util/netevent.c'], name) + '\n'
    context += socket_patch.response.notice(originals['services/outside_network.c'].decode())
    for name in ['port_if', 'port_comm', 'pending']:
        context += socket_patch.response.structure(outputs['services/outside_network.h'], name) + '\n'
    for name in ['select_id', 'select_ifport', 'portcomm_loweruse', 'randomize_and_send_udp', 'pending_udp_query', 'pending_delete', 'outnet_send_wait_udp']:
        context += initial.function(outputs['services/outside_network.c'], name) + '\n'
    context = ('\n'.join(line.rstrip(' \t') for line in context.splitlines()).rstrip('\n') + '\n').encode()
    manifest = {'scope': 'partial-send-boundary-v1', 'patch_sha256': initial.service.digest(data),
                'core_sha256': initial.service.digest((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()),
                'context_sha256': initial.service.digest(context), 'files': files}
    return data, (json.dumps(manifest, indent=2) + '\n').encode(), context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    data, manifest, context = generate(args.source)
    paths = [FIXTURES / 'udp-send.patch', FIXTURES / 'udp-send.json', ROOT / 'tools/native/udp-send-context.h']
    if args.check:
        if any(path.read_bytes() != value for path, value in zip(paths, [data, manifest, context])):
            raise SystemExit('Cumulative send patch/identity mismatch; no output admitted')
        print('Exact six-target send patch, manifest and normalized postimage excerpts agree; sources read-only.')
    else:
        for path, value in zip(paths, [data, manifest, context]):
            path.write_bytes(value)


if __name__ == '__main__':
    main()
