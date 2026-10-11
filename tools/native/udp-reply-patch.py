#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Cumulative reply lookup research patch; native sources remain read-only."""
import argparse
import difflib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'
spec = importlib.util.spec_from_file_location('send_patch', ROOT / 'tools/native/udp-send-patch.py')
send_patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(send_patch)
initial = send_patch.initial
DECLARATIONS = 'struct nv_udp_record nv_research_receive_begin(const struct nv_udp_record *, int);\nvoid nv_research_reply_lookup(struct nv_udp_record, const struct nv_udp_record *, unsigned int, unsigned int, size_t, int);\n'


def candidate(name, original):
    text = send_patch.candidate(name, original)
    replace = initial.service.replace_once
    if name == 'util/netevent.h':
        text = replace(text, '/* END NOMVIUM SERVICE TYPES */',
                       DECLARATIONS + '/* END NOMVIUM SERVICE TYPES */')
    if name == 'util/netevent.c':
        text = replace(text, '/* END NOMVIUM SERVICE IMPLEMENTATION */',
                       (ROOT / 'tools/native/udp-reply-probe.c').read_text() +
                       '\n/* END NOMVIUM SERVICE IMPLEMENTATION */')
    if name == 'services/outside_network.c':
        old = initial.function(text, 'outnet_udp_cb')
        new = replace(old, '\tstruct pending* p;',
                      '\tstruct pending* p;\n\tstruct nv_udp_record nv_receive =\n'
                      '\t\tnv_research_receive_begin(&c->nv_socket, c->fd);')
        new = replace(new, '\tif(error != NETEVENT_NOERROR) {',
                      '\tif(error != NETEVENT_NOERROR) {\n'
                      '\t\tnv_research_reply_lookup(nv_receive, NULL, 2, 0, 0, error);')
        new = replace(new, '\tif(sldns_buffer_limit(c->buffer) < LDNS_HEADER_SIZE) {',
                      '\tif(sldns_buffer_limit(c->buffer) < LDNS_HEADER_SIZE) {\n'
                      '\t\tnv_research_reply_lookup(nv_receive, NULL, 3, 0,\n'
                      '\t\t\tsldns_buffer_limit(c->buffer), 0);')
        new = replace(new, '\tif(!p) {',
                      '\tif(!p) {\n\t\tnv_research_reply_lookup(nv_receive, NULL, 4, key.id,\n'
                      '\t\t\tsldns_buffer_limit(c->buffer), 0);')
        new = replace(new, '\tif(p->pc->cp != c) {',
                      '\tif(p->pc->cp != c) {\n'
                      '\t\tnv_research_reply_lookup(nv_receive, &p->nv_pending, 5, key.id,\n'
                      '\t\t\tsldns_buffer_limit(c->buffer), 0);')
        new = replace(new, '\tcomm_timer_disable(p->timer);',
                      '\tnv_research_reply_lookup(nv_receive, &p->nv_pending, 6, key.id,\n'
                      '\t\tsldns_buffer_limit(c->buffer), 0);\n\tcomm_timer_disable(p->timer);')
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
    context = send_patch.socket_patch.response.notice(originals['util/netevent.c'].decode())
    context += '/* PUBLIC PINNED POSTIMAGE EXCERPTS FOR PORTABLE TESTS ONLY.\n'
    context += ' * Trailing whitespace stripped; never native build inputs. */\n'
    context += send_patch.socket_patch.response.structure(outputs['util/netevent.h'], 'comm_timer') + '\n'
    context += send_patch.socket_patch.response.structure(originals['util/netevent.c'].decode(), 'internal_timer') + '\n'
    for name in ['comm_timer_create', 'comm_timer_disable', 'comm_timer_set', 'comm_timer_delete', 'comm_timer_callback']:
        context += initial.function(outputs['util/netevent.c'], name) + '\n'
    context += send_patch.socket_patch.response.notice(originals['services/outside_network.c'].decode())
    for name in ['port_if', 'port_comm', 'pending']:
        context += send_patch.socket_patch.response.structure(outputs['services/outside_network.h'], name) + '\n'
    for name in ['select_id', 'select_ifport', 'portcomm_loweruse', 'randomize_and_send_udp', 'pending_udp_query', 'pending_delete', 'outnet_send_wait_udp', 'pending_cmp', 'outnet_udp_cb']:
        context += initial.function(outputs['services/outside_network.c'], name) + '\n'
    context = ('\n'.join(line.rstrip(' \t') for line in context.splitlines()).rstrip('\n') + '\n').encode()
    manifest = {'scope': 'partial-reply-lookup-v1', 'patch_sha256': initial.service.digest(data),
                'core_sha256': initial.service.digest((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()),
                'context_sha256': initial.service.digest(context), 'files': files}
    return data, (json.dumps(manifest, indent=2) + '\n').encode(), context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    data, manifest, context = generate(args.source)
    paths = [FIXTURES / 'udp-reply.patch', FIXTURES / 'udp-reply.json', ROOT / 'tools/native/udp-reply-context.h']
    if args.check:
        if any(path.read_bytes() != value for path, value in zip(paths, [data, manifest, context])):
            raise SystemExit('Cumulative reply patch/identity mismatch; no output admitted')
        print('Exact six-target reply patch, manifest and normalized postimage excerpts agree; sources read-only.')
    else:
        for path, value in zip(paths, [data, manifest, context]):
            path.write_bytes(value)


if __name__ == '__main__':
    main()
