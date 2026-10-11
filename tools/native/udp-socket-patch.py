#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Cumulative socket binding research patch; native sources remain read-only."""
import argparse
import difflib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'
spec = importlib.util.spec_from_file_location('response', ROOT / 'tools/native/udp-response-patch.py')
response = importlib.util.module_from_spec(spec)
spec.loader.exec_module(response)
initial = response.initial
DECLARATIONS = '''void nv_research_socket_begin(struct nv_udp_record *, const struct nv_udp_record *, int);
void nv_research_socket_use(const struct nv_udp_record *, const struct nv_udp_record *, int);
void nv_research_socket_end(struct nv_udp_record *, int);
'''


def candidate(name, original):
    text = response.candidate(name, original)
    replace = initial.service.replace_once
    if name == 'util/netevent.h':
        text = replace(text, '/* END NOMVIUM SERVICE TYPES */',
                       DECLARATIONS + '/* END NOMVIUM SERVICE TYPES */')
        text = replace(text, 'struct comm_point {\n',
                       'struct comm_point {\n\t/* Outgoing UDP binding; zeroed by original UDP calloc. */\n'
                       '\tstruct nv_udp_record nv_socket;\n')
    if name == 'util/netevent.c':
        text = replace(text, '/* END NOMVIUM SERVICE IMPLEMENTATION */',
                       (ROOT / 'tools/native/udp-socket-probe.c').read_text() +
                       '\n/* END NOMVIUM SERVICE IMPLEMENTATION */')
    if name == 'services/outside_network.c':
        old = initial.function(text, 'select_ifport')
        new = replace(old, '\t\t\tcomm_point_start_listening(pend->pc->cp, fd, -1);',
                      '\t\t\tcomm_point_start_listening(pend->pc->cp, fd, -1);\n'
                      '\t\t\tnv_research_socket_begin(&pend->pc->cp->nv_socket,\n'
                      '\t\t\t\t&pend->nv_pending, pend->pc->cp->fd);')
        new = replace(new, '\tpend->pc->num_outstanding++;',
                      '\tpend->pc->num_outstanding++;\n'
                      '\tnv_research_socket_use(&pend->pc->cp->nv_socket,\n'
                      '\t\t&pend->nv_pending, pend->pc->cp->fd);')
        text = replace(text, old, new)
        old = initial.function(text, 'portcomm_loweruse')
        new = replace(old, '\tcomm_point_close(pc->cp);',
                      '\tnv_research_socket_end(&pc->cp->nv_socket, pc->cp->fd);\n\tcomm_point_close(pc->cp);')
        text = replace(text, old, new)
        old = initial.function(text, 'outside_network_delete')
        new = replace(old, '\t\t\tcomm_point_delete(p->cp);',
                      '\t\t\tnv_research_socket_end(&p->cp->nv_socket, p->cp->fd);\n'
                      '\t\t\tcomm_point_delete(p->cp);')
        if new.count('\t\t\t\tcomm_point_delete(pc->cp);') != 2:
            raise ValueError('Pinned IPv4/IPv6 cleanup is not exact')
        new = new.replace('\t\t\t\tcomm_point_delete(pc->cp);',
                          '\t\t\t\tnv_research_socket_end(&pc->cp->nv_socket, pc->cp->fd);\n'
                          '\t\t\t\tcomm_point_delete(pc->cp);')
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
    context = response.notice(originals['services/outside_network.c'].decode())
    context += '/* PUBLIC PINNED POSTIMAGE EXCERPTS FOR PORTABLE TESTS ONLY.\n'
    context += ' * Trailing whitespace stripped; never native build inputs. */\n'
    for name in ['port_if', 'port_comm', 'pending']:
        context += response.structure(outputs['services/outside_network.h'], name) + '\n'
    for name in ['select_ifport', 'portcomm_loweruse', 'outside_network_delete']:
        context += initial.function(outputs['services/outside_network.c'], name) + '\n'
    context = ('\n'.join(line.rstrip(' \t') for line in context.splitlines()).rstrip('\n') + '\n').encode()
    manifest = {'scope': 'partial-socket-binding-v1', 'patch_sha256': initial.service.digest(data),
                'core_sha256': initial.service.digest((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()),
                'context_sha256': initial.service.digest(context), 'files': files}
    return data, (json.dumps(manifest, indent=2) + '\n').encode(), context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    data, manifest, context = generate(args.source)
    paths = [FIXTURES / 'udp-socket.patch', FIXTURES / 'udp-socket.json', ROOT / 'tools/native/udp-socket-context.h']
    if args.check:
        if any(path.read_bytes() != value for path, value in zip(paths, [data, manifest, context])):
            raise SystemExit('Cumulative socket patch/identity mismatch; no output admitted')
        print('Exact six-target socket patch, manifest and normalized postimage excerpts agree; sources read-only.')
    else:
        for path, value in zip(paths, [data, manifest, context]):
            path.write_bytes(value)


if __name__ == '__main__':
    main()
