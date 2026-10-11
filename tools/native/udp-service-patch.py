#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Development-only exact patch generation/check; never writes native sources."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / 'tools/research-patch/fixtures'
PREIMAGES = {
    'services/outside_network.c': '2beea5f6b6d951d27db4a3e39e77e37923677ee89be3ffd0f3e62fa5cb3e86b2',
    'services/outside_network.h': '998398413aac7ba7c73d004b911243ce431da479d7f069e5810f327ee9ace0a0',
    'util/netevent.c': '5740792d1f019b678584641228e8c2b37e6ba4b7611d4ba6aa0436941ec3f486',
    'util/netevent.h': 'bfa8d9f19c6959bb2dcebbf2be6dfa0d16b5c023131d1ee0a2df07ac9c277875',
    'daemon/worker.c': 'dfae24317133d5c4544cf24842fd634135596ddfbcb9d32eabf2939235ca3a30',
    'daemon/unbound.c': '25024f8fdd8d01dc2337542cb233621fca14fc429df99069f9be44abc71ef65e',
}
DECLARATIONS = '''int nv_research_start(const char *);
void nv_research_service_begin(const unsigned char *, size_t, uint64_t *, uint32_t *);
void nv_research_service_end(uint64_t *, uint32_t *);
struct nv_udp_ticket nv_research_delivery_enter(uint64_t, uint32_t, int);
void nv_research_delivery_leave(struct nv_udp_ticket, int);
void nv_research_worker_outcome(int, unsigned int);
int nv_research_summary_write(void);
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError('Pinned placement is not unique: ' + repr(old[:80]))
    return text.replace(old, new, 1)


def fragments():
    core = (ROOT / 'tools/native/udp-probe-emitter.h').read_text()
    start = core.index('struct nv_udp_record {')
    end = core.index('/* One process/thread only.')
    types = core[start:end]
    core = core[:start] + core[end:]
    # These two future-placement helpers are retained byte-for-byte otherwise.
    for result, name in [('uint64_t', 'nv_udp_arm'), ('uint32_t', 'nv_udp_attempt')]:
        core = replace_once(core, f'static {result}\n{name}(',
                            f'static {result} __attribute__((unused))\n{name}(')
    wrappers = (ROOT / 'tools/native/udp-service-probe.c').read_text()
    return (types + DECLARATIONS, core + '\n' + wrappers)


def candidate(name, text):
    types, implementation = fragments()
    if name == 'util/netevent.h':
        return replace_once(text, '#define NET_EVENT_H\n',
                            '#define NET_EVENT_H\n\n/* BEGIN NOMVIUM SERVICE TYPES */\n'
                            '#include <stdint.h>\n#include <stddef.h>\n' + types +
                            '/* END NOMVIUM SERVICE TYPES */\n')
    if name == 'util/netevent.c':
        return replace_once(text, '/* -------- Start of local definitions -------- */',
                            '/* BEGIN NOMVIUM SERVICE IMPLEMENTATION */\n' + implementation +
                            '/* END NOMVIUM SERVICE IMPLEMENTATION */\n\n'
                            '/* -------- Start of local definitions -------- */')
    if name == 'services/outside_network.h':
        return replace_once(text, 'struct serviced_query {\n\t/** The rbtree node, key is this record */\n\trbnode_type node;\n',
                            'struct serviced_query {\n\t/** The rbtree node, key is this record */\n\trbnode_type node;\n'
                            '\t/* Private research metadata; zero before any failure path. */\n'
                            '\tuint64_t nv_service;\n\tuint32_t nv_case;\n')
    if name == 'services/outside_network.c':
        text = replace_once(text, '\tsq->node.key = sq;',
                            '\tsq->nv_service = 0;\n\tsq->nv_case = 0;\n\tsq->node.key = sq;')
        text = replace_once(text, '\tmemset(&t, 0, sizeof(t));\n\tcomm_timer_set(sq->timer, &t);',
                            '\tnv_research_service_begin(sq->qbuf, sq->qbuflen,\n'
                            '\t\t&sq->nv_service, &sq->nv_case);\n'
                            '\tmemset(&t, 0, sizeof(t));\n\tcomm_timer_set(sq->timer, &t);')
        text = replace_once(text, '\tif(sq->timer)\n\t\tcomm_timer_delete(sq->timer);\n\tfree(sq);',
                            '\tif(sq->timer)\n\t\tcomm_timer_delete(sq->timer);\n'
                            '\tnv_research_service_end(&sq->nv_service, &sq->nv_case);\n\tfree(sq);')
        return replace_once(text, '\t\t(void)(*p->cb)(c, p->cb_arg, error, rep);',
                            '\t\t{\n\t\t\tstruct nv_udp_ticket nv_saved = nv_research_delivery_enter(\n'
                            '\t\t\t\tsq->nv_service, sq->nv_case, error);\n'
                            '\t\t\tint nv_result = (*p->cb)(c, p->cb_arg, error, rep);\n'
                            '\t\t\tnv_research_delivery_leave(nv_saved, nv_result);\n\t\t}')
    if name == 'daemon/worker.c':
        text = replace_once(text, '\t\tmesh_report_reply(worker->env.mesh, e, reply_info, error);',
                            '\t\tnv_research_worker_outcome(error, 8);\n'
                            '\t\tmesh_report_reply(worker->env.mesh, e, reply_info, error);')
        text = replace_once(text, '\t\tmesh_report_reply(worker->env.mesh, e, reply_info,\n\t\t\tNETEVENT_TIMEOUT);',
                            '\t\tnv_research_worker_outcome(NETEVENT_TIMEOUT, 7);\n'
                            '\t\tmesh_report_reply(worker->env.mesh, e, reply_info,\n\t\t\tNETEVENT_TIMEOUT);')
        return replace_once(text, '\tmesh_report_reply(worker->env.mesh, e, reply_info, NETEVENT_NOERROR);',
                            '\tnv_research_worker_outcome(NETEVENT_NOERROR, 0);\n'
                            '\tmesh_report_reply(worker->env.mesh, e, reply_info, NETEVENT_NOERROR);')
    if name == 'daemon/unbound.c':
        text = replace_once(text, '#include "util/ub_event.h"\n',
                            '#include "util/ub_event.h"\n#include "util/netevent.h"\n')
        return replace_once(text, '\trun_daemon(cfgfile, cmdline_verbose, debug_mode, need_pidfile);',
                            '\tif(nv_research_start(getenv("NOMVIUM_UDP_PROBE")) != 0)\n'
                            '\t\tfatal_exit("invalid NOMVIUM_UDP_PROBE: expected off or on");\n'
                            '\trun_daemon(cfgfile, cmdline_verbose, debug_mode, need_pidfile);\n'
                            '\t(void)nv_research_summary_write();')
    raise ValueError('Outside reviewed targets')


def generate(source):
    patch, files = [], {}
    for name, expected in PREIMAGES.items():
        before = (source / name).read_bytes()
        if digest(before) != expected:
            raise ValueError('Source preimage mismatch: ' + name)
        after = candidate(name, before.decode('utf-8')).encode('utf-8')
        patch.extend(difflib.unified_diff(before.decode().splitlines(True),
                                        after.decode().splitlines(True),
                                        fromfile='a/' + name, tofile='b/' + name, n=6))
        files[name] = {'before': expected, 'after': digest(after)}
    data = ''.join(patch).encode('utf-8')
    manifest = {'scope': 'partial-service-foundation-v1', 'patch_sha256': digest(data),
                'core_sha256': digest((ROOT / 'tools/native/udp-probe-emitter.h').read_bytes()),
                'files': files}
    return data, (json.dumps(manifest, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='read-only six hash-pinned source preimages')
    parser.add_argument('--check', action='store_true', help='compare to reviewed Git artifacts; write nothing')
    args = parser.parse_args()
    data, manifest = generate(args.source)
    if args.check:
        if data != (FIXTURES / 'udp-service.patch').read_bytes() or manifest != (FIXTURES / 'udp-service.json').read_bytes():
            raise SystemExit('Patch/identity disagreement; no output admitted')
        print('Exact six-target partial patch, core and reviewed pre/post identities agree; sources unchanged.')
    else:
        FIXTURES.mkdir(exist_ok=True)
        (FIXTURES / 'udp-service.patch').write_bytes(data)
        (FIXTURES / 'udp-service.json').write_bytes(manifest)


if __name__ == '__main__':
    main()
