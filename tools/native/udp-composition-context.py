#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Bound portable composition excerpts to the unchanged callback artifact."""
import argparse
import importlib.util
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('callback', ROOT / 'tools/native/udp-callback-patch.py')
callback = importlib.util.module_from_spec(spec)
spec.loader.exec_module(callback)


def generate(source):
    patch, manifest, context = callback.generate(source)
    fixture = ROOT / 'tools/research-patch/fixtures'
    if patch != (fixture / 'udp-callback.patch').read_bytes() or manifest != (fixture / 'udp-callback.json').read_bytes():
        raise ValueError('Unchanged callback artifact disagreement')
    text = context.decode()
    outside = callback.candidate('services/outside_network.c', (source / 'services/outside_network.c').read_text())
    for name in ['serviced_timer_cb', 'pending_udp_timer_cb', 'pending_udp_timer_delay_cb', 'serviced_node_del']:
        text += callback.initial.function(outside, name) + '\n'
    worker_original = (source / 'daemon/worker.c').read_text()
    worker = callback.candidate('daemon/worker.c', worker_original)
    text += callback.reply_patch.send_patch.socket_patch.response.notice(worker_original)
    text += callback.initial.function(worker, 'worker_handle_service_reply') + '\n'
    data = ('\n'.join(line.rstrip(' \t') for line in text.splitlines()).rstrip('\n') + '\n').encode()
    m = json.loads(manifest)
    result = {'scope': 'portable-probe-composition-v1', 'patch_sha256': m['patch_sha256'],
              'context_sha256': callback.initial.service.digest(data), 'core_sha256': m['core_sha256'], 'files': m['files']}
    return data, (json.dumps(result, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    data, manifest = generate(args.source)
    paths = [ROOT / 'tools/native/udp-composition-context.h', ROOT / 'tools/research-patch/fixtures/udp-composition.json']
    if args.check:
        if any(path.read_bytes() != value for path, value in zip(paths, [data, manifest])):
            raise SystemExit('Composition excerpt/manifest disagreement')
        print('Composition context agrees with unchanged cumulative callback patch and six pinned postimages; sources read-only.')
    else:
        for path, value in zip(paths, [data, manifest]):
            path.write_bytes(value)


if __name__ == '__main__':
    main()
