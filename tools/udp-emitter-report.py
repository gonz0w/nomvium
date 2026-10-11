# SPDX-License-Identifier: BSD-3-Clause
"""Source-bound standalone default hooks; never native Unbound probe evidence."""
import base64
import hashlib
import importlib.util
import re
import struct
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('usertrace', Path(__file__).with_name('usertrace-report.py'))
U = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(U)
ARMS = ('absent-untraced', 'off-traced', 'on-traced', 'on-untraced', 'off-untraced')
FILES = ('profile.tsv', 'probe.log', 'owner-before.log', 'owner-after.log',
         'watch.log', 'guard.log', 'decode.log', 'kdump.log', 'native.ktrace.b64')
BLOCKS = ('compiler.log', 'compiler-version.log', 'common.tsv') + tuple(
    arm+'.'+file for arm in ARMS for file in FILES)
CASES = tuple('emitter-'+arm for arm in ARMS) + ('emitter-identities', 'emitter-cleanup')
TOOLS = ('/usr/bin/cc', '/usr/bin/ktrace', '/usr/bin/kdump')
BINARIES = ('unbound', 'unbound-checkconf', 'unbound-control')


def expected_record(index, monotonic):
    """Independent field packing, including saved return after object retirement."""
    event, reason, callback, result = ((1, 0, 0, 0), (18, 17, 2, 0),
                                       (2, 0, 2, 0), (19, 17, 2, -2))[index]
    b = bytearray(128)
    b[:8] = b'NVUP'+bytes((1, event, 0, reason))
    for offset, value in ((8, index+1), (16, monotonic), (24, 1), (56, callback)):
        struct.pack_into('<Q', b, offset, value)
    struct.pack_into('<i', b, 88, -1)
    struct.pack_into('<i', b, 96, result)
    struct.pack_into('<I', b, 108, 1)
    return bytes(b)


def analyze(text, *, source, header, stock):
    if len(text.encode()) >= 64*1024*1024 or set(stock) != set(BINARIES):
        raise ValueError('native emitter transport/stock inputs')
    raw = U.C.blocks(text, BLOCKS)
    common = U.tsv(raw['common.tsv'])
    members = ('probe.c', 'udp-probe-emitter.h', 'utrace-probe')+TOOLS+tuple(
        '/usr/sbin/'+name for name in BINARIES)
    if (set(common) != {stage+':'+member for stage in ('before', 'after') for member in members}
            or any(not re.fullmatch('[0-9a-f]{64}', value) for value in common.values())
            or any(common['before:'+member] != common['after:'+member] for member in members)
            or common['before:probe.c'] != source or common['before:udp-probe-emitter.h'] != header
            or any(common['before:/usr/sbin/'+name] != stock[name] for name in BINARIES)
            or raw['compiler.log'] or not raw['compiler-version.log']):
        raise ValueError('native emitter compiler/source/header/executable/tool/stock drift')
    results = {}
    all_pids = set()
    owners = set()
    abi = set()
    for arm in ARMS:
        b = {file: raw[arm+'.'+file] for file in FILES}
        p = U.tsv(b['profile.tsv'])
        mode, tracing = arm.split('-')
        traced = tracing == 'traced'
        keys = {'parent', 'lab', 'mode', 'traced', 'executable-sha256', 'pid',
                'ktrace-before', 'ktrace-after', 'raw-bytes', 'raw-sha256', 'reaped',
                'post-clear-bytes', 'post-clear-sha256', 'text-sha256'}
        if (set(p) != keys or p['mode'] != mode or p['traced'] != ('yes' if traced else 'no')
                or p['executable-sha256'] != common['before:utrace-probe']
                or p['ktrace-before'] != '0' or p['ktrace-after'] != '0'
                or not re.fullmatch(r'/var/dns-lab-emitter\.[a-zA-Z0-9]{8}', p['lab'])
                or any(not re.fullmatch('[1-9][0-9]*', p[k]) for k in ('pid', 'parent', 'reaped'))
                or p['pid'] == p['parent'] or p['reaped'] != p['pid']
                or p['pid'] in all_pids or p['post-clear-bytes'] != p['raw-bytes']
                or p['post-clear-sha256'] != p['raw-sha256']
                or any(b[k] for k in ('watch.log', 'guard.log', 'decode.log'))):
            raise ValueError('native emitter arm mode/ownership/clear/reap/guard')
        all_pids.add(p['pid'])
        owners.add((p['parent'], p['lab']))
        expected_owner = [p['pid'], p['parent'], '_unbound', p['lab']+'/utrace-probe', p['lab']]
        for key in ('owner-before.log', 'owner-after.log'):
            if len(b[key]) != 1 or b[key][0].split() != expected_owner:
                raise ValueError('native emitter direct-child ownership')
        output = b['probe.log']
        if len(output) != 3 or output[2] != 'BATCHDONE':
            raise ValueError('native emitter missing/extra summary/output')
        ready = output[0].split('\t')
        if (len(ready) != 13 or ready[:2] != ['READY', p['pid']]
                or ready[8:11] != ['0', 'stdio', 'chroot']
                or any(not re.fullmatch('[1-9][0-9]*', value) for value in ready[2:8]+ready[11:])
                or len(set(ready[2:5])) != 1 or len(set(ready[5:8])) != 1
                or int(ready[11]) < 128 or int(ready[12]) < 7):
            raise ValueError('native emitter saved IDs/groups/confinement/ABI')
        abi.add(tuple(ready[2:8]+ready[11:]))
        expected_summary = 'SUMMARY\t'+('2\t4\t4' if mode == 'on' else '1\t0\t0')+'\t0'*6
        if output[1] != expected_summary:
            raise ValueError('native emitter counters/faults/live cleanup')
        markers = []
        if traced:
            binary = base64.b64decode(''.join(b['native.ktrace.b64']), validate=True)
            decoded = ('\n'.join(b['kdump.log'])+'\n').encode()
            if (not re.fullmatch('[1-9][0-9]*', p['raw-bytes'])
                    or not 0 < len(binary) < 8388608 or len(binary) != int(p['raw-bytes'])
                    or hashlib.sha256(binary).hexdigest() != p['raw-sha256']
                    or hashlib.sha256(decoded).hexdigest() != p['text-sha256']):
                raise ValueError('native emitter trace integrity/size')
            trace = U.decode(b['kdump.log'], int(p['pid']), label='nv_udp')
            markers = trace['markers']
            if len(markers) != (4 if mode == 'on' else 0):
                raise ValueError('native emitter missing/disabled USER records')
            last_monotonic = -1
            for index, record in enumerate(markers):
                payload = bytes(record['payload'])
                if len(payload) != 128:
                    raise ValueError('native emitter payload length')
                monotonic = struct.unpack_from('<Q', payload, 16)[0]
                if monotonic < last_monotonic or payload != expected_record(index, monotonic):
                    raise ValueError('native emitter payload/sequence/monotonic')
                last_monotonic = monotonic
            if sum(c['name'] == 'utrace' for c in trace['calls']) != len(markers):
                raise ValueError('native emitter utrace count disagreement')
            pledges = [c for c in trace['calls'] if c['name'] == 'pledge']
            if (len(pledges) != 1 or pledges[0]['result'] != '0'
                    or markers and pledges[0]['finished_us'] > markers[0]['time_us']):
                raise ValueError('native emitter missing successful pledge reassertion')
            if (b''.join(i['payload'] for i in trace['io'] if i['fd'] == 0) != b'a'
                    or b''.join(i['payload'] for i in trace['io'] if i['fd'] == 1)
                    != ('\n'.join(output[1:])+'\n').encode()):
                raise ValueError('native emitter incomplete summary/handshake I/O')
            results[arm] = {'pid': int(p['pid']), 'thread': trace['tid'], 'records': trace['records'],
                            'successful_recorded_emissions': len(markers)}
        else:
            if (b['native.ktrace.b64'] or b['kdump.log'] or p['raw-bytes'] != '0'
                    or p['raw-sha256'] != 'absent' or p['text-sha256'] != 'absent'):
                raise ValueError('native emitter untraced arm has artifacts')
            results[arm] = {'pid': int(p['pid']), 'successful_recorded_emissions': 0}
        results[arm]['summary'] = output[1]
    if len(owners) != 1 or len(abi) != 1:
        raise ValueError('native emitter controls use unmatched fixture/IDs/ABI')
    return {'default_hooks_passed': True, 'identities': common, 'arms': results,
            'abi_payload_limit': int(ready[11]), 'abi_label_limit': int(ready[12]),
            'scope': 'Standalone default-hook synthetic core only; no Unbound patch, resolver paths/build controls, complete PROBE, failure cause or M1 acceptance.'}
