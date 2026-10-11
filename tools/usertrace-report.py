# SPDX-License-Identifier: BSD-3-Clause
"""Standalone OpenBSD markers: successful syscall pairing, never resolver evidence."""
import base64
import hashlib
import importlib.util
import re
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('continuity', Path(__file__).with_name('continuity-report.py'))
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)
BLOCKS = ('profile.tsv', 'compiler.log', 'compiler-version.log', 'probe.log',
          'owner-before.log', 'owner-after.log', 'watch.log', 'guard.log',
          'decode.log', 'kdump.log', 'native.ktrace.b64')
CASES = ('usertrace-collected', 'usertrace-cleanup')
HEADER = re.compile(r'^\s*([1-9][0-9]*)/([1-9][0-9]*)\s+utrace-probe\s+([0-9]+)\.([0-9]{6})\s+(CALL|RET|GIO|USER)\s+(.*)$')
MARKER = re.compile(r'v1\|([1-5])\|(before|enter|checkpoint|leave|after)\|([0-9]+)\.([0-9]{9})')


def tsv(lines):
    result = {}
    for line in lines:
        fields = line.split('\t')
        if len(fields) != 2 or fields[0] in result:
            raise ValueError('invalid usertrace profile')
        result[fields[0]] = fields[1]
    return result


def decode(lines, pid, *, label='dns_lab'):
    if type(pid) is not int or pid < 1 or not lines or len('\n'.join(lines).encode()) >= 16777216:
        raise ValueError('invalid trace identity/size')
    records = []
    current = None
    for line in lines:
        if len(line) > 4096:
            raise ValueError('oversized trace line')
        m = HEADER.fullmatch(line)
        if m:
            if int(m[1]) != pid:
                raise ValueError('trace includes another PID')
            current = {'tid': int(m[2]), 'time_us': int(m[3])*1000000+int(m[4]),
                       'kind': m[5], 'body': m[6], 'payload': bytearray()}
            records.append(current)
            if len(records) > 1000:
                raise ValueError('trace record bound')
        elif current and current['kind'] in ('GIO', 'USER') and re.fullmatch(r'\t[0-9a-f]{2}(?: [0-9a-f]{2})*', line):
            current['payload'].extend(bytes.fromhex(line.strip()))
            if len(current['payload']) > 128:
                raise ValueError('trace payload bound')
        else:
            raise ValueError('invalid native trace record')
    if len({r['tid'] for r in records}) != 1:
        raise ValueError('standalone fixture has multiple threads')
    pending = None
    calls, markers, io = [], [], []
    previous = records[0]['time_us']
    initial = 0
    for index, r in enumerate(records):
        if r['time_us'] < previous:
            raise ValueError('trace clock went backwards')
        previous = r['time_us']
        kind, body = r['kind'], r['body']
        if kind == 'CALL':
            m = re.fullmatch(r'([a-zA-Z_][a-zA-Z_0-9]*)\(([^\n]*)\)', body)
            if not m or pending:
                raise ValueError('invalid/nested syscall')
            pending = {'name': m[1], 'args': m[2], 'started_us': r['time_us'], 'user': [], 'io': []}
        elif kind == 'RET':
            m = re.fullmatch(r'([a-zA-Z_][a-zA-Z_0-9]*) (-?[0-9]+(?: errno [0-9]+)?|RESTART|JUSTRETURN)', body)
            if not m:
                raise ValueError('invalid syscall return')
            if not pending:
                if index != 0 or m[1] != 'poll' or m[2] != '1':
                    raise ValueError('orphan syscall return')
                initial = 1
                continue
            if pending['name'] != m[1]:
                raise ValueError('mismatched syscall return')
            pending.update(result=m[2], finished_us=r['time_us'])
            if pending['name'] == 'utrace':
                args = pending['args'].split(',')
                if (m[2] != '0' or len(pending['user']) != 1 or len(args) != 3
                        or not args[2].strip().isdigit() or int(args[2]) != len(pending['user'][0]['payload'])):
                    raise ValueError('unsuccessful/incomplete marker syscall')
                markers.extend(pending['user'])
            elif pending['user']:
                raise ValueError('marker in another syscall')
            if pending['io']:
                if not m[2].isdigit() or sum(i['bytes'] for i in pending['io']) != int(m[2]):
                    raise ValueError('unsuccessful/incomplete handshake I/O')
                io.extend(pending['io'])
            calls.append(pending)
            pending = None
        elif kind == 'USER':
            m = re.fullmatch(re.escape(label)+r': ([1-9][0-9]*) bytes', body)
            if not m or not pending or pending['name'] != 'utrace' or int(m[1]) != len(r['payload']):
                raise ValueError('mislabeled/truncated/orphan marker')
            pending['user'].append(r)
        else:
            m = re.fullmatch(r'fd ([01]) (read|wrote) ([1-9][0-9]*) bytes', body)
            if not m or int(m[3]) != len(r['payload']) or not pending:
                raise ValueError('truncated/orphan handshake I/O')
            fd, direction = int(m[1]), m[2]
            if (pending['name'], fd, direction) not in (('read', 0, 'read'), ('write', 1, 'wrote')) or pending['args'].split(',')[0].strip() != str(fd):
                raise ValueError('I/O does not match syscall/descriptor')
            pending['io'].append({'fd': fd, 'bytes': int(m[3]), 'payload': bytes(r['payload'])})
    if pending and (pending['name'] != 'poll' or pending['user'] or pending['io']):
        raise ValueError('incomplete marker or I/O syscall')
    return {'records': len(records), 'calls': calls, 'markers': markers, 'io': io,
            'tid': records[0]['tid'], 'initial_poll_returns': initial,
            'terminal_poll_calls': int(pending is not None),
            'first_record_us': records[0]['time_us'], 'last_record_us': records[-1]['time_us']}


def analyze(text, *, expected_source):
    if len(text.encode()) > 40*1024*1024:
        raise ValueError('oversized usertrace transport')
    raw = C.blocks(text, BLOCKS)
    p = tsv(raw['profile.tsv'])
    hashes = ('source-sha256', 'executable-sha256', 'cc-sha256', 'ktrace-sha256',
              'kdump-sha256', 'raw-sha256', 'post-clear-sha256', 'text-sha256')
    fixed = {'points': 'cui', 'max-polls': '100', 'max-raw-bytes': '8388608',
             'max-text-bytes': '16777216', 'ktrace-before': '0', 'ktrace-after': '0'}
    if (set(p) != set(hashes) | set(fixed) | {'pid', 'parent', 'lab', 'raw-bytes', 'post-clear-bytes', 'reaped'}
            or any(not re.fullmatch('[0-9a-f]{64}', p[k]) for k in hashes)
            or any(p[k] != value for k, value in fixed.items())
            or any(not re.fullmatch('[1-9][0-9]*', p[k]) for k in ('pid', 'parent', 'reaped', 'raw-bytes', 'post-clear-bytes'))
            or p['pid'] != p['reaped'] or p['pid'] == p['parent']
            or p['raw-bytes'] != p['post-clear-bytes'] or p['raw-sha256'] != p['post-clear-sha256']
            or p['source-sha256'] != expected_source or not re.fullmatch(r'/var/dns-lab-usertrace\.[a-zA-Z0-9]{8}', p['lab'])):
        raise ValueError('invalid provenance/clear/reap/profile')
    binary = base64.b64decode(''.join(raw['native.ktrace.b64']), validate=True)
    decoded = '\n'.join(raw['kdump.log'])+'\n'
    if (not 0 < len(binary) < 8388608 or len(binary) != int(p['raw-bytes'])
            or hashlib.sha256(binary).hexdigest() != p['raw-sha256']
            or hashlib.sha256(decoded.encode()).hexdigest() != p['text-sha256']
            or any(raw[k] for k in ('compiler.log', 'watch.log', 'guard.log', 'decode.log'))
            or not raw['compiler-version.log']):
        raise ValueError('invalid trace integrity/compiler/decoder/guard')
    expected_owner = [p['pid'], p['parent'], '_unbound', p['lab']+'/utrace-probe', p['lab']]
    for key in ('owner-before.log', 'owner-after.log'):
        if len(raw[key]) != 1 or raw[key][0].split() != expected_owner:
            raise ValueError('invalid standalone ownership')
    output = raw['probe.log']
    if len(output) != 7 or output[5] != 'BATCHDONE':
        raise ValueError('missing/extra fixture output')
    ready = output[1].split('\t')
    if (len(ready) != 6 or ready[:2] != ['READY', p['pid']] or ready[4:] != ['stdio', 'chroot']
            or any(not re.fullmatch('[1-9][0-9]*', value) for value in ready[2:4])):
        raise ValueError('invalid confinement receipt')
    payloads = []
    previous = -1
    for seq, (line, stage) in enumerate(zip([output[i] for i in (0, 2, 3, 4, 6)], ('before', 'enter', 'checkpoint', 'leave', 'after')), 1):
        fields = line.split('\t')
        if len(fields) != 4 or fields[0] != 'EMIT' or fields[2:] != ['0', '0']:
            raise ValueError('unsuccessful fixture emission')
        m = MARKER.fullmatch(fields[1])
        if not m or int(m[1]) != seq or m[2] != stage or not 0 < len(fields[1].encode()) < 128:
            raise ValueError('invalid marker sequence/payload')
        nanos = int(m[3])*1000000000+int(m[4])
        if nanos <= previous:
            raise ValueError('marker monotonic clock went backwards')
        previous = nanos
        payloads.append(fields[1].encode())
    trace = decode(raw['kdump.log'], int(p['pid']))
    if [bytes(r['payload']) for r in trace['markers']] != payloads[1:4]:
        raise ValueError('missing/duplicated/reordered/pre-attachment/post-clear marker')
    pledges = [c for c in trace['calls'] if c['name'] == 'pledge']
    if len(pledges) != 1 or pledges[0]['result'] != '0' or pledges[0]['finished_us'] > trace['markers'][0]['time_us']:
        raise ValueError('missing successful pledge reassertion')
    stdin = b''.join(i['payload'] for i in trace['io'] if i['fd'] == 0)
    stdout = b''.join(i['payload'] for i in trace['io'] if i['fd'] == 1)
    expected_stdout = ('\n'.join(output[2:6])+'\n').encode()
    if stdin != b'a' or stdout != expected_stdout:
        raise ValueError('missing/incorrect completed handshake I/O')
    return {'capability_passed': True, 'profile': p, 'confinement_uid': int(ready[2]),
            'confinement_gid': int(ready[3]), 'trace_thread': trace['tid'],
            'trace_records': trace['records'], 'completed_syscalls': len(trace['calls']),
            'initial_poll_returns': trace['initial_poll_returns'], 'terminal_poll_calls': trace['terminal_poll_calls'],
            'first_record_us': trace['first_record_us'], 'last_record_us': trace['last_record_us'],
            'markers': [dict(sequence=i+2, payload=bytes(r['payload']).decode(), time_us=r['time_us']) for i, r in enumerate(trace['markers'])],
            'scope': 'Standalone confined C fixture only. No Unbound instrumentation/build equivalence, timeout cause, load/soak or M1/personal-use acceptance.'}
