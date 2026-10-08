# SPDX-License-Identifier: BSD-3-Clause
"""Held-query characterization retains failures; successful controls cannot waive them."""
import base64
import importlib.util
import json
import re
import struct
from datetime import datetime
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('continuity_report', Path(__file__).with_name('continuity-report.py'))
CONTINUITY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTINUITY)
MODES = ('baseline', 'reload', 'keep-cache', 'record-only')
STREAMS = ('tcp4', 'tcp6')
CASES = ('service-login-class', 'flight-held-trials', 'flight-cleanup')
BLOCKS = ('launch-limits', 'resolver.log', 'update-observations.log',
          'cache-observations.log', 'flights.jsonl', 'flight-events.tsv', 'flight-probe.log')
FIELDS = {'mode', 'stream', 'sequence', 'name', 'started', 'completed', 'released',
          'duration_us', 'request', 'upstream', 'wire', 'answer', 'error'}


def question(qname):
    return b''.join(bytes([len(part)])+part.encode('ascii') for part in qname.rstrip('.').split('.'))+b'\0\0\1\0\1'


def time_value(value):
    if not isinstance(value, str) or not value.endswith('Z'):
        raise ValueError('invalid held-query time')
    return datetime.fromisoformat(value)


def upstream_question(wire):
    if not 12 <= len(wire) <= 4096 or struct.unpack('!H', wire[2:4])[0] & 0xf800 or wire[4:6] != b'\0\1':
        raise ValueError('invalid held upstream request')
    offset = 12
    parts = []
    while offset < len(wire):
        size = wire[offset]
        offset += 1
        if size == 0:
            if wire[offset:offset+4] != b'\0\1\0\1':
                raise ValueError('wrong held upstream type')
            return '.'.join(parts).lower()+'.'
        if size > 63 or offset+size > len(wire):
            break
        parts.append(wire[offset:offset+size].decode('ascii'))
        offset += size
    raise ValueError('invalid held upstream question')


def analyze(text):
    if len(text.encode()) > 8*1024*1024:
        raise ValueError('oversized held-query evidence')
    raw = CONTINUITY.blocks(text, BLOCKS)
    if raw['launch-limits'] != ['6144 6144'] or raw['flight-probe.log']:
        raise ValueError('held-query launcher/probe failure')
    if re.search(r'cannot increase|max open fds|too many open files|reducing', '\n'.join(raw['resolver.log']), re.IGNORECASE):
        raise ValueError('held-query FD diagnostics')
    receipts = CONTINUITY.verify_receipts(text)
    samples = [json.loads(line) for line in raw['flights.jsonl']]
    if len(samples) != 64:
        raise ValueError('incomplete held-query trials')
    events = []
    summary = {mode: {stream: {'trials': 0, 'errors': 0, 'max_duration_us': 0}
                      for stream in STREAMS} for mode in MODES}
    failures = []
    sequence = 0
    for mode in MODES:
        for round_number in range(1, 9):
            for stream in STREAMS:
                sequence += 1
                sample = samples[sequence-1]
                qname = f'q{sequence}.{stream}.flight.test.'
                token = f'{mode}-{stream}-{round_number}'
                steps = ('PENDING', 'CONTROL_OK', 'RELOAD_OBSERVED', 'RECOVERED') if mode in ('reload', 'keep-cache') else ('PENDING', 'CONTROL_OK', 'RECOVERED')
                events.extend(f'{token}\t{event}' for event in steps)
                if (not isinstance(sample, dict) or set(sample) != FIELDS
                        or type(sample['sequence']) is not int or sample['sequence'] != sequence
                        or (sample['mode'], sample['stream'], sample['name']) != (mode, stream, qname)
                        or type(sample['duration_us']) is not int or not 0 <= sample['duration_us'] <= 8_000_000
                        or not isinstance(sample['error'], str) or len(sample['error']) > 1024):
                    raise ValueError('invalid held-query sample')
                expected_id = sequence*4+CONTINUITY.STREAMS.index(stream)
                expected_request = struct.pack('!6H', expected_id, 0x100, 1, 0, 0, 0)+question(qname)
                if base64.b64decode(sample['request'], validate=True) != expected_request:
                    raise ValueError('held client request mismatch')
                started, completed, released = (time_value(sample[key]) for key in ('started', 'completed', 'released'))
                if completed < started or released < started or abs((completed-started).total_seconds()*1e6-sample['duration_us']) > 10_000:
                    raise ValueError('held client chronology mismatch')
                if not isinstance(sample['upstream'], list) or not 1 <= len(sample['upstream']) <= 64:
                    raise ValueError('missing held upstream barrier')
                for index, request in enumerate(sample['upstream']):
                    if not isinstance(request, dict) or set(request) != {'wire', 'received'}:
                        raise ValueError('invalid held upstream receipt')
                    if upstream_question(base64.b64decode(request['wire'], validate=True)) != qname:
                        raise ValueError('wrong held upstream name')
                    received = time_value(request['received'])
                    if not started <= received <= released or (index == 0 and received > completed):
                        raise ValueError('query completed before pending barrier')
                if sample['error']:
                    if sample['answer'] != '':
                        raise ValueError('failed held query claims answer')
                    if sample['wire'] is not None:
                        base64.b64decode(sample['wire'], validate=True)
                    failures.append(sample)
                else:
                    if sample['answer'] != '192.0.2.10' or completed < released:
                        raise ValueError('held answer before release or wrong data')
                    CONTINUITY.verify_wire(sample, question(qname))
                group = summary[mode][stream]
                group['trials'] += 1
                group['errors'] += bool(sample['error'])
                group['max_duration_us'] = max(group['max_duration_us'], sample['duration_us'])
    if raw['flight-events.tsv'] != events:
        raise ValueError('missing/reordered held control or recovery barrier')
    if sum('info: start of service (unbound ' in line for line in raw['resolver.log']) != 34:
        raise ValueError('missing observed native reload starts')
    return {'characterization_complete': True, 'continuity_passed': not failures,
            'trials': 64, 'errors': len(failures), 'modes': summary,
            'failure_samples': failures, 'receipts': receipts,
            'scope': 'unsigned isolated loopback forwarding island; held IPv4/IPv6 TCP queries, no client retries; not DNSSEC, load or soak qualification'}
