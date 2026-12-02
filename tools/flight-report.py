# SPDX-License-Identifier: BSD-3-Clause
"""Held-query characterization retains failures; successful controls cannot waive them."""
import base64
import calendar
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


def timestamp_ns(value):
    # The probe uses Go time.RFC3339Nano. datetime.fromisoformat alone would
    # discard the last three fractional digits before we compare the barriers.
    match = re.fullmatch(r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z',
                         value) if isinstance(value, str) else None
    if not match:
        raise ValueError('invalid held-query time')
    second = datetime.fromisoformat(match[1])
    fraction = (match[2] or '').ljust(9, '0')
    return calendar.timegm(second.timetuple()) * 1_000_000_000 + int(fraction)


def check_upstream_question(wire, expected):
    # Match the producer's uncompressed IN A question including label lengths.
    # A dot inside a single wire label cannot stand in for a label boundary.
    q = question(expected)
    if (not 12 <= len(wire) <= 4096 or wire[2] & 0xf8 or wire[4:6] != b'\0\1'
            or wire[12:12+len(q)].lower() != q):
        raise ValueError('wrong held upstream question')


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
    summary = {mode: {stream: {'trials': 0, 'errors': 0, 'max_duration_us': 0,
                              'upstream_requests': 0, 'errors_before_release': 0,
                              'errors_at_release': 0, 'errors_after_release': 0}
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
                started, completed, released = (timestamp_ns(sample[key]) for key in ('started', 'completed', 'released'))
                if completed < started or released < started or abs(completed-started-sample['duration_us']*1000) > 10_000_000:
                    raise ValueError('held client chronology mismatch')
                if not isinstance(sample['upstream'], list) or not 1 <= len(sample['upstream']) <= 64:
                    raise ValueError('missing held upstream barrier')
                previous = started
                for index, request in enumerate(sample['upstream']):
                    if not isinstance(request, dict) or set(request) != {'wire', 'received'}:
                        raise ValueError('invalid held upstream receipt')
                    check_upstream_question(base64.b64decode(request['wire'], validate=True), qname)
                    received = timestamp_ns(request['received'])
                    if not previous <= received <= released or (index == 0 and received > completed):
                        raise ValueError('invalid held upstream chronology')
                    previous = received
                if sample['error']:
                    if sample['answer'] != '':
                        raise ValueError('failed held query claims answer')
                    if sample['wire'] is not None:
                        if sample['error'].startswith('read-length: '):
                            raise ValueError('frame length read failed but response body recorded')
                        base64.b64decode(sample['wire'], validate=True)
                    failures.append(sample)
                else:
                    if sample['answer'] != '192.0.2.10' or completed < released:
                        raise ValueError('held answer before release or wrong data')
                    CONTINUITY.verify_wire(sample, question(qname))
                group = summary[mode][stream]
                delta = completed - released
                group['min_completion_minus_release_ns'] = min(group.get('min_completion_minus_release_ns', delta), delta)
                group['max_completion_minus_release_ns'] = max(group.get('max_completion_minus_release_ns', delta), delta)
                group['upstream_requests'] += len(sample['upstream'])
                if sample['error']:
                    order = 'before' if delta < 0 else 'after' if delta > 0 else 'at'
                    group[f'errors_{order}_release'] += 1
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

if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='Replay the 64 held-query trials from a finalized flight log.')
    parser.add_argument('log')
    parser.add_argument('log_sha256')
    args = parser.parse_args()
    try:
        log = CONTINUITY.pinned_bytes(args.log, args.log_sha256, 8 * 1024 * 1024)
        result = analyze(log.decode('utf-8'))
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, f'{error}\n')
    print(json.dumps({'kind': 'held_query_replay', 'log_sha256': args.log_sha256,
                      **{key: result[key] for key in ('characterization_complete', 'continuity_passed',
                                                      'trials', 'errors', 'modes')}}))
