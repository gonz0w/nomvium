# SPDX-License-Identifier: BSD-3-Clause
"""Read-only checks on the continuous lab profile. No boot or grant authority."""
import re

PHASES = (
    b'NV_STOCK_TARGET_HELD', b'NV_STOCK_PUBLIC_MATCHED', b'NV_STOCK_SITE_READ',
    b'NV_STOCK_SITE_MATCHED', b'NV_STOCK_SITE_OBSERVED', b'NV_MANAGEMENT_INPUTS_VERIFIED',
    b'NV_MANAGEMENT_ACCOUNT_READY', b'NV_MANAGEMENT_INPUTS_PLACED',
    b'NV_MANAGEMENT_CHILD_PREPARED', b'NV_MANAGEMENT_GENERATION_ONE',
    b'NV_HANDOFF_INPUTS', b'NV_FILTER_PREPARED', b'NV_HANDOFF_READY', b'NV_HANDOFF_ACK',
)
HALT = b'The operating system has halted.'


def installation(console):
    lines = console.replace(b'\r', b'').splitlines()
    phases = tuple(line for line in lines if line.startswith(
        (b'NV_STOCK_', b'NV_MANAGEMENT_', b'NV_HANDOFF_', b'NV_FILTER_')))
    if phases != PHASES or any(marker in console for marker in (
            b'commissioning incomplete', b'panic:', b'giving up', b'No space left',
            b'file system full', b'transfer error', b'write failed')):
        raise ValueError('incomplete lab installation')
    statuses = [line for line in lines if line.startswith(b'NV_SUPERVISOR_STATUS:')]
    if statuses != [b'NV_SUPERVISOR_STATUS:0'] or lines.count(HALT) != 1:
        raise ValueError('missing supervisor exit or halt')
    if not (lines.index(PHASES[-1]) < lines.index(statuses[0]) < lines.index(HALT)):
        raise ValueError('uncertain completion order')


def serving(output, prior=None, *, boot=None):
    output = output.replace(b'\r', b'')
    lines = output.splitlines()
    wanted = [(b'15455', b'ads', b'NOERROR', b'192.0.2.10'),
              (b'15353', b'ads', b'REFUSED', None),
              (b'15353', b'ads', b'NXDOMAIN', None),
              (b'15353', b'except', b'NOERROR', b'192.0.2.11'),
              (b'15353', b'private', b'NOERROR', b'192.0.2.12')]
    expected = [b'NV_QUERY ' + port + b' ' + name for port, name, _, _ in wanted]
    expected.insert(2, b'NV_HANDOFF_CLEAN')
    if boot is not None:
        kernel, manifest, initial = boot
        if not all(re.fullmatch(rb'[a-f0-9]{64}', pin) for pin in boot):
            raise ValueError('missing automatic pins')
        if re.findall(rb'^SHA256 \(/root/handoff[.]sha256\) = (.*)$', output, re.M) != [manifest]:
            raise ValueError('unexpected startup manifest')
        relink, = re.findall(rb'^NV_RELINK ([a-f0-9]{64})$', output, re.M)
        if relink == kernel:
            raise ValueError('unchanged kernel')
        expected.insert(0, b'NV_KERNEL ' + kernel)
        expected.insert(4, b'NV_MULTIUSER')
        expected.extend([b'NV_RELINK ' + relink, b'NV_QUERY 15353 ads'])
        wanted.append(wanted[2])
    expected.append(b'NV_HANDOFF_STOPPED')
    if [line for line in lines if line.startswith(b'NV_') and line != b'NV_END'] != expected:
        raise ValueError('unexpected boot sequence')
    check_queries(output, lines, wanted)
    states = re.findall(rb'^SHA256 \(/root/nomvium-filter-lab/var/db/nomvium-filter/filter.state\) = ([a-f0-9]{64})$', output, re.M)
    if len(states) != 2 or (prior is None and states[0] == states[1]) or (
            prior is not None and states != [prior, prior]):
        raise ValueError('unexpected ledger transition')
    if boot is not None:
        if states[0] != initial or (prior is not None and initial != prior):
            raise ValueError('wrong boot ledger')
        return states, relink
    return states


def check_queries(output, lines, wanted):
    rows = re.findall(rb'^NV_QUERY [^\n]+\n(.*?)^NV_END$', output, re.M | re.S)
    if len(rows) != len(wanted) or lines.count(b'NV_END') != len(wanted):
        raise ValueError('incomplete queries')
    for row, (_, name, status, ip) in zip(rows, wanted, strict=True):
        answers = [line.split() for line in row.splitlines() if line and not line.startswith(b';')]
        if re.findall(rb'status: (\w+),', row) != [status] or len(answers) != int(ip is not None):
            raise ValueError('unexpected DNS result')
        if ip and not (len(answers[0]) == 5 and answers[0][0] == name + b'.lab.example.'
                       and answers[0][1].isdigit() and answers[0][2:] == [b'IN', b'A', ip]):
            raise ValueError('unexpected address')


def persistent(output, prior, *, boot, crash=False, repeat=False, sustained=False, failover=False, bidirectional=False):
    """Check the separate service and witness logs in their recorded order."""
    kernel, manifest, initial = boot
    if not all(re.fullmatch(rb'[a-f0-9]{64}', pin) for pin in boot):
        raise ValueError('invalid boot pins')
    output = output.replace(b'\r', b'')
    lines = output.splitlines()
    ledger = re.escape(b'SHA256 (/root/nomvium-filter-lab/var/db/nomvium-filter/filter.state) = ')
    refused = (b'15353', b'ads', b'REFUSED', None)
    control = (b'15455', b'ads', b'NOERROR', b'192.0.2.10')
    failover = failover or bidirectional
    sustained = sustained or failover
    launches = 5 if sustained else 3 if repeat else 2
    crash = crash or repeat or sustained
    queries = [control, refused] * launches if crash else [control, refused, refused]
    if bidirectional:
        queries = [control]
        for number in range(1, 7):
            if number > 2:
                queries.append(control)
            port = pair_port(number)
            queries.extend([(port, b'ads', b'REFUSED', None),
                            (port, b'ads', b'NXDOMAIN', None),
                            (port, b'except', b'NOERROR', b'192.0.2.11'),
                            (port, b'private', b'NOERROR', b'192.0.2.12')])
    elif failover:
        queries[2:2] = [(b'15354', b'ads', b'REFUSED', None),
                        (b'15354', b'ads', b'NXDOMAIN', None),
                        (b'15354', b'except', b'NOERROR', b'192.0.2.11'),
                        (b'15354', b'private', b'NOERROR', b'192.0.2.12')]
    check_queries(output, lines, queries)
    events = iter(line for line in lines if line.startswith((b'NV_', b'SHA256 ')))

    def expect(pattern):
        match = re.fullmatch(pattern, next(events, b''))
        if not match:
            raise ValueError('unexpected service event')
        return match.groups()

    expect(b'NV_KERNEL ' + kernel)
    expect(re.escape(b'SHA256 (/root/handoff.sha256) = ' + manifest))
    expect(ledger + initial)
    if prior is not None and prior != initial:
        raise ValueError('wrong restart ledger')
    clean = prior
    expect(b'NV_QUERY 15455 ads')
    expect(b'NV_END')
    if bidirectional:
        clean = check_pair(expect, ledger, initial, prior)
    else:
        clean = check_single(expect, ledger, initial, prior, launches, failover, crash, sustained)
    if failover:
        routes, = expect(b'NV_ROUTES ([PS]+)')
        expect(b'NV_STANDBY_STOPPED')
        transitions = [[] for _ in range(4)]
        offset = 0
    expect(b'NV_HANDOFF_STOPPED')
    expect(b'NV_MULTIUSER')
    samples = [[] for _ in range(launches)]
    original = False
    relink = None
    stops = []
    request = b'NV_CRASH_REQUEST' if crash else b'NV_INTERRUPT'
    for event in events:
        if event == b'NV_ORIGINAL_KERNEL' and len(samples[0]) == 1 and not original and relink is None:
            original = True
        elif event.startswith(b'NV_RELINK ') and relink is None and not stops and original:
            relink = event[10:]
            if not re.fullmatch(rb'[a-f0-9]{64}', relink) or relink == kernel:
                raise ValueError('missing fresh kernel')
            after = len(samples[0])
        elif re.fullmatch(request + rb' [0-9]{10}', event) and relink and len(stops) < launches - 1:
            stop = int(event.split()[1])
            current = samples[len(stops)]
            if (not current or (not stops and len(current) == after) or
                    not 0 <= stop - current[-1] <= 15):
                raise ValueError('missing service before request')
            stops.append(stop)
        elif re.fullmatch(ledger + clean, event):
            expect(b'NV_OBSERVER_DONE')
            break
        else:
            index = len(stops)
            match = re.fullmatch(rb'NV_(SAMPLE|BRIDGE|COVER) ([1-5]) ([0-9]{10}) NXDOMAIN 192[.]0[.]2[.]11 192[.]0[.]2[.]12', event)
            if not match:
                raise ValueError('bad sample')
            kind, number, timestamp = match.groups()
            if failover:
                path = routes[offset:offset+3]
                offset += 3
                active = b'SSS' if bidirectional and index % 2 else b'PPP'
            if kind == b'SAMPLE':
                if int(number) != index + 1 or (failover and path != active):
                    raise ValueError('active sample mismatch')
                samples[index].append(int(timestamp))
            elif failover and index and int(number) == index and not samples[index]:
                if kind == b'COVER' and path != (active if bidirectional else b'SSS'):
                    raise ValueError('missing survivor answers')
                transitions[index-1].append((int(timestamp), kind == b'COVER', path.decode()))
            else:
                raise ValueError('unexpected transition sample')
    else:
        raise ValueError('incomplete observer')
    if next(events, None) is not None or len(stops) != launches - 1:
        raise ValueError('unexpected observer termination')
    for times, minimum in zip(samples, [120] + [60] * len(stops), strict=True):
        if (not times or times[-1] - times[0] < minimum or
                any(not 0 <= b - a <= 15 for a, b in zip(times, times[1:]))):
            raise ValueError('insufficient sampling')
    intervals = [window[0] - stop for window, stop in zip(samples[1:], stops, strict=True)]
    if any(not 0 <= interval <= 60 for interval in intervals):
        raise ValueError('recovery outside bound')
    if failover:
        if offset != len(routes):
            raise ValueError('query route count mismatch')
        for i, group in enumerate(transitions):
            if bidirectional:
                old, new = ('S', 'P') if i % 2 else ('P', 'S')
                if not re.fullmatch(old + '*' + new + '+', ''.join(row[2] for row in group)):
                    raise ValueError('route reverted during recovery')
            times = [samples[i][-1], *[row[0] for row in group], samples[i+1][0]]
            if (not any(row[1] for row in group) or times[1] < stops[i] or
                    any(not 0 <= b - a <= 2 for a, b in zip(times, times[1:]))):
                raise ValueError('failover sampling gap or missing coverage')
        return [initial, clean], relink, samples, intervals, transitions
    return [initial, clean], relink, samples, intervals if repeat or sustained else intervals[0]


def persistent_sequence(frames, *, boot, crash=False, repeat=False, sustained=False, failover=False, bidirectional=False):
    """Replay one initial boot and two cold restarts from installer pins."""
    first, restart, again = frames
    kernel, manifest, initial = boot
    prior = None
    results = []
    for frame in (first, restart, again):
        result = persistent(frame, prior, boot=(kernel, manifest, initial), crash=crash, repeat=repeat, sustained=sustained, failover=failover,
                            bidirectional=bidirectional)
        states, kernel = result[:2]
        initial = prior = states[-1]
        results.append(result)
    return results


def check_single(expect, ledger, initial, clean, launches, failover, crash, sustained):
    pids = set()
    for generation in range(1, launches + 1):
        index = str(generation).encode()
        expect(b'NV_QUERY 15353 ads')
        expect(b'NV_END')
        expect(b'NV_HANDOFF_CLEAN')
        if clean is None:
            clean, = expect(ledger + b'([a-f0-9]{64})')
            if clean == initial:
                raise ValueError('missing Prepared to Clean transition')
        else:
            expect(ledger + clean)
        if failover and generation == 1:
            expect(b'NV_QUERY 15354 ads')
            expect(b'NV_END')
            expect(b'NV_STANDBY_CLEAN')
            expect(ledger + clean)
            for name in (b'ads', b'except', b'private'):
                expect(b'NV_QUERY 15354 ' + name)
                expect(b'NV_END')
            pids.update(expect(b'NV_FRONT ([1-9][0-9]*) ([1-9][0-9]*)'))
            if len(pids) != 2 or b'1' in pids:
                raise ValueError('invalid failover process identity')
        pid, = expect(b'NV_READY ' + index + b' ([1-9][0-9]*)')
        if pid == b'1' or pid in pids:
            raise ValueError('resolver identity reused')
        pids.add(pid)
        if crash and generation < launches:
            parent, child = expect(b'NV_SIGKILL ([1-9][0-9]*) ([1-9][0-9]*)')
            if parent != pid or child in pids or child == b'1':
                raise ValueError('unbound crash identity')
            pids.add(child)
            expect(b'NV_OUTAGE (REFUSED_PORT|TIMEOUT)')
            expect(b'NV_REAPED ' + index + b' 137')
            if sustained:
                delay = str(min(8, 2 ** (generation - 1))).encode()
                expect(b'NV_BACKOFF ' + index + b' ' + delay)
            expect(b'NV_QUERY 15455 ads')
            expect(b'NV_END')
        else:
            expect(b'NV_REAPED ' + index + b' 0')
    return clean


def pair_port(number):
    return b'15353' if number % 2 else b'15354'


def check_pair(expect, ledger, initial, clean):
    pids = {b'1'}
    members = {}

    def unique(prefix):
        pid, = expect(prefix + b' ([1-9][0-9]*)')
        if pid in pids:
            raise ValueError('duplicate pair identity')
        pids.add(pid)
        return pid

    def admit(number):
        nonlocal clean
        port = pair_port(number)
        expect(b'NV_QUERY ' + port + b' ads')
        expect(b'NV_END')
        expect(b'NV_HANDOFF_CLEAN')
        if clean is None:
            clean, = expect(ledger + b'([a-f0-9]{64})')
            if clean == initial:
                raise ValueError('missing Prepared to Clean transition')
        else:
            expect(ledger + clean)
        for name in (b'ads', b'except', b'private'):
            expect(b'NV_QUERY ' + port + b' ' + name)
            expect(b'NV_END')
        members[number] = unique(b'NV_ADMIT ' + str(number).encode() + b' ' + port)

    admit(1)
    admit(2)
    unique(b'NV_FRONT')
    for number, delay in enumerate((b'1', b'2', b'4', b'8'), 1):
        index = str(number).encode()
        expect(b'NV_READY ' + index + b' ' + members[number])
        unique(b'NV_SIGKILL ' + members[number])
        expect(b'NV_OUTAGE (REFUSED_PORT|TIMEOUT)')
        expect(b'NV_LOST ' + pair_port(number))
        expect(b'NV_REAPED ' + index + b' 137')
        expect(b'NV_BACKOFF ' + index + b' ' + delay)
        expect(b'NV_QUERY 15455 ads')
        expect(b'NV_END')
        admit(number + 2)
    expect(b'NV_READY 5 ' + members[5])
    expect(b'NV_REAPED 5 0')
    return clean


def crosshost_boot(output, prior, *, boot):
    """Replay one guest's full activation, confirmed crash, rejoin and stop."""
    kernel, manifest, initial = boot
    if any(not re.fullmatch(rb'[a-f0-9]{64}', pin) for pin in boot) or (prior and initial != prior):
        raise ValueError('wrong boot chain')
    lines = output.replace(b'\r', b'').splitlines()
    events = iter(line for line in lines if line.startswith((b'NV_', b'SHA256 ')))
    ledger = re.escape(b'SHA256 (/root/nomvium-filter-lab/var/db/nomvium-filter/filter.state) = ')

    def expect(pattern):
        match = re.fullmatch(pattern, next(events, b''))
        if not match:
            raise ValueError('unexpected cross-host event')
        return match.groups()

    expect(b'NV_KERNEL ' + kernel)
    expect(re.escape(b'SHA256 (/root/handoff.sha256) = ' + manifest))
    expect(ledger + initial)
    queries = [(b'15455', b'ads', b'NOERROR', b'192.0.2.10'),
               (b'15353', b'ads', b'REFUSED', None),
               (b'15353', b'ads', b'NXDOMAIN', None),
               (b'15353', b'except', b'NOERROR', b'192.0.2.11'),
               (b'15353', b'private', b'NOERROR', b'192.0.2.12')]
    check_queries(b'\n'.join(lines), lines, queries * 2)
    clean = prior
    identities = {b'1'}

    def unique(pattern):
        pid, = expect(pattern + b' ([1-9][0-9]*)')
        if pid in identities:
            raise ValueError('reused process')
        identities.add(pid)
        return pid

    for number in (b'1', b'2'):
        for index, (port, name, _, _) in enumerate(queries):
            expect(b'NV_QUERY ' + port + b' ' + name)
            expect(b'NV_END')
            if index == 1:
                expect(b'NV_HANDOFF_CLEAN')
                if clean is None:
                    clean, = expect(ledger + b'([a-f0-9]{64})')
                    if clean == initial:
                        raise ValueError('no first activation')
                else:
                    expect(ledger + clean)
        if number == b'1':
            unique(b'NV_LINK')
        owner = unique(b'NV_READY ' + number)
        if number == b'1':
            unique(b'NV_SIGKILL ' + owner)
            expect(b'NV_OUTAGE (REFUSED_PORT|TIMEOUT)')
            expect(b'NV_REAPED 1 137')
    expect(b'NV_REAPED 2 0')
    expect(b'NV_LINK_STOPPED')
    expect(b'NV_HANDOFF_STOPPED')
    expect(b'NV_MULTIUSER')
    expect(b'NV_ORIGINAL_KERNEL')
    relink, = expect(b'NV_RELINK ([a-f0-9]{64})')
    expect(b'NV_CRASH_REQUEST')
    expect(ledger + clean)
    expect(b'NV_OBSERVER_DONE')
    if relink == kernel or next(events, None) is not None:
        raise ValueError('wrong relink or extra events')
    return clean, relink
