# SPDX-License-Identifier: BSD-3-Clause
"""Single-attempt lab client and read-only cross-host evidence checks."""
import json
import socket
import struct
import time

NAMES = (b'ads', b'except', b'private')


def question(index):
    name = NAMES[index % 3]
    return (struct.pack('!6H', index + 1, 256, 1, 0, 0, 0) + bytes([len(name)]) + name +
            b'\x03lab\x07example\x00\x00\x01\x00\x01')


def validate(index, reply):
    q = question(index)
    kind = index % 3
    if not len(q) <= len(reply) <= 512 or reply[12:len(q)] != q[12:]:
        raise ValueError('wrong DNS question or length')
    ident, flags, qd, an, _, _ = struct.unpack_from('!6H', reply)
    if (ident != index + 1 or flags & 0xfa0f != 0x8000 + (3 if not kind else 0) or
            qd != 1 or an != int(bool(kind))):
        raise ValueError('wrong DNS response')
    if kind:
        answer = reply[len(q):]
        if (len(answer) < 16 or answer[:6] != b'\xc0\x0c\x00\x01\x00\x01' or
                answer[10:16] != b'\x00\x04\xc0\x00\x02' + bytes([10 + kind])):
            raise ValueError('wrong policy answer')


def observe(port, log, done):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, log.open('x') as out:
        client.settimeout(2)
        client.connect(('127.0.0.1', port))
        start = time.monotonic_ns()
        for index in range(60000):
            if index % 3 == 0:
                if done.is_set():
                    return
                time.sleep(0.2)
            begin = time.monotonic_ns()
            q = question(index)
            if client.send(q) != len(q):
                raise ValueError('short send')
            data = client.recv(513)
            end = time.monotonic_ns()
            print(json.dumps([begin, end, data.hex()]), file=out, flush=True)
            validate(index, data)
            if end - start > 1600 * 10**9:
                break
        raise TimeoutError('client limit')


def replay(rows, routes, events):
    """Every switch must follow an active loss. No excluded restart gaps."""
    if not rows or len(rows) % 3 or len(rows) != len(routes) or len(rows) > 60000:
        raise ValueError('incomplete client log')
    ns = 10**9
    last = rows[0][0]
    paths = []
    max_gap = 0
    for i, ((start, end, data), route) in enumerate(zip(rows, routes, strict=True)):
        if not last <= start <= end <= last + 2 * ns:
            raise ValueError('client gap')
        max_gap = max(max_gap, end - last)
        last = end
        validate(i, bytes.fromhex(data))
        if route not in (f'{i+1} P', f'{i+1} S'):
            raise ValueError('wrong route identity')
        paths.append(route[-1])
    expected = []
    for cycle in range(3):
        expected.append('both')
        for path in 'PS':
            expected.extend(kind + path for kind in ('crash', 'lost', 'rejoin', 'ready'))
        if cycle < 2:
            for path in 'PS':
                expected.extend(kind + path for kind in ('stop', 'halt', 'boot', 'online', 'settled'))
    expected.append('end')
    if ([name for name, _ in events] != expected or
            any(a >= b for (_, a), (_, b) in zip(events, events[1:])) or
            events[0][1] > rows[0][0] or events[-1][1] < last):
        raise ValueError('bad event sequence')

    def covered(lo, hi, path):
        groups = [j for j in range(0, len(rows), 3) if lo <= rows[j][0] and rows[j+2][1] <= hi]
        if not groups or any(paths[j:j+3] != [path]*3 for j in groups):
            raise ValueError('missing survivor group')
        return len(groups)

    active = 'P'
    cursor = 0
    crashes, restarts = [], []
    for i, (name, when) in enumerate(events):
        if name == 'both' or name.startswith('ready'):
            minimum = 120 if name == 'both' else 60
            if events[i+1][1] - when < minimum * ns:
                raise ValueError('short service window')
            covered(when, events[i+1][1], active)
        if not name.startswith(('crash', 'stop')):
            continue
        if active != name[-1]:
            raise ValueError('wrong active host')
        other = 'S' if active == 'P' else 'P'
        while cursor < len(rows) and paths[cursor] == active:
            cursor += 1
        if cursor == len(rows) or rows[cursor][1] < when:
            raise ValueError('missing or premature failover')
        lo, hi, ready = [e[1] for e in events[i+1:i+4]]
        if rows[cursor][1] > lo + 2*ns:
            raise ValueError('late failover')
        count = covered(lo, hi, other)
        if name.startswith('crash'):
            if ready - when > 60*ns or hi - lo < 4*ns:
                raise ValueError('bad recovery')
            crashes.append(count)
        else:
            if hi - lo < 10*ns:
                raise ValueError('missing cold interval')
            covered(hi, ready, other)
            settled = events[i+4][1]
            if events[i+5][1] - settled < 10*ns:
                raise ValueError('no post-relink observation')
            covered(settled, events[i+5][1], other)
            restarts.append(count)
        active = other
    if any(p != active for p in paths[cursor:]):
        raise ValueError('unexpected reversion')
    return dict(queries=len(rows), primary=paths.count('P'), standby=paths.count('S'),
                max_gap_ns=max_gap, duration_ns=last-rows[0][0], crashes=crashes, restarts=restarts)


def campaign(launch, port, root, health):
    """Drive reviewed one-use owners. Keep probing through every teardown and boot."""
    import concurrent.futures
    import contextlib
    import threading

    events = []
    done = threading.Event()
    online = {}
    client = None
    deadline = time.monotonic() + 1650

    def check():
        if time.monotonic() >= deadline:
            raise TimeoutError('campaign deadline')
        if client is not None and client.done():
            client.result()
            raise ValueError('client stopped')

    def mark(name):
        check()
        now = time.monotonic_ns()
        events.append((name, now))
        print(json.dumps(events[-1]), file=timeline, flush=True)
        print(name, now, flush=True)

    def pause(seconds):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            check()
            time.sleep(0.25)

    with (root / 'events').open('x') as timeline, contextlib.ExitStack() as stack:
        pool = stack.enter_context(concurrent.futures.ThreadPoolExecutor(max_workers=1))
        stack.callback(done.set)

        def start(host, cycle):
            owner = stack.enter_context(contextlib.ExitStack())
            guest = owner.enter_context(launch(host, cycle, deadline))
            online[host] = owner, guest
            guest.wait('ONLINE', 180)
            health(host)

        def stop(host):
            owner, guest = online.pop(host)
            guest.send('stop')
            guest.finish()
            owner.close()

        for host in 'PS':
            start(host, 0)
        for cycle in range(3):
            mark('both')
            if not cycle:
                client = pool.submit(observe, port, root / 'queries', done)
            pause(121)
            for host in 'PS':
                guest = online[host][1]
                if not cycle:
                    guest.wait('RELINKED', 360)
                health('S' if host == 'P' else 'P')
                mark('crash' + host)
                guest.send('crash')
                guest.loss()
                mark('lost' + host)
                guest.rejoin()
                mark('rejoin' + host)
                guest.wait('RECOVERED', 55)
                health(host)
                mark('ready' + host)
                pause(61)
            if cycle < 2:
                for host in 'PS':
                    health('S' if host == 'P' else 'P')
                    mark('stop' + host)
                    stop(host)
                    mark('halt' + host)
                    pause(10)
                    mark('boot' + host)
                    start(host, cycle+1)
                    mark('online' + host)
                    # An early direct answer cannot authorize the peer's
                    # shutdown. Keep sampling the survivor through relink.
                    online[host][1].wait('RELINKED', 360)
                    health(host)
                    mark('settled' + host)
                    pause(11)
        done.set()
        client.result(timeout=10)
        client = None
        mark('end')
        for host in 'PS':
            stop(host)
    return events
