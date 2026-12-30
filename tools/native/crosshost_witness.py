# SPDX-License-Identifier: BSD-3-Clause
"""Single-attempt lab client and read-only cross-host evidence checks."""
import concurrent.futures
import contextlib
import json
import socket
import struct
import threading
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


STARTUP = 360
SAMPLING = 2700
TEARDOWN = 240
PAIR = STARTUP + SAMPLING + TEARDOWN
OWNER = 1800


class Sampling:
    """Finish a triple on success. On abort serialize the latch with every send."""

    def __init__(self, deadline):
        self.deadline = deadline
        self.finish = threading.Event()
        self.lock = threading.Lock()
        self.aborted = None

    def abort(self):
        with self.lock:
            self.aborted = time.monotonic_ns()
            self.finish.set()

    def send(self, client, q):
        with self.lock:
            if self.aborted is not None:
                return False
            if time.monotonic() >= self.deadline:
                raise TimeoutError('client limit')
            if client.send(q) != len(q):
                raise ValueError('short send')
            return True


def observe(port, log, sampling):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, log.open('x') as out:
        client.settimeout(2)
        client.connect(('127.0.0.1', port))
        last = time.monotonic_ns()
        for index in range(60000):
            if index % 3 == 0 and sampling.finish.wait(0.2):
                return
            begin = time.monotonic_ns()
            if not sampling.send(client, question(index)):
                return
            # Never cancel a received or outstanding query on abort.
            data = client.recv(513)
            end = time.monotonic_ns()
            print(json.dumps([begin, end, data.hex()]), file=out, flush=True)
            validate(index, data)
            if end - last > 2 * 10**9:
                raise TimeoutError('client gap')
            if time.monotonic() >= sampling.deadline:
                raise TimeoutError('client limit')
            last = end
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
            events[0][1] > rows[0][0] or rows[0][1] - events[0][1] > 2 * ns or
            not 0 <= events[-1][1] - last <= 2 * ns):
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
    """Keep sampling across every planned transition, never across abort cleanup."""
    events = []
    online = {}
    owners = {}
    client = None
    started = time.monotonic()
    pair_end = started + PAIR
    phase_end = started + STARTUP

    def remaining():
        return max(0, min([phase_end, *owners.values()]) - time.monotonic())

    def check(reserve=0):
        if client is not None and client.done():
            client.result()
            raise ValueError('client stopped')
        left = remaining()
        if left <= reserve:
            raise TimeoutError('campaign deadline')
        return left

    def mark(name):
        check()
        now = time.monotonic_ns()
        events.append((name, now))
        print(json.dumps(events[-1]), file=timeline, flush=True)
        print(name, now, flush=True)

    def pause(seconds):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            time.sleep(min(0.25, check()))
        check()

    def wait(host, token, timeout):
        online[host][1].wait(token, min(timeout, check()))
        check()

    def probe(host):
        check(10)  # Three bounded three-second health reads.
        health(host)
        check()

    def start(host, cycle):
        check(30)
        owner = stack.enter_context(contextlib.ExitStack())
        owners[host] = time.monotonic() + OWNER
        # The serial connection survives phase changes. Give the adapter the
        # lifetime cap and a live phase limit for its own blocking operations.
        guest = owner.enter_context(launch(host, cycle, min(pair_end, owners[host]), remaining))
        online[host] = owner, guest
        wait(host, 'ONLINE', 180)
        probe(host)

    def stop(host):
        owner, guest = online.pop(host)
        check(2)
        guest.send('stop')
        check(90)
        guest.finish()
        owner.close()
        check()
        del owners[host]

    def record(kind, **fields):
        print(json.dumps(dict(kind=kind, ns=time.monotonic_ns(), **fields)), file=clock, flush=True)

    with ((root / 'events').open('x') as timeline, (root / 'clock').open('x') as clock,
          contextlib.ExitStack() as stack):
        record('startup', started=started, deadline=phase_end, pair_end=pair_end)
        for host in 'PS':
            start(host, 0)
        check()
        phase_end = min(time.monotonic() + SAMPLING, pair_end - TEARDOWN)
        sampling = Sampling(phase_end)
        record('sampling', deadline=phase_end)
        mark('both')
        client = concurrent.futures.Future()

        def run_client():
            try:
                observe(port, root / 'queries', sampling)
            except BaseException as exc:
                client.set_exception(exc)
            else:
                client.set_result(None)

        def join(timeout):
            worker.join(timeout)
            if worker.is_alive():
                raise TimeoutError('client join unconfirmed')
            client.result()

        # Explicit join inside the owner stack, including later cold boots.
        worker = threading.Thread(target=run_client, name='crosshost-client', daemon=True)
        worker.start()
        try:
            for cycle in range(3):
                if cycle:
                    mark('both')
                pause(121)
                for host in 'PS':
                    guest = online[host][1]
                    if not cycle:
                        wait(host, 'RELINKED', 360)
                    probe('S' if host == 'P' else 'P')
                    mark('crash' + host)
                    check(2)
                    guest.send('crash')
                    check(15)
                    guest.loss()
                    mark('lost' + host)
                    check(15)
                    guest.rejoin()
                    mark('rejoin' + host)
                    wait(host, 'RECOVERED', 55)
                    probe(host)
                    mark('ready' + host)
                    pause(61)
                if cycle < 2:
                    for host in 'PS':
                        probe('S' if host == 'P' else 'P')
                        mark('stop' + host)
                        stop(host)
                        mark('halt' + host)
                        pause(10)
                        mark('boot' + host)
                        start(host, cycle+1)
                        mark('online' + host)
                        wait(host, 'RELINKED', 360)
                        probe(host)
                        mark('settled' + host)
                        pause(11)
            sampling.finish.set()
            join(min(10, remaining()))
            client = None
            mark('end')
        except BaseException as cause:
            sampling.abort()
            # Capture the latch before joining, but never let a failed clock
            # write skip the join or erase a concurrent receive failure.
            try:
                if client is not None:
                    join(10)
            except BaseException as pending:
                if pending is not cause:
                    raise BaseExceptionGroup('controller and client failed', [cause, pending])
                raise
            finally:
                record('abort', cause=type(cause).__name__, latched=sampling.aborted,
                       joined=not worker.is_alive())
            raise
        phase_end = min(pair_end, time.monotonic() + TEARDOWN)
        record('teardown', deadline=phase_end, joined=True)
        for host in 'PS':
            stop(host)
        record('closed')
    return events
