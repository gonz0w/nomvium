# SPDX-License-Identifier: BSD-3-Clause
"""Own a disposable process group; controller EOF always initiates teardown."""
import json
import math
import os
import selectors
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path


BOOTSTRAP_VM_SECONDS = 1800
BOOTSTRAP_TEARDOWN_SECONDS = 20


def bootstrap_expired(created, now):
    if not math.isfinite(created) or not math.isfinite(now) or created < 0 or now < created:
        raise ValueError("invalid host monotonic clock or rollback")
    return now - created >= BOOTSTRAP_VM_SECONDS - BOOTSTRAP_TEARDOWN_SECONDS


class BootstrapClock:
    """One host epoch, sticky failure and checked cleanup allowances; no permit."""

    def __init__(self, created):
        bootstrap_expired(created, created)
        self.created = self.last = created
        self.deadline = created + BOOTSTRAP_VM_SECONDS
        self.work_deadline = self.deadline - BOOTSTRAP_TEARDOWN_SECONDS
        if self.deadline - created != BOOTSTRAP_VM_SECONDS:
            raise ValueError('unrepresentable host monotonic deadline')
        self.error = None

    def read(self):
        try:
            now = time.monotonic()
            bootstrap_expired(self.last, now)
        except (ValueError, OverflowError, OSError) as error:
            if self.error is None:
                self.error = str(error)
            return None
        self.last = now
        return now

    def remaining(self, maximum, until):
        now = self.read()
        if now is None or self.error is not None:
            return 0
        return max(0, min(maximum, until - now, self.deadline - now))


def bootstrap_teardown_passed(receipt):
    """Current host-receipt consistency only, not native authority or a permit."""
    if type(receipt) is not dict:
        return False
    required = {'pid', 'returncode', 'teardown_verified', 'child_reaped',
                'bootstrap_bound', 'expired', 'kill_error', 'wait_error',
                'clock_error', 'absence_error', 'absence_checks', 'deadline_met', 'created_monotonic',
                'deadline_monotonic', 'finished_monotonic'}
    if not required <= receipt.keys():
        return False
    created, deadline, finished = (receipt[k] for k in
        ('created_monotonic', 'deadline_monotonic', 'finished_monotonic'))
    if any(type(v) not in (int, float) for v in (created, deadline, finished)):
        return False
    try:
        bounded = (all(math.isfinite(v) for v in (created, deadline, finished))
                   and 0 <= created <= finished < deadline
                   and deadline - created == BOOTSTRAP_VM_SECONDS)
    except OverflowError:
        return False
    return (bounded and type(receipt['pid']) is int and receipt['pid'] > 0
            and type(receipt['returncode']) is int and receipt['returncode'] == -9
            and all(receipt[k] is True for k in
                    ('teardown_verified', 'child_reaped', 'bootstrap_bound', 'deadline_met'))
            and receipt['expired'] is False
            and type(receipt['absence_checks']) is int and 1 <= receipt['absence_checks'] <= 200
            and all(receipt[k] is None for k in ('kill_error', 'wait_error', 'clock_error', 'absence_error')))


BOOTSTRAP_RECORD_BYTES = 4096


def write_bootstrap_record(path, value):
    """Publish a complete private record in the single-writer fixture namespace."""
    data = (json.dumps(value, allow_nan=False) + '\n').encode('ascii')
    if len(data) > BOOTSTRAP_RECORD_BYTES:
        raise ValueError('bootstrap host record too large')
    # This is a fresh private fixture directory, not a general publication API.
    # Refuse an existing target; the controller never writes these owner routes.
    if path.exists() or path.is_symlink():
        raise FileExistsError(str(path))
    partial = path.with_name(path.name + '.partial')
    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
    os.rename(partial, path)


def read_bootstrap_record(path):
    """One bounded nonblocking read of a stable private regular file; no repair."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_uid != os.getuid() or before.st_nlink != 1
                or not 0 < before.st_size <= BOOTSTRAP_RECORD_BYTES):
            raise ValueError('unsafe bootstrap host record')
        data = os.read(fd, BOOTSTRAP_RECORD_BYTES + 1)
        after = os.fstat(fd)
        try:
            route = path.stat(follow_symlinks=False)
        except FileNotFoundError as error:
            # Only absence at initial open may be awaited by startup capture.
            raise ValueError('lost bootstrap host record route after read') from error
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                    info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if identity(before) != identity(after) or identity(after) != identity(route) or len(data) != before.st_size:
            raise ValueError('changed or incomplete bootstrap host record')
    finally:
        os.close(fd)
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise ValueError('duplicate bootstrap host record field')
            result[key] = value
        return result
    def constant(_value):
        raise ValueError('nonfinite bootstrap host record value')
    value = json.loads(data.decode('ascii'), object_pairs_hook=pairs, parse_constant=constant)
    if type(value) is not dict:
        raise ValueError('bootstrap host record is not an object')
    return value


def bootstrap_start_passed(start, owner_pid, controller_pid, launched, observed):
    """Consistency against controller-held launch facts, not native authority."""
    fields = {'pid', 'owner_pid', 'controller_pid', 'bootstrap_bound',
              'created_monotonic', 'deadline_monotonic'}
    if type(start) is not dict or set(start) != fields:
        return False
    if any(type(v) is not int or v <= 0 for v in (start['pid'], owner_pid, controller_pid)):
        return False
    if (type(start['owner_pid']) is not int or start['owner_pid'] != owner_pid
            or type(start['controller_pid']) is not int or start['controller_pid'] != controller_pid
            or len({start['pid'], owner_pid, controller_pid}) != 3 or start['bootstrap_bound'] is not True):
        return False
    created, deadline = start['created_monotonic'], start['deadline_monotonic']
    if any(type(v) not in (int, float) for v in (created, deadline, launched, observed)):
        return False
    try:
        return (all(math.isfinite(v) for v in (created, deadline, launched, observed))
                and 0 <= launched <= created <= observed < deadline - BOOTSTRAP_TEARDOWN_SECONDS
                and deadline - created == BOOTSTRAP_VM_SECONDS)
    except OverflowError:
        return False


def capture_bootstrap_start(owner, path, launched, until):
    """Capture once before guest work; an absent file alone may be awaited."""
    if type(launched) not in (int, float) or type(until) not in (int, float):
        raise ValueError('bootstrap host start observation clock types')
    bootstrap_expired(launched, launched)
    if not math.isfinite(until) or not 0 < until - launched <= 30:
        raise ValueError('bootstrap host start observation bound')
    last = launched
    for _ in range(600):
        now = time.monotonic()
        bootstrap_expired(last, now)
        last = now
        if now >= until:
            raise TimeoutError('bootstrap host start observation deadline')
        if owner.poll() is not None:
            raise RuntimeError('bootstrap host owner ended before handoff')
        try:
            start = read_bootstrap_record(path.with_suffix('.started.json'))
        except FileNotFoundError:
            time.sleep(min(0.05, until - now))
            continue
        observed = time.monotonic()
        bootstrap_expired(last, observed)
        if observed >= until:
            raise TimeoutError('late bootstrap host start read')
        if owner.poll() is not None:
            raise RuntimeError('bootstrap host owner ended during handoff')
        controller_pid = os.getpid()
        if not bootstrap_start_passed(start, owner.pid, controller_pid, launched, observed):
            raise ValueError('bootstrap host start lineage or epoch mismatch')
        return {'owner_pid': owner.pid, 'controller_pid': controller_pid,
                'owner_launch_monotonic': launched, 'owner_start_observed_monotonic': observed,
                'owner_start': start}
    raise TimeoutError('bootstrap host start observation poll bound')


def bootstrap_owner_report_passed(report):
    if type(report) is not dict:
        return False
    start, final = report.get('owner_start'), report.get('teardown')
    observed = report.get('owner_start_observed_monotonic')
    if not bootstrap_start_passed(start, report.get('owner_pid'), report.get('controller_pid'),
                                  report.get('owner_launch_monotonic'), observed):
        return False
    return (bootstrap_teardown_passed(final)
            and all(final.get(k) == v and type(final.get(k)) is type(v) for k, v in start.items())
            and final['finished_monotonic'] >= observed
            and type(report.get('owner_returncode')) is int and report['owner_returncode'] == 0
            and not report.get('owner_cleanup_error'))


def collect_bootstrap_teardown(owner, path, report):
    """Preserve failed/uncertain cleanup and receipt reads; never retry or signal."""
    errors = []
    try:
        owner.communicate(timeout=25)
    except (Exception, KeyboardInterrupt) as error:
        errors.append(type(error).__name__ + ': ' + str(error))
    report['owner_returncode'] = owner.returncode
    try:
        report['teardown'] = read_bootstrap_record(path)
    except (Exception, KeyboardInterrupt) as error:
        errors.append(type(error).__name__ + ': ' + str(error))
    if errors:
        report['owner_cleanup_error'] = '; '.join(errors)


def own_bootstrap(child, record, clock, stopping, lineage):
    """Kill before sole-owner wait; never signal after reap or renew the epoch."""
    selector = None
    expired = False
    kill_error = wait_error = failure = None
    verified = False
    absence_error = None
    absence_checks = 0
    finished = None
    try:
        write_bootstrap_record(record.with_suffix('.started.json'), {
            'pid': child.pid, 'owner_pid': lineage[0], 'controller_pid': lineage[1], 'bootstrap_bound': True,
            'created_monotonic': clock.created,
            'deadline_monotonic': clock.deadline})
        # Child birth/receipt/selector setup consume the original allowance too.
        allowance = clock.remaining(0.2, clock.work_deadline)
        if allowance > 0 and not stopping():
            selector = selectors.DefaultSelector()
            selector.register(sys.stdin, selectors.EVENT_READ)
        while selector is not None and not stopping():
            allowance = clock.remaining(0.2, clock.work_deadline)
            if allowance <= 0:
                break
            events = selector.select(timeout=allowance)
            if clock.remaining(0.2, clock.work_deadline) <= 0:
                break
            if events:
                os.read(sys.stdin.fileno(), 1024)
                break
        expired = clock.last >= clock.work_deadline
    except BaseException as error:
        failure = error
    finally:
        try:
            if selector is not None:
                selector.close()
        except BaseException as error:
            if failure is None:
                failure = error
        # A delayed or failed selector close cannot skip kill/reap. No successful
        # clock reading repairs an earlier rollback/nonfinite/error observation.
        clock.read()
        expired = expired or clock.last >= clock.work_deadline
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except OSError as error:
            kill_error = error.errno
        allowance = clock.remaining(5, clock.deadline)
        # If the clock itself is broken, still make the existing bounded emergency
        # reap attempt. Its timing is unproven and the receipt must fail. An intact
        # but exhausted clock gets no extra allowance beyond the original deadline.
        if clock.error is not None:
            allowance = 5
        try:
            child.wait(timeout=allowance)
        except (subprocess.TimeoutExpired, OSError) as error:
            wait_error = str(error)
        # No signal after wait: a recycled process/group must never be mutated.
        # At most ten seconds of observation, inside the same original deadline.
        absence_until = min(clock.last + 10, clock.deadline)
        for _ in range(200):
            absence_checks += 1
            try:
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                verified = True
                break
            except OSError as error:
                absence_error = error.errno
                break  # EPERM/unknown is not absence.
            allowance = clock.remaining(0.05, absence_until)
            if allowance <= 0:
                break
            time.sleep(allowance)
        finished = clock.read()
        deadline_met = clock.error is None and finished is not None and finished < clock.deadline
        reaped = child.returncode is not None
        write_bootstrap_record(record, {
            'pid': child.pid, 'owner_pid': lineage[0], 'controller_pid': lineage[1], 'returncode': child.returncode, 'escalated': False,
            'teardown_verified': verified and reaped, 'child_reaped': reaped,
            'bootstrap_bound': True, 'expired': expired,
            'kill_error': kill_error, 'wait_error': wait_error,
            'absence_error': absence_error, 'absence_checks': absence_checks,
            'clock_error': clock.error, 'deadline_met': deadline_met,
            'created_monotonic': clock.created, 'deadline_monotonic': clock.deadline,
            'finished_monotonic': finished})
    if failure is not None:
        raise failure
    # The published snapshot precedes its own I/O. A late/failed post-write clock
    # cannot retroactively change those originals, but must invalidate exit status.
    published = clock.read()
    publication_met = clock.error is None and published is not None and published < clock.deadline
    return 0 if (verified and reaped and kill_error is None and wait_error is None
                 and not expired and deadline_met and publication_met) else 1


def main():
    record = Path(sys.argv[1])
    bounded = sys.argv[2:3] == ['--bootstrap-bound']
    separator = 3 if bounded else 2
    command = sys.argv[separator + 1:]
    if sys.argv[separator] != '--' or not command:
        raise ValueError('expected result path -- command')
    stopping = False

    def stop(_number, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if bounded:
        # Ignored SIGCHLD/SA_NOCLDWAIT could release the direct-child PID before
        # our sole wait. Reset this process's disposition before child birth.
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise RuntimeError('default SIGCHLD disposition unavailable')
    created = time.monotonic()
    clock = BootstrapClock(created) if bounded else None
    lineage = (os.getpid(), os.getppid()) if bounded else None
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True)
    if bounded:
        return own_bootstrap(child, record, clock, lambda: stopping, lineage)
    selector = None
    escalated = False
    expired = False
    kill_error = None
    try:
        record.with_suffix('.started.json').write_text(json.dumps({'pid': child.pid, 'bootstrap_bound': False,
                        'created_monotonic': created,
                        'deadline_monotonic': None}) + '\n')
        selector = selectors.DefaultSelector()
        selector.register(sys.stdin, selectors.EVENT_READ)
        while not stopping and child.poll() is None:
            if selector.select(timeout=0.2):
                os.read(sys.stdin.fileno(), 1024)
                stopping = True
    finally:
        try:
            if selector is not None:
                selector.close()
        finally:
            try:
                os.killpg(child.pid, signal.SIGTERM)
            except OSError as error:
                if not isinstance(error, ProcessLookupError):
                    raise
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                escalated = True
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
            # A parent can exit while a descendant ignores TERM. Own the whole group.
            deadline = time.monotonic() + 5
            while True:
                try:
                    os.killpg(child.pid, 0)
                except ProcessLookupError:
                    break
                if time.monotonic() >= deadline:
                    escalated = True
                    os.killpg(child.pid, signal.SIGKILL)
                    break
                time.sleep(0.05)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    os.killpg(child.pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            try:
                os.killpg(child.pid, 0)
                verified = False
            except ProcessLookupError:
                verified = True
            record.write_text(json.dumps({'pid': child.pid, 'returncode': child.returncode,
                                         'escalated': escalated,
                                         'teardown_verified': verified,
                                         'bootstrap_bound': bounded, 'expired': expired,
                                         'kill_error': kill_error,
                                         'created_monotonic': created,
                                         'finished_monotonic': time.monotonic()}) + '\n')
    return 0 if verified and kill_error is None else 1


if __name__ == '__main__':
    sys.exit(main())
