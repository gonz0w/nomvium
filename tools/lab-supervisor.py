# SPDX-License-Identifier: BSD-3-Clause
"""Own a disposable process group; controller EOF always initiates teardown."""
import json
import os
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path


BOOTSTRAP_VM_SECONDS = 1800
BOOTSTRAP_TEARDOWN_SECONDS = 20


def bootstrap_expired(created, now):
    if now < created:
        raise ValueError("host monotonic clock rollback")
    return now - created >= BOOTSTRAP_VM_SECONDS - BOOTSTRAP_TEARDOWN_SECONDS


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
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True)
    selector = None
    escalated = False
    expired = False
    kill_error = None
    try:
        record.with_suffix('.started.json').write_text(json.dumps({'pid': child.pid, 'bootstrap_bound': bounded,
                        'created_monotonic': created,
                        'deadline_monotonic': created + BOOTSTRAP_VM_SECONDS if bounded else None}) + '\n')
        selector = selectors.DefaultSelector()
        selector.register(sys.stdin, selectors.EVENT_READ)
        # In the bootstrap profile retain the actual direct child unreaped until
        # group teardown. Popen.poll() would release the PID reservation early.
        while not stopping and (bounded or child.poll() is None):
            if bounded and bootstrap_expired(created, time.monotonic()):
                expired = True
                break
            if selector.select(timeout=0.2):
                os.read(sys.stdin.fileno(), 1024)
                stopping = True
    finally:
        try:
            if selector is not None:
                selector.close()
        finally:
            try:
                os.killpg(child.pid, signal.SIGKILL if bounded else signal.SIGTERM)
            except OSError as error:
                if bounded:
                    # Retain a failed signal (including an already terminal child),
                    # then perform our sole wait and honest absence checks.
                    kill_error = error.errno
                elif not isinstance(error, ProcessLookupError):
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
                    if not bounded:
                        escalated = True
                        os.killpg(child.pid, signal.SIGKILL)
                    # Bootstrap's SIGKILL preceded its sole wait. Never signal a
                    # possible recycled group after terminal reap.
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
