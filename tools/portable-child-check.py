#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run trusted portable checks and independently audit registered startup children.

Positive signals target only this runner's unreaped direct launch session. Ledger
PID/group operations are observations only; an uncertain/reused identity fails.
This is not an all-descendant registry or a native/SIGSTOP guardian.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time


def ledger_targets(events):
    registered, terminal, targets = {}, set(), set()
    for event in events:
        identity, kind = event['ID'], event['Event']
        if kind in ('registered', 'session-suite-registered'):
            if identity in registered:
                raise ValueError('duplicate child registration')
            registered[identity] = event
        elif kind in ('terminal', 'not-started', 'terminal-unproven', 'session-suite-terminal'):
            if identity in terminal:
                raise ValueError('duplicate terminal child receipt')
            terminal.add(identity)
            if kind == 'terminal-unproven' or kind in ('terminal', 'session-suite-terminal') and not event['Absent']:
                raise ValueError('unproven child terminal receipt')
            if kind == 'terminal' and event['WaitOwner'] == 'fixture' and not event['Reaped']:
                raise ValueError('unproven fixture sole wait')
        elif kind not in ('started', 'descendant', 'session-started', 'guardian-started', 'descendant-intent'):
            raise ValueError('unknown child event')
        if event['PID']:
            if event['PID'] <= 1 or event['Group'] <= 1:
                raise ValueError('invalid child/group identity')
            targets.add((event['PID'], event['Group']))
    if not terminal <= registered.keys() or any(e['ID'] not in registered for e in events):
        raise ValueError('unregistered child event')
    if terminal != registered.keys():
        raise ValueError('registered child lacks terminal receipt')
    return sorted(targets), len(registered)


def absent(pid, group):
    def missing(target):
        try:
            os.kill(target, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        return False
    return missing(pid) and missing(-group)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seconds', type=int, default=300)
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ['--'] else args.command
    if not command or not 1 <= args.seconds <= 600:
        parser.error('trusted command and deadline in 1..600 seconds required')
    args.evidence.mkdir(mode=0o700)  # Exclusive; retain previous failures.
    ledger, log = args.evidence/'children.jsonl', args.evidence/'command.log'
    ledger.touch(mode=0o600, exist_ok=False)
    env = dict(os.environ, NOMVIUM_TEST_CHILD_LEDGER=str(ledger.resolve()))
    cancelled = []
    # Handlers only set a flag: never interrupt the waitpid-to-reservation
    # bookkeeping and never infer ownership from a later ps/PID lookup.
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda number, frame: cancelled.append(number) if not cancelled else None)
    began = time.monotonic()
    timed_out, killed, status = False, False, None
    with log.open('xb') as output:
        child = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT,
                                 env=env, start_new_session=True)
        deadline = began+args.seconds
        while status is None:
            pid, raw = os.waitpid(child.pid, os.WNOHANG)
            if pid:
                status = raw
                break  # No positive signal after consuming the sole wait.
            if time.monotonic() >= deadline or cancelled:
                timed_out = not cancelled
                # Our unreaped direct child still reserves this session ID.
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                    killed = True
                except ProcessLookupError:
                    pass
                deadline = time.monotonic()+5
                while time.monotonic() < deadline:
                    pid, raw = os.waitpid(child.pid, os.WNOHANG)
                    if pid:
                        status = raw
                        break
                    time.sleep(.02)
                break
            time.sleep(.02)
        child.returncode = os.waitstatus_to_exitcode(status) if status is not None else None
    events, parse_error, targets, count = [], None, [], 0
    try:
        if ledger.stat().st_size > 4 << 20:
            raise ValueError('child ledger exceeds four MiB')
        for line in ledger.read_text().splitlines():
            events.append(json.loads(line))
        targets, count = ledger_targets(events)
    except (ValueError, KeyError, TypeError) as error:
        parse_error = str(error)
        # Retain/audit known positive identities even when a terminal receipt is
        # missing. Observation cannot authorize cleanup of a detached PID.
        targets = sorted({(e['PID'], e['Group']) for e in events
                          if isinstance(e.get('PID'), int) and e['PID'] > 1
                          and isinstance(e.get('Group'), int) and e['Group'] > 1})
    lifetime = max([e.get('LifetimeSeconds', 0) for e in events]+[10])
    until = time.monotonic()+min(lifetime+2, 42)  # Fixed portable guardian profiles.
    observations = []
    while True:
        observations = [{'pid': pid, 'group': group, 'absent': absent(pid, group)}
                        for pid, group in targets]
        if all(e['absent'] for e in observations) or time.monotonic() >= until:
            break
        time.sleep(.02)
    launcher_absent = absent(child.pid, child.pid)
    result = dict(command=command, seconds=round(time.monotonic()-began, 3),
                  returncode=child.returncode, timed_out=timed_out,
                  cancelled=cancelled, owned_launcher_kill_sent=killed,
                  owned_launcher_reaped=status is not None,
                  owned_launcher_pid_and_group_absent=launcher_absent,
                  registered_children=count, ledger_error=parse_error,
                  registered_child_observations=observations,
                  scope='Registered portable startup/session/guardian fixtures; no native qualification or unrelated process audit.',
                  ledger_sha256=hashlib.sha256(ledger.read_bytes()).hexdigest(),
                  log_sha256=hashlib.sha256(log.read_bytes()).hexdigest())
    (args.evidence/'result.json').write_text(json.dumps(result, indent=2)+'\n')
    summary = {key: value for key, value in result.items() if key != 'registered_child_observations'}
    summary['observed_targets'] = len(observations)
    summary['all_recorded_targets_absent'] = all(e['absent'] for e in observations)
    print(json.dumps(summary, indent=2), flush=True)
    ok = (child.returncode == 0 and not timed_out and not cancelled and status is not None
          and launcher_absent and parse_error is None
          and all(e['absent'] for e in observations))
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
