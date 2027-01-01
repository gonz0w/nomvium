#!/usr/bin/env python3
"""Usage: run_retained.py SUITE -- COMMAND [ARGS...], --migrate SUITE,
or --reconcile-device SUITE [--apply PLAN]"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time
import tomllib

import retention as rt
from storage_guard import allocated_bytes

PROJECT = 'nomvium'
CANCEL = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
TRUNCATED = b"\n[log truncated]\n"


def settings():
    script = Path(__file__).resolve()
    for root in script.parents:
        path = root / "retention.toml"
        if path.is_symlink():
            raise ValueError("unsafe policy path")
        if path.is_file():
            policy = tomllib.loads(path.read_text(encoding="utf-8"))
            rt.require(policy.pop("runner", None) == script.relative_to(root).as_posix(),
                       "wrong retention entry point")
            rt.validate(policy)
            rt.require(policy["keep"] == 2, "expected two completed cycles")
            rt.require(policy["peak_bytes"] >= len(TRUNCATED), "log limit cannot hold a marker")
            return root, policy
        if (root / ".git").exists():
            break
    raise ValueError("missing retention.toml")


def prepare(group, policy, *, migrate=False):
    home = Path.home()
    rt.require(home.is_absolute() and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", PROJECT),
               "invalid home or project")
    base = rt.location(home / ".temper-test-logs-v1")
    project = base / PROJECT
    for directory in (base, project):
        if not migrate:
            directory.mkdir(mode=0o700, exist_ok=True)
        rt.private_directory(directory)
    store = project / rt.digest(group)
    if not migrate and not store.exists():
        rt.create(store, policy)
    # Every checkout shares the same suite window. Account for all project suites.
    rt.require(allocated_bytes([project]) + policy["peak_bytes"] <= policy["budget_bytes"],
               "project log budget exceeded across suites")
    return store


def source(root):
    if (root / ".git").exists():
        commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
                                         timeout=10, stderr=subprocess.DEVNULL).decode().strip()
        rt.require(re.fullmatch(r"[a-f0-9]{40,64}", commit), "invalid base revision")
        return "HEAD:" + commit
    return "unversioned:runner:" + hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def stream(command, log, limit):
    """Forward both byte streams. Reap the direct child before the report closes."""
    cancelled = 0
    deadline = None
    truncated = False

    def cancel(sig, frame):
        nonlocal cancelled
        cancelled = sig

    handlers = {sig: signal.signal(sig, cancel) for sig in CANCEL}
    try:
        # Preserve the outer supervisor process group and inherited Make jobserver.
        with selectors.DefaultSelector() as streams, subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=False) as child:
            try:
                streams.register(child.stdout, selectors.EVENT_READ, sys.stdout.buffer)
                streams.register(child.stderr, selectors.EVENT_READ, sys.stderr.buffer)
                while streams.get_map() or child.poll() is None:
                    if cancelled and deadline is None:
                        child.send_signal(cancelled)
                        deadline = time.monotonic() + 2
                    if deadline is not None and time.monotonic() >= deadline:
                        child.kill()
                        break
                    if not streams.get_map():
                        time.sleep(0.05)
                        continue
                    for key, _ in streams.select(0.2):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            streams.unregister(key.fd)
                            continue
                        key.data.write(chunk)
                        key.data.flush()
                        if truncated:
                            continue
                        remaining = limit - log.tell()
                        log.write(chunk[:remaining])
                        if len(chunk) > remaining:
                            # Keep draining both pipes so the suite can finish its own cleanup.
                            log.seek(limit - len(TRUNCATED))
                            log.write(TRUNCATED)
                            truncated = True
                status = child.wait()
            except BaseException:
                child.kill()
                raise
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    if truncated:
        print("retention: log truncated at capture limit", file=sys.stderr)
        status = status or 125
    if cancelled:
        return -cancelled
    return 128 - status if status in {128 + sig for sig in (*CANCEL, signal.SIGKILL)} else status


def migrate_window(store, policy, group):
    # Rebind first. An interruption before retirement leaves a usable ledger
    # with surplus logs. Retrying takes a new preview under the directory lock.
    with rt.exclusive(store) as (root, state):
        prior = state["policy"]
        rt.require(prior in (policy, dict(policy, keep=3)), "unexpected prior policy")
        rt.capacity(root, policy)
        version = rt.ledger_version(root)
        for row in state["reports"]:
            rt.require(all(row[k] == v for k, v in group.items()), "wrong suite identity")
            if not row["retired"]:
                with (root / (row["id"] + ".log")).open("rb") as log:
                    rt.require(hashlib.file_digest(log, "sha256").hexdigest() == row["sha256"],
                               "log content changed")
        rt.inventory(root, state)
        rt.require(rt.ledger_version(root) == version, "ledger changed during migration")
        if prior != policy:
            state["policy"] = policy
            rt.save(root, state)
        plan = rt.digest(state)
    receipt = rt.retire(store, plan)
    print("retention", json.dumps(dict(receipt, **group, previous_keep=prior["keep"],
                                      keep=policy["keep"])), file=sys.stderr)
    return 0


def reconcile_device(store, policy, group, apply):
    """Explicitly reconcile a device-number change without retiring any logs."""
    directory = rt.private_directory(store)
    fd = os.open(store, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rt.require(os.path.samestat(os.fstat(fd), directory), "store changed during open")
        version = rt.ledger_version(store)
        packet = json.loads((store / "cycles.json").read_bytes())
        state = packet["state"]
        rt.require(state["schema"] == 1 and rt.digest(state) == packet["checksum"],
                   "invalid report checksum or schema")
        rt.validate(state["policy"])
        rt.require(state["policy"] == policy and state["reports"], "unexpected policy or empty store")
        rt.require(isinstance(state["directory"], list) and len(state["directory"]) == 2,
                   "invalid directory identity")
        old, new = state["directory"][0], directory.st_dev
        rt.require(type(old) is int and old != new and
                   state["directory"] == [old, directory.st_ino], "expected only a device change")
        # Project the device change in memory, keeping every inode and all
        # historical identities of already retired outputs intact.
        state["directory"] = rt.identity(directory)
        for row in state["reports"]:
            rt.require(all(row[k] == v for k, v in group.items()), "wrong suite identity")
            if not row["retired"]:
                rt.require(isinstance(row["file"], list) and len(row["file"]) == 2 and
                           row["file"][0] == old, "mixed devices or invalid file identity")
                row["file"][0] = new
        rt.inventory(store, state)
        rt.capacity(store, policy)
        for row in state["reports"]:
            if row["retired"]:
                continue
            with (store / (row["id"] + ".log")).open("rb") as log:
                rt.require(rt.identity(os.fstat(log.fileno())) == row["file"] and
                           hashlib.file_digest(log, "sha256").hexdigest() == row["sha256"],
                           "log identity or content changed")
        rt.inventory(store, state)
        rt.require(rt.ledger_version(store) == version, "ledger changed during reconciliation")
        plan = rt.digest(dict(before=packet["checksum"], after=rt.digest(state), ledger=version))
        if apply is not None:
            rt.require(apply == plan, "stale device reconciliation plan")
            rt.save(store, state)
            os.fsync(fd)
        return dict(**group, previous_device=old, device=new, plan=plan, applied=apply is not None,
                    before=packet["checksum"], after=rt.digest(state), reports=len(state["reports"]),
                    held=[r["id"] for r in state["reports"] if r["hold"]])
    finally:
        os.close(fd)


def main(args):
    reconcile = (len(args) == 2 or len(args) == 4 and args[2] == "--apply") and args[0] == "--reconcile-device"
    migrate = len(args) == 2 and args[0] == "--migrate"
    if not (migrate or reconcile) and (len(args) < 3 or args[1] != "--"):
        raise ValueError(__doc__)
    suite = args[1] if migrate or reconcile else args[0]
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}", suite):
        raise ValueError(__doc__)
    root, policy = settings()
    host = os.uname()
    group = dict(suite=suite, platform=host.sysname, arch=host.machine, command=PROJECT + "/" + suite)
    store = prepare(group, policy, migrate=migrate or reconcile)
    if reconcile:
        print(json.dumps(reconcile_device(store, policy, group, args[3] if len(args) == 4 else None)))
        return 0
    if migrate:
        return migrate_window(store, policy, group)
    status = None

    def execute(log, scratch):
        nonlocal status
        status = stream(args[2:], log, policy["peak_bytes"])
        return status

    try:
        rt.run(store, execute, source=source(root), policy=policy, **group)
        preview = rt.inspect(store)
        rt.require(preview["policy"] == policy and all(
            all(r[k] == v for k, v in group.items()) for r in preview["reports"]),
            "unrecognized runner or policy")
        if preview["eligible"]:
            receipt = rt.retire(store, preview["plan"])
            print("retention", json.dumps(receipt), file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        if not status:
            raise
        print("retention stopped after a failed check, inspect the store", file=sys.stderr)
    return 128 - status if status < 0 else status


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("retention stopped:", error, file=sys.stderr)
        raise SystemExit(125)
