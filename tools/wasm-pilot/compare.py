# SPDX-License-Identifier: BSD-3-Clause
"""Offline macOS research only. Run from repository root after build and review."""
import contextlib
import csv
import hashlib
from itertools import permutations
import os
from pathlib import Path
import platform
import select
import signal
import subprocess
import sys
import time

ROOT = Path(".tools/wasm")
GUEST = "f1c6d7c56f0a0f6f71f43e5fe1087f49ce4d824ec1c28624ef3d4451c23852ce"
ENV = {"PATH": "/opt/homebrew/bin:/usr/bin:/bin", "GOMAXPROCS": "4",
       "GOMEMLIMIT": "200MiB", "PILOT_HASH": GUEST}
END = time.monotonic() + 1800


@contextlib.contextmanager
def worker(fmt, rows, stage, path):
    env = dict(ENV, PILOT_FORMAT=fmt, PILOT_ROWS=str(rows), PILOT_STAGE=stage, PILOT_PATH=path)
    proc = subprocess.Popen([ROOT / "pilot", "-test.run=^TestPilotSample$", "-test.timeout=15m"],
                            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            start_new_session=True)
    try:
        yield proc
        proc.stdin.close()
        if proc.wait(timeout=5) or proc.stdout.read() != b"PASS\n":
            raise RuntimeError("unclean worker exit")
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
        proc.stdin.close()
        proc.stdout.close()


def sample(proc):
    if time.monotonic() + 10 > END:
        raise TimeoutError("campaign budget")
    proc.stdin.write(b"NEXT\n")
    proc.stdin.flush()
    if not select.select([proc.stdout], [], [], 10)[0]:
        raise TimeoutError("operation budget")
    result = proc.stdout.readline(128)
    if not result or not result.endswith(b"\n"):
        raise RuntimeError("missing sample")
    wall, cpu, host, child = map(int, result.split())
    if wall <= 0 or cpu < 0 or host <= 0 or child < 0 or host + child > 512 << 20:
        raise RuntimeError("invalid metrics")
    return wall, cpu, host, child


def measure(output):
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow("format rows stage mode pair path wall_ns cpu_us host_peak_B child_peak_B".split())
    for fmt in ("domains", "hosts"):
        for rows in (4096, 250001):
            for stage in ("prepare", "parse"):
                for mode in ("cold", "warm"):
                    print(fmt, rows, stage, mode, file=sys.stderr, flush=True)
                    with contextlib.ExitStack() as stack:
                        paths = ("go", "node", "wazero")
                        orders = list(permutations(paths))
                        if mode == "warm":
                            peers = {p: stack.enter_context(worker(fmt, rows, stage, p)) for p in paths}
                        for index in (range(30) if mode == "cold" else range(-5, 100)):
                            for path in orders[index % len(orders)]:
                                if mode == "cold":
                                    with worker(fmt, rows, stage, path) as proc:
                                        values = sample(proc)
                                else:
                                    values = sample(peers[path])
                                if index >= 0:
                                    writer.writerow([fmt, rows, stage, mode, index, path, *values])
                            output.flush()


if __name__ == "__main__":
    if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
        raise SystemExit("review CPU and RSS units on other hosts")
    if hashlib.sha256((ROOT / "parser.wasm").read_bytes()).hexdigest() != GUEST:
        raise SystemExit("unreviewed module")
    with (ROOT / "triples.csv").open("x") as stream:
        measure(stream)
