# SPDX-License-Identifier: BSD-3-Clause
"""Check the frozen two- or three-path design and render descriptive statistics."""
import csv
from itertools import permutations, product
from math import ceil
from statistics import median
import sys

groups = {}
with open(sys.argv[1], newline="") as stream:
    for row in csv.DictReader(stream):
        key = tuple(row[name] for name in ("format", "rows", "stage", "mode"))
        wall, cpu, host, child = (int(row[k]) for k in ("wall_ns", "cpu_us", "host_peak_B", "child_peak_B"))
        if not (0 < wall <= 10**10 and cpu >= 0 and host > 0 and child >= 0 and host+child <= 512 << 20):
            raise ValueError("sample outside limits")
        if (row["path"] in ("node", "wasm")) != (child > 0):
            raise ValueError("worker peak missing or unexpected")
        groups.setdefault(key, []).append((int(row["pair"]), row["path"], wall, cpu, host+child))

variants = {s[1] for samples in groups.values() for s in samples}
if variants == {"go", "wasm"}:
    paths = ("go", "wasm")
elif variants == {"go", "node", "wazero"}:
    paths = ("go", "node", "wazero")
else:
    raise ValueError("unexpected comparison paths")
print("| Format | Rows | Stage | Start | Path | Median ms | p95 ms | M rows/s | Median CPU ms | Peak MiB |")
print("|---|---:|---|---|---|---:|---:|---:|---:|---:|")
for key in product(("domains", "hosts"), ("4096", "250001"), ("prepare", "parse"), ("cold", "warm")):
    samples = groups.pop(key)
    cold = key[3] == "cold"
    orders = list(permutations(paths))
    if len(paths) == 2 and not cold:
        orders.reverse()  # Original two-path campaign alternated through warmup.
    expected = [(i, path) for i in range(30 if cold else 100)
                for path in orders[i % len(orders)]]
    if [s[:2] for s in samples] != expected:
        raise ValueError(f"missing, repeated or out-of-order sample in {key}")
    for path in paths:
        wall, cpu, rss = zip(*(s[2:] for s in samples if s[1] == path))
        ms = median(wall) / 1e6
        tail = sorted(wall)[ceil(.95 * len(wall))-1] / 1e6
        print(f"| {' | '.join(key)} | {path} | {ms:.3f} | {tail:.3f} | "
              f"{int(key[1])/ms/1000:.3f} | {median(cpu)/1000:.3f} | {max(rss)/2**20:.1f} |")
if groups:
    raise ValueError("unexpected case")
