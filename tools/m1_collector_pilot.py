# SPDX-License-Identifier: BSD-3-Clause
"""Exercise a bounded evidence collector with offline M1 schedule events."""
import argparse
from collections import Counter
import hashlib
import heapq
import json
import os
from pathlib import Path
import resource
import signal
import struct
import subprocess
import sys
import tempfile
import time

from m1_reference import CORPUS, SLOTS, load_classes, scheduled_question

COUNT = 2048
SPACING_US = 2000
DEADLINE_US = 2_000_000
PENDING = DEADLINE_US // SPACING_US
QUERY, REPLY = 512, 4096
CHUNK, CASE_BYTES = 256 * 1024, 10 * 1024**2
WALL_SECONDS, RSS_BYTES = 30, 96 * 1024**2
# Slot, attempted and terminal offsets from due (us), outcome, two lengths.
HEADER = struct.Struct("!IIIBHH")
MAX_RECORD = HEADER.size + QUERY + REPLY
NO_SEND = 0xffffffff
OK, WRONG, TIMEOUT, UNSENT = range(4)
NAMES = ("ok", "wrong", "timeout", "unsent")
ROOT = Path(__file__).resolve().parents[1]


def model(case, slot):
    """Status, send lag, terminal lag, query and reply lengths (virtual time)."""
    if case == "maximum":
        return OK, 0, DEADLINE_US - 1, QUERY, REPLY
    # Shift the pattern each round so every stream experiences every outcome.
    pattern = (slot // 8 + slot % 8) % 8
    if pattern == 0:
        return UNSENT, NO_SEND, 0, 0, 0
    if pattern == 1:
        return TIMEOUT, 0, DEADLINE_US, 64, 0
    lag = 2500 if pattern == 2 else 0
    return WRONG if pattern == 3 else OK, lag, lag + 1500 * pattern, 48 + pattern, 128 * pattern


def question(classes, slot, size):
    if not size:
        return b""
    transport, row = scheduled_question(classes, slot)
    identity = f'{slot}:{transport}:{row["qname"]}:{row["qtype"]}'.encode("ascii")
    if len(identity) > size:
        raise ValueError("synthetic query exceeds its declared size")
    return identity.ljust(size, b"Q")


def payload(slot, size, fill):
    return slot.to_bytes(4, "big") + fill * (size - 4) if size else b""


class ChunkWriter:
    def __init__(self, directory):
        self.directory = directory
        self.buffer = bytearray()
        self.total = self.chunks = 0

    def add(self, slot, sent, ended, status, query, reply):
        if len(query) > QUERY or len(reply) > REPLY:
            raise ValueError(f"slot {slot}: capture limit exceeded ({len(query)}/{len(reply)} bytes)")
        header = HEADER.pack(slot, sent, ended, status, len(query), len(reply))
        size = len(header) + len(query) + len(reply)
        if self.total + size > CASE_BYTES:
            raise ValueError("case byte limit exceeded")
        if len(self.buffer) + size > CHUNK:
            self.flush()
        self.buffer.extend(header)
        self.buffer.extend(query)
        self.buffer.extend(reply)
        self.total += size

    def flush(self):
        if not self.buffer:
            return
        with (self.directory / f"{self.chunks:04d}.bin").open("xb") as output:
            if output.write(self.buffer) != len(self.buffer):
                raise OSError("short chunk write")
            output.flush()
            os.fsync(output.fileno())
        self.chunks += 1
        self.buffer.clear()


def collect(case, writer, classes, on_completion=None):
    pending = []
    peak = 0

    def retire(until):
        while pending and pending[0][0] <= until:
            due, slot, sent, status, query, reply_len = heapq.heappop(pending)
            if on_completion is not None:
                on_completion(due)
            writer.add(slot, sent, due - slot * SPACING_US, status, query,
                       payload(slot, reply_len, b"R"))

    for slot in range(COUNT):
        due = slot * SPACING_US
        retire(due)
        status, sent, ended, qlen, rlen = model(case, slot)
        if status == UNSENT:
            if on_completion is not None:
                on_completion(due)
            writer.add(slot, sent, ended, status, b"", b"")
            continue
        if len(pending) >= PENDING:
            raise ValueError("pending-request limit exceeded")
        heapq.heappush(pending, (due + ended, slot, sent, status, question(classes, slot, qlen), rlen))
        peak = max(peak, len(pending))
    retire((COUNT - 1) * SPACING_US + DEADLINE_US)
    if pending:
        raise ValueError("incomplete deadline drain")
    writer.flush()
    return peak


def timing_counts(records):
    """Summarize verified (status, send lag, terminal lag) records in microseconds."""
    outcomes = Counter()
    durations = []
    late = 0
    max_send_lag = None
    for status, sent, ended in records:
        outcomes[status] += 1
        if status != UNSENT:
            late += sent > 0
            max_send_lag = sent if max_send_lag is None else max(max_send_lag, sent)
        if status == OK:
            durations.append(ended)  # From scheduled time, including any send delay.
    durations.sort()
    latency = None
    if durations:
        latency = {f"p{p}": durations[(len(durations) * p + 99) // 100 - 1]
                   for p in (50, 95, 99)}
        latency["max"] = durations[-1]
    return dict(scheduled=len(records), attempted=len(records) - outcomes[UNSENT],
                replies=outcomes[OK] + outcomes[WRONG], ok=outcomes[OK], wrong=outcomes[WRONG],
                timeout=outcomes[TIMEOUT], unsent=outcomes[UNSENT], late_sent=late,
                max_send_lag_us=max_send_lag, successful_latency_us=latency)


def timing_report(records, classes):
    # readback supplies one verified record per scheduled slot, in slot order.
    streams = []
    for slot in range(8):
        transport, row = scheduled_question(classes, slot)
        streams.append(f"{transport}/{row['class']}")

    def interval(first, end):
        by_stream = {name: [] for name in streams}
        for slot in range(first, end):
            by_stream[streams[slot % len(streams)]].append(records[slot])
        return dict(first_slot=first, end_slot_exclusive=end,
                    aggregate=timing_counts(records[first:end]),
                    streams={name: timing_counts(group) for name, group in by_stream.items()})

    slots_per_minute = 60_000_000 // SPACING_US
    return dict(whole=interval(0, len(records)),
                minutes=[interval(first, min(first + slots_per_minute, len(records)))
                         for first in range(0, len(records), slots_per_minute)])


def readback(directory, chunks, case, classes):
    """Check on-disk boundaries, exact slot coverage and complete byte payloads."""
    records = [None] * COUNT
    total = allocated = largest = 0
    digest = hashlib.sha256()
    if not 1 <= chunks <= storage_plan(COUNT)["max_files"]:
        raise ValueError("invalid chunk count")
    if sum(1 for _ in directory.iterdir()) != chunks:
        raise ValueError("unexpected or missing chunk")
    for i in range(chunks):
        path = directory / f"{i:04d}.bin"
        with path.open("rb") as source:
            data = source.read(CHUNK + 1)
            allocated += os.fstat(source.fileno()).st_blocks * 512
        if not 0 < len(data) <= CHUNK or total + len(data) > CASE_BYTES:
            raise ValueError("invalid chunk size")
        digest.update(data)
        total += len(data)
        largest = max(largest, len(data))
        offset = 0
        while offset < len(data):
            if len(data) - offset < HEADER.size:
                raise ValueError("partial record header")
            slot, sent, ended, status, qlen, rlen = HEADER.unpack_from(data, offset)
            offset += HEADER.size
            if slot >= COUNT or records[slot] is not None:
                raise ValueError("unexpected or duplicate slot")
            if (status, sent, ended, qlen, rlen) != model(case, slot):
                raise ValueError("outcome/timing/length mismatch")
            if (data[offset:offset+qlen] != question(classes, slot, qlen) or
                    data[offset+qlen:offset+qlen+rlen] != payload(slot, rlen, b"R")):
                raise ValueError("incomplete or corrupt payload")
            offset += qlen + rlen
            records[slot] = (status, sent, ended)
    if None in records:
        raise ValueError("missing scheduled slot")
    timing = timing_report(records, classes)
    aggregate = timing["whole"]["aggregate"]
    return dict(outcomes={name: aggregate[name] for name in NAMES if aggregate[name]},
                late_sent=aggregate["late_sent"], synthetic_timing=timing, capture_bytes=total,
                allocated_file_bytes=allocated, chunks=chunks, largest_chunk=largest,
                capture_sha256=digest.hexdigest())


def storage_plan(slots):
    # Rotation occurs only when the next whole record cannot fit.
    per_chunk = CHUNK // MAX_RECORD
    files = (slots + per_chunk - 1) // per_chunk
    # Reserve whole chunks, including unused space, plus a 25% planning margin.
    return dict(slots=slots, max_capture_bytes=slots * MAX_RECORD, max_files=files,
                proposed_capture_reserve_bytes=(files * CHUNK * 5 + 3) // 4)


# Each retained interval starts a fresh chunk even if the previous one had room.
BASELINES = ("arm",) * 6
PROFILE_INTERVALS = {"arm": ("arm",), "baselines": BASELINES,
                     "soak": ("soak",), "campaign": BASELINES + ("soak",)}


def capacity_plan(profile, extra_bytes, extra_files):
    if extra_bytes < 0 or extra_files < 0:
        raise ValueError("extra byte and file counts must be nonnegative")
    intervals = [storage_plan(SLOTS[name]) for name in PROFILE_INTERVALS[profile]]
    totals = {key: sum(interval[key] for interval in intervals) for key in intervals[0]}
    required_bytes = totals["proposed_capture_reserve_bytes"] + extra_bytes
    required_files = totals["max_files"] + extra_files
    if max(required_bytes, required_files) >= 2**64:
        raise ValueError("required total exceeds the capacity probe's uint64 range")
    return dict(profile=profile, **totals, extra_bytes=extra_bytes, extra_files=extra_files,
                required_bytes=required_bytes, required_files=required_files)


class PacedReplay:
    """Deliver mixed synthetic terminal events at their scheduled wall offsets."""
    def __init__(self):
        self.start = time.monotonic_ns()
        self.max_lag_ns = self.over_one_slot = self.events = 0

    def deliver(self, offset_us):
        target = self.start + offset_us * 1000
        now = time.monotonic_ns()
        while now < target:
            time.sleep((target - now) / 1e9)
            now = time.monotonic_ns()
        lag = now - target
        self.events += 1
        self.max_lag_ns = max(self.max_lag_ns, lag)
        self.over_one_slot += lag > SPACING_US * 1000


def run(directory):
    classes = load_classes()
    results = {}
    for case in ("mixed", "maximum"):
        start = time.monotonic()
        path = directory / case
        path.mkdir()
        writer = ChunkWriter(path)
        replay = PacedReplay() if case == "mixed" else None
        peak = collect(case, writer, classes, replay.deliver if replay else None)
        result = readback(path, writer.chunks, case, classes)
        if replay:
            result["paced_delivery"] = dict(events=replay.events, max_lag_ns=replay.max_lag_ns,
                                            more_than_one_slot_late=replay.over_one_slot)
        if result["capture_bytes"] != writer.total:
            raise ValueError("byte accounting mismatch")
        result.update(peak_pending=peak, write_sync_readback_seconds=time.monotonic()-start)
        results[case] = result
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_bytes = rss if sys.platform == "darwin" else rss * 1024
    if rss_bytes > RSS_BYTES:
        raise ValueError("process RSS high-water limit exceeded")
    arm, soak = storage_plan(SLOTS["arm"]), storage_plan(SLOTS["soak"])
    campaign = capacity_plan("campaign", 0, 0)["required_bytes"]
    return dict(cases=results, peak_process_rss_bytes=rss_bytes,
                corpus_sha256=hashlib.sha256(CORPUS.read_bytes()).hexdigest(),
                arm=arm, soak=soak, paired_arms_and_soak_reserve_bytes=campaign)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    plan = parser.add_subparsers(dest="command").add_parser(
        "plan", help="calculate capacity probe inputs without collecting data")
    plan.add_argument("profile", choices=PROFILE_INTERVALS)
    plan.add_argument("extra_bytes", type=int)
    plan.add_argument("extra_files", type=int)
    args = parser.parse_args()
    if args.command == "plan":
        try:
            result = capacity_plan(args.profile, args.extra_bytes, args.extra_files)
        except ValueError as exc:
            plan.error(str(exc))
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0

    base = ROOT / ".tools"
    subprocess.run([sys.executable, str(ROOT / "tools/storage_preflight.py")],
                   stdout=sys.stderr, check=True)
    directory = Path(tempfile.mkdtemp(prefix="m1-collector-", dir=base))
    print(f"Pilot directory: {directory}", file=sys.stderr, flush=True)

    def expired(signum, frame):
        raise TimeoutError("pilot exceeded wall-time limit")

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(WALL_SECONDS)
    try:
        result = run(directory)
    except (ValueError, OSError) as exc:
        print(json.dumps(dict(status="invalid", reason=str(exc),
                              retained_directory=str(directory))), file=sys.stderr)
        return 1
    finally:
        signal.alarm(0)
    for case, summary in result["cases"].items():
        path = directory / case
        for i in range(summary["chunks"]):
            (path / f"{i:04d}.bin").unlink()
        path.rmdir()
    directory.rmdir()
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
