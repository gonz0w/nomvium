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


def readback(directory, chunks, case, classes):
    """Check on-disk boundaries, exact slot coverage and complete byte payloads."""
    seen = bytearray(COUNT)
    counts = Counter()
    total = allocated = largest = late = 0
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
            if slot >= COUNT or seen[slot]:
                raise ValueError("unexpected or duplicate slot")
            if (status, sent, ended, qlen, rlen) != model(case, slot):
                raise ValueError("outcome/timing/length mismatch")
            if (data[offset:offset+qlen] != question(classes, slot, qlen) or
                    data[offset+qlen:offset+qlen+rlen] != payload(slot, rlen, b"R")):
                raise ValueError("incomplete or corrupt payload")
            offset += qlen + rlen
            seen[slot] = 1
            counts[NAMES[status]] += 1
            late += sent not in (0, NO_SEND)
    if not all(seen):
        raise ValueError("missing scheduled slot")
    return dict(outcomes=dict(counts), late_sent=late, capture_bytes=total,
                allocated_file_bytes=allocated, chunks=chunks, largest_chunk=largest,
                capture_sha256=digest.hexdigest())


def storage_plan(slots):
    # Rotation occurs only when the next whole record cannot fit.
    per_chunk = CHUNK // MAX_RECORD
    files = (slots + per_chunk - 1) // per_chunk
    # Reserve whole chunks, including unused space, plus a 25% planning margin.
    return dict(slots=slots, max_capture_bytes=slots * MAX_RECORD, max_files=files,
                proposed_capture_reserve_bytes=(files * CHUNK * 5 + 3) // 4)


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
    campaign = 6 * arm["proposed_capture_reserve_bytes"] + soak["proposed_capture_reserve_bytes"]
    return dict(cases=results, peak_process_rss_bytes=rss_bytes,
                corpus_sha256=hashlib.sha256(CORPUS.read_bytes()).hexdigest(),
                arm=arm, soak=soak, paired_arms_and_soak_reserve_bytes=campaign)


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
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
