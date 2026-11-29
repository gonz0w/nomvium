# M1 collector sizing pilot

The pilot measures the host-side cost of retaining an outcome and its exact
input bytes for every scheduled request. It exercises the frozen 500-QPS
schedule using the [reference corpus](m1-reference-corpus.md).
Run it from the repository root:

```sh
.tools/venv/bin/python3 tools/m1_collector_pilot.py
```

The command checks the ordinary storage budget, creates a private directory
under `.tools`, and runs two fixed cases. Its inputs are synthetic byte strings.
Attempted queries identify the scheduled slot, transport, name and RR type.
The generated replies exercise byte lengths and retention. Status and request timings come from the case. The mixed replay paces terminal
events against a monotonic clock and records the maximum host delivery lag and
how many exceed one 2 ms slot. The maximum case writes at collector speed.
Elapsed times include writes, sync and readback.
The program opens no network connections.

| Pilot limit | Value and failure behavior |
| --- | --- |
| Scheduled duration | Each case has 2,048 slots spaced 2 ms apart (4.096 seconds of offered schedule). Drain through the final slot's two-second deadline. Collection and verification of both cases share a 30-second wall timer after preflight. |
| Outstanding work | At most 1,000 requests. Retire completions due at or before each new slot before admitting it. Capacity exhaustion invalidates the case. Writes are synchronous, with one chunk buffer and no output queue. |
| Retained bytes | Up to 512 query bytes and 4,096 response bytes per outcome, plus a 17-byte header. An oversized capture invalidates the collection. A native runner would need to retain evidence of the observed excess and reject the run if the declared bound is insufficient. |
| Files and disk | Rotate before a complete record crosses 256 KiB. Limit each case to 10 MiB of logical record data. Both cases together write at most 20 MiB, plus filesystem overhead. Use the repository storage preflight for actual allocation and reserve. |
| Memory | At most 1,000 retained queries (512,000 payload bytes), one chunk writer and bounded chunk reads, and fixed-size structures for the 2,048 pilot slots. Reject a completed run if the process RSS high-water mark exceeds 96 MiB. RSS includes interpreter and allocator overhead. This acceptance check measures peak RSS after collection. |

The header preserves slot identity, send lag or an unsent sentinel, terminal
time relative to the scheduled slot, outcome and both byte lengths. The slot
indexes the corpus and transport deterministically. Capture bodies follow the
header in completion order. On readback the pilot requires each slot exactly
once, checks its expected timing and status, and compares the full query and
reply bytes. This format is local to the pilot.

The mixed case includes out-of-order successes, late sends, wrong answers,
timeouts and unsent slots across all eight streams. The maximum case holds each
512-byte query until 1 microsecond before its deadline and supplies a 4,096-byte
reply. Each chunk is flushed, synced and closed before readback. On failure stderr reports an invalid result, reason and retained directory.
On success JSON on stdout
reports both cases, counts, a capture digest, logical and allocated bytes, peak
pending requests, RSS and elapsed write/sync/readback time. Keep the compact
receipt with its source and corpus identities. After successful readback the
pilot removes its own generated files. Failure returns nonzero. The directory
named on stderr retains available partial bytes for the run owner to inspect.

## Timing in the offline receipt

After readback has verified every slot, `cases.<case>.synthetic_timing` reports
the whole case and each scheduled minute. Each interval gives its first slot
and exclusive end, an aggregate, and all eight transport/class streams. At
500 slots/s, slot 30,000 starts minute 1. A timeout or reply belongs to the
minute and stream of its scheduled slot, even if it completes later. Each
2,048-slot pilot case covers only the first 4.096 seconds of minute 0.

| Field | Meaning |
| --- | --- |
| `scheduled`, `attempted`, `replies` | All due slots, all sends including timeouts, and replies including wrong answers, respectively. |
| `ok`, `wrong`, `timeout`, `unsent` | Mutually exclusive outcomes that sum to the scheduled count. |
| `late_sent`, `max_send_lag_us` | Count of attempts with positive modeled send lag and largest attempted lag in microseconds. The maximum is null when there were no attempts. |
| `successful_latency_us` | Nearest-rank p50, p95, p99 and maximum time from scheduled slot to correct reply, including the wait to send. Null when there were no successes. |

The aggregate uses every successful sample directly. The modeled latencies and
outcomes exercise the accounting rules. The separate `paced_delivery` fields
measure elapsed host time during replay. Native comparisons still require
independent answer validation, three matched pairs, and evidence of healthy
and fault intervals. The pilot keeps a fixed table of 2,048 records in memory.
A full campaign requires separately bounded analysis.

## Storage for a candidate run

The maximum record uses 4,625 bytes. Even with whole-record rotation, at least
56 such records fit per chunk. The projection reserves a full 256 KiB per
possible chunk plus 25% margin and rounds each interval separately.

| Interval | Slots | Maximum raw capture including headers | Possible files | Proposed capture reservation |
| --- | ---: | ---: | ---: | ---: |
| One 30-minute arm | 900,000 | 4,162,500,000 B | 16,072 | 5,266,472,960 B |
| 24-hour soak | 43,200,000 | 199,800,000,000 B | 771,429 | 252,781,854,720 B |
| Three paired comparisons and soak | 48,600,000 | 224,775,000,000 B | 867,861 | 284,380,692,480 B |

The steady maximum stream is 2,312,500 capture bytes/s. A native runner design
needs a dedicated collector volume outside the DUT with sufficient byte and
file capacity. Reserve resource samples, other peer observations, logs,
warm-up and failure evidence, indexes and filesystem recovery space separately.
These estimates exceed the ordinary 20 GB local budget. Reading the arithmetic
or running the pilot does not allocate the projected volume.

Before qualifying a run, exercise actual signed answers (including denials),
TCP framing and faults against the selected per-message bounds. Measure
sustained pacing, sync latency, memory, collector throughput and teardown on the
selected host and volume. A blocked write or unsent slot must remain visible
even when the DUT is healthy. The runner design must also account for those
observations, fault windows and the independent oracle before native admission
under the [M1 profile](../milestones/M1/QUALIFICATION-PROFILE.md).

## OpenBSD collector preflight

After assignment, use the dedicated collector host and volume identified in the
reviewed handoff. Run the development binary built by `make go-check` as the
collector account on the matching OpenBSD/amd64 host. Keep the source revision,
binary hash, host OS/architecture, volume identity and capture time with the
two JSON receipts in the private run record.

```sh
./m1-collector-check-openbsd-amd64 capacity "$collector_mount" "$required_bytes" "$required_files"
./m1-collector-check-openbsd-amd64 pace
```

For the capacity command, choose the interval or retained campaign from the
table. Set `required_bytes` to its proposed capture reservation plus the
reviewed allowance for telemetry, indexes, directories, failures and recovery.
Set `required_files` to the possible file count plus the corresponding extra
file nodes. Supply the exact absolute mount point. The probe opens the directory
read-only and checks the mount name on the held descriptor so a missing mount
cannot silently substitute its parent. It compares the two supplied totals with
non-root available blocks (in filesystem block-size units) and file nodes.
A read-only mount or a shortfall yields a receipt and a nonzero exit. An unusable
counter or ambiguous mount yields an error. Check collector-account access,
applicable quota headroom and competing allocations separately. A snapshot
reserves no space. See [OpenBSD fstatfs(2)](https://man.openbsd.org/OpenBSD-8.0/statfs.2).

The pacing command observes 2,048 absolute monotonic deadlines spaced 2 ms
apart. Each array entry covers 256 slots in reference stream order (cached,
private for each of UDP4, UDP6, TCP4 and TCP6). Each reports the maximum
observation lag in nanoseconds and how many slots had already expired when
observed (lag at least 2 ms). A stall preserves all original deadlines. The
probe performs no network or capture I/O during that interval. Its exit status
indicates receipt completion. Use the counts to investigate scheduling stalls.
Measuring sustained offered traffic, write/sync throughput and lag together
on the selected collector still requires the native runner pilot.
