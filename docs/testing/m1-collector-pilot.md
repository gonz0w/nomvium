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
The [campaign analyzer](#offline-campaign-analysis) processes the same record layout with fixed memory bounds.

## Offline campaign analysis

Run the analyzer on read-only, finalized capture directories. Use the unmodified
numbered chunks written in the pilot layout. Each arm starts at slot zero.
Supply the six arms in acquisition order, followed by the separate soak. The
second pair runs with management first. Use distinct directories and retain
the original run, role, source, corpus, oracle and capture identities.

```sh
sh tools/go.sh run ./tools/m1-campaign-analysis campaign \
  "$without1" "$with1" "$with2" "$without2" "$without3" "$with3" "$soak" > campaign.jsonl
```

A single directory can be analyzed with `pilot` (2,048 slots), `arm`
(900,000) or `soak` (43,200,000) in place of `campaign`. Use a fresh output
file for each attempt. JSON Lines output includes scheduled-minute summaries,
then a completed interval with SHA-256 of the concatenated raw chunks, bytes
and file count. Compare each digest with its independently recorded capture
identity. Each summary gives the same counts and microsecond latency measures
as the offline pilot. The `groups` object holds the aggregate and eight streams.
The three `paired_latency` rows compare the p95 values of both arms for each
group. Both must be at most 20,000 µs for the absolute budget. The relative
comparison uses integer arithmetic for with-management p95 ≤ 110% of baseline.
Unavailable p95 values and a zero ratio denominator yield null for the
affected comparison.

A complete campaign produces 1,620 minute rows, seven interval rows, three
pair comparisons and a final `campaign_complete` row. Require that marker
and a successful exit before using the campaign output. A parse, coverage or
output error returns nonzero. Preserve partial output for diagnosis. Completion
certifies structural timing analysis. The analyzer reads the recorded outcome
and hashes the payload bytes. The native runner still needs independent DNS
answer verification, evidence of comparable arms, resource samples, fault
attribution, and teardown receipts to establish qualification.

| Bound | Implementation |
| --- | --- |
| Input | Read one regular chunk of at most 256 KiB at a time. Limit each interval to the file count allowed by whole-record rotation. Reject a missing numbered file, a partial record, oversized payload, inconsistent status/timing or out-of-range slot. |
| Reordering | Stage up to 1,001 slot positions. The two-second deadline spans 1,000 scheduled spacings, including a tie at the deadline. Reject duplicates, missing slots and arrivals beyond this window. Commit completed slots to their original scheduled minute. |
| Exact latency | Reuse nine histograms of 2,000,001 unsigned 32-bit counters (72,000,036 bytes) across intervals. The minute buffers hold at most 60,000 unsigned 32-bit successful durations (240,000 bytes including the aggregate). Sort those buffers and use cumulative histogram counts for whole-interval nearest ranks. |
| Output | Emit one row at a time. Keep only the preceding arm summary for comparison. The analyzer creates no intermediate capture or sort files. Process RSS also includes Go runtime, buffers, JSON encoding and executable pages. |

Exercise the complete schedule offline with the opt-in test. It streams generated
headers and placeholder payloads through the same decoder and analyzer, checks all
seven intervals and paired arm order, and keeps only temporary summary output.
This measures analysis at the full record count. Native payload sizes, storage I/O
throughput and collector pacing require an assigned host and volume.

```sh
sh tools/go.sh test -v -count=1 -run '^TestGeneratedCampaign$' ./tools/m1-campaign-analysis -args -full-campaign
```

### Compare the baseline pairs before the soak

Once all six 30-minute arms are finalized, run `baselines` to compare them
before the soak capture is available. The command accepts the same optional
capture-manifest, corpus and DNSSEC checks as `campaign`. Pass the directories
in acquisition order. For pair 2 the with-management directory comes first.

```sh
sh tools/go.sh run ./tools/m1-campaign-analysis \
  --capture-manifest "$baseline_manifest" "$baseline_manifest_sha256" \
  baselines "$without1" "$with1" "$with2" "$without2" "$without3" "$with3"
```

A complete replay covers 5,400,000 slots and emits 180 minute rows, six
interval rows, three paired latency comparisons and a final
`baselines_complete` marker. Each comparison includes the existing p95 results
for all eight streams and the aggregate, plus two checks of both arms together.

| Pair field | True when |
| --- | --- |
| `both_arms_all_sent_on_time` | Every scheduled slot in both arms was sent with zero recorded send lag. |
| `both_arms_all_recorded_ok` | Every scheduled slot in both arms was recorded as a successful reply. |

Inspect the two checks and the latency comparisons independently. For example,
a late send can produce a fast, correct reply. A false field or unavailable
p95 comparison remains visible in a completed replay. A malformed or
incomplete capture stops the replay before the affected pair comparison.
Keep the per-arm counts to identify the stream and arm responsible. Native
acceptance also needs evidence of comparable initial state, peer and resource
observations, fresh runs and the complete soak.

### Bind each capture to its interval

Pass `--capture-manifest FILE SHA256` first to check each finalized capture
against the hash independently recorded for that acquisition role. This option
works with every analysis mode and can precede the corpus or DNSSEC options.

```sh
sh tools/go.sh run ./tools/m1-campaign-analysis \
  --capture-manifest "$manifest" "$manifest_sha256" \
  campaign "$without1" "$with1" "$with2" "$without2" "$without3" "$with3" "$soak"
```

Create the manifest from the acquisition receipts. Pin the manifest SHA-256 in
the reviewed handoff before replay. Each line contains the 64 lowercase hex
digits of a capture SHA-256, two spaces and the interval role. Each capture hash
covers the raw chunk contents concatenated in numbered order. Use LF line
endings. The manifest has a 1,024-byte limit.

For a campaign, supply one line for each of `pair1_without`, `pair1_with`,
`pair2_with`, `pair2_without`, `pair3_without`, `pair3_with` and `soak`.
The manifest lines may appear in any order. For `baselines`, supply the six pair roles and omit `soak`. For an individual capture, use
one line labeled `pilot`, `arm` or `soak` to match the selected mode.

Each matched interval reports `capture_manifest_sha256` alongside its observed
`capture_sha256`. A mismatch returns nonzero and withholds the affected interval,
pair comparison and campaign completion. Earlier output, including minute rows,
can still aid diagnosis. The check establishes byte identity for the supplied
role. Independent evidence must establish who acquired the bytes, on which
target, under which conditions, and whether each run was fresh.

### Check the captured requests

Use `--check-queries` before any analyzer mode to compare every attempted
request with the [frozen reference corpus](m1-reference-corpus.md). For example:

```sh
sh tools/go.sh run ./tools/m1-campaign-analysis \
  --check-queries tools/fixtures/m1-reference/corpus.csv arm "$arm_dir"
```

This mode checks the corpus SHA-256, derives the expected question from the
scheduled slot, and reads each request from its verified record boundaries.
The UDP capture must hold one DNS message. For TCP, supply the two-byte length
prefix and exactly one message within the existing 512-byte query cap. Use this
capture convention when preparing inputs for the check. The timing pilot's
placeholder payloads remain usable in the ordinary structural analysis mode.

The check expects a recursive query with one uncompressed question, a matching
case-insensitive name, type and IN class, and one EDNS(0) OPT with DO set and
CD clear. The transaction ID and advertised UDP size may vary. The AD query
bit is optional. Option payloads are opaque and their declared lengths must fit.
These are checks of the reference workload. [DNS message and TCP formats](https://www.rfc-editor.org/rfc/rfc1035.html)
and [EDNS(0)](https://www.rfc-editor.org/rfc/rfc6891.html) define the underlying fields.

Wrong answers and timeouts still carry attempted requests and are checked.
Unsent slots carry no query bytes. A mismatch reports its slot, exits nonzero
and withholds the affected interval's completion row and the campaign marker.
On completion, `query_check` records the corpus digest and number of attempts
checked. Recorded reply classifications, actual transport and peer identity,
answer contents, DNSSEC validation and cache provenance still require
independent evidence.

### Compare successful replies with the healthy corpus

Use `--check-replies` in place of `--check-queries` for a capture with raw
reply bytes. It checks every attempted request as above. For each reply the
collector counted as successful, it checks framing, transaction ID, echoed
question, recursive reply flags, RCODE (including the EDNS extended code)
and the corpus AD bit. The answer section must contain the expected A, AAAA
or PTR data and the complete CNAME chain where applicable. Compressed names
and either alias/target RR order are supported. NXDOMAIN rows require an
empty answer and a well-formed SOA in the authority section at the expected
zone apex.

For private A, AAAA and PTR answers, the received TTL must be zero. For
private NXDOMAIN, both the SOA record TTL and its MINIMUM field must be zero.
Signed-island answers, including CNAME targets and answer-section signatures,
accept received TTLs from zero through 3,600 seconds. A signed-island negative
SOA can have an aged record TTL in that range, but its MINIMUM field must
still equal the fixture's 3,600 seconds. These rules apply to all modes that
check replies. They describe the frozen workload. Cache hit/miss counters,
authority observations and remaining TTL after warm-up need independent
evidence. [Reference workload](../milestones/M1/QUALIFICATION-PROFILE.md#reference-corpus-and-offered-load)

A mismatched success invalidates the interval. The completion row adds
`successful_replies_checked`, including zero when there were no successes.
Wrong replies, timeouts and unsent slots retain their recorded outcomes.
This mode does not reclassify them. It checks the envelope of any answer
RRSIG in the signed fixture; signature presence and cryptographic validity,
authenticated NSEC denial, native cache behavior, peer provenance and
fault-window attribution require separate evidence. [DNS message format](https://www.rfc-editor.org/rfc/rfc1035.html)
and [DNSSEC validation](https://www.rfc-editor.org/rfc/rfc4035.html) cover the relevant protocol boundaries.

### Verify signed positive answers offline

For a finalized capture, use the **public** DNSKEY anchor and its SHA-256 from
the independently reviewed fixture handoff. Supply UTC bounds that include
warm-up through the final drain, allowing for the measured peer clock offsets.
The tool accepts whole seconds in the form `2026-11-29T12:00:00Z`.

```sh
sh tools/go.sh run ./tools/m1-campaign-analysis --verify-positive-rrsigs \
  tools/fixtures/m1-reference/corpus.csv "$anchor" "$anchor_sha256" \
  "$start_utc" "$end_utc" arm "$arm_dir"
```

This mode includes the request and successful-reply checks. For each successful
positive `secure.test.` reply it requires one Ed25519 signature for each
expected single-record RRset. An alias requires both the CNAME and the target A
signature. Received data must match the corpus. Verification binds the canonical
owner, type, class and RDATA, original TTL, signer, label count, key tag and
signature validity interval. Aged TTLs up to the original 3,600 seconds are
accepted. A missing, duplicated, expired, premature or invalid signature fails
the interval. See [DNSSEC RRset verification](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.3)
and [Ed25519 for DNSSEC](https://www.rfc-editor.org/rfc/rfc8080.html).

The `positive_signatures` completion field records the anchor digest, supplied
bounds, and verified positive reply and RRset counts. It excludes unsigned
private data, failure outcomes and signed NXDOMAIN from those counts. The
UTC window must cover at least the scheduled slots and their final deadline
drain for each interval. Source receipts must bind the actual clocks and
capture to that window. Signature times use the reference fixture's Unix
epoch range up to 2106 with no serial wrap. Authenticated denial of the
queried name and wildcard, cache provenance, and native validation still
require independent observations.

### Verify signed NXDOMAIN replies offline

Use `--verify-reference-rrsigs` in place of `--verify-positive-rrsigs` in the
command above to also check successful signed NXDOMAIN replies. It uses the
same pinned public DNSKEY, UTC bounds and positive-answer checks.

The frozen zone's first NSEC runs from `secure.test.` to
`aliasload01.secure.test.`. Each of the 16 scheduled absent names is a direct
child of the apex and falls strictly inside this interval, as does
`*.secure.test.`. The analyzer requires the apex NSEC, its exact next name
and type bitmap, the fixture SOA, and a valid signature on each RRset in the
authority section. Record order can vary and the SOA names may be compressed.
This check is specific to the reference zone and corpus.
[DNSSEC authenticated denial](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.4)

An interval completion adds `signed_nxdomain_replies_verified`. A zero means
the interval contained no successful signed NXDOMAIN reply. Check that count
against the offered schedule and outcomes. The positive counts retain their
existing meanings. Missing or inconsistent denial evidence fails the interval.
Native resolver validation, cache provenance and faults still require run evidence.

## Storage for a candidate run

The maximum record uses 4,625 bytes. Even with whole-record rotation, at least
56 such records fit per chunk. The projection reserves a full 256 KiB per
possible chunk plus 25% margin and rounds each interval separately.

| Interval | Slots | Maximum raw capture including headers | Possible files | Proposed capture reservation |
| --- | ---: | ---: | ---: | ---: |
| One 30-minute arm | 900,000 | 4,162,500,000 B | 16,072 | 5,266,472,960 B |
| Three paired comparisons | 5,400,000 | 24,975,000,000 B | 96,432 | 31,598,837,760 B |
| 24-hour soak | 43,200,000 | 199,800,000,000 B | 771,429 | 252,781,854,720 B |
| Three paired comparisons and soak | 48,600,000 | 224,775,000,000 B | 867,861 | 284,380,692,480 B |

Calculate the reservation for the captures you will keep together. Choose
`arm`, `baselines` (all six arms), `soak` or `campaign` (six arms and the soak).
Supply the additional bytes and file nodes for the whole selection. Use two
zeros to inspect the capture-only estimate while the other allowances are pending.

```sh
.tools/venv/bin/python3 tools/m1_collector_pilot.py plan baselines "$extra_bytes" "$extra_files"
```

The planner prints JSON with the capture estimate, supplied allowances and
the resulting `required_bytes` and `required_files`. It performs arithmetic
without creating captures or inspecting a mount.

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

For the capacity command, use the planner’s `required_bytes` and
`required_files` after reviewing the allowances for telemetry, indexes,
directories, failures and recovery. Supply the exact absolute mount point. The probe opens the directory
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
