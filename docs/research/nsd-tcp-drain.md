# NSD TCP retirement and the next native experiment

Status: Research evidence and proposed experiment. Reviewed 2026-10-09.
Related: [M1 scope](../milestones/M1/README.md),
[retained native connection results](../testing/native-lab.md#held-nsd-connections-and-publication-recovery).
No native run or backend decision is added by this review.

## Pinned primary evidence

The upstream `NSD_4_15_2_REL` annotated tag object
`2dc2f2376a7e47d946d1b9e457a8e3b4cf147380` resolves to commit
`6b0d95b44f987ab6ed408006629080f743c7f60e`. This matches the **version number**
in the retained NSD 4.15.2 lab receipts. It does not prove the OpenBSD binary
was built from these exact files, without local changes or different compile options.
The current online manual identifies a newer version; use the pinned source and
manual below for this review.

| File | Git blob | SHA-256 of decoded file |
|---|---|---|
| [server.c](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/server.c) | `e480c6a664e9cea40bb1dd7792b19c6245edca68` | `2f92c12cbb41477b2351831102941048b1c085991bc1d857037defa960f79ce4` |
| [ipc.c](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/ipc.c) | `f279a5011ed3c8f58698d5ba1d7cc033270fe113` | `a0dd4fe04accff8b859d2ce86ece55875f1680b9cdaebc7648028caed588e7c2` |
| [nsd.conf.5.in](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/nsd.conf.5.in) | `159a9a7397ff5af72dbd636adf56bb4c477975b0` | `9b626b37a80fd188f89548f48fb2f98ce346f53d836d349bac7e7db24be84ecb` |

The ignored `.tools/nsd-tcp-drain-sources.json` records the tag resolution,
file lengths, Git blob checks and SHA-256 values. Its SHA-256 is
`6a0bfc7628f3e923da46887fe9d661101b4081a88158006ec6c6c98e6cf611eb`.
This is a retrieval/integrity receipt, not an upstream signature attestation.

## What the source distinguishes

Reload starts replacement workers before retiring the old workers
([server.c, lines 2648–2737](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/server.c#L2648-L2737)).
The worker's actual IPC quit path calls the TCP drain routine before shutdown
([ipc.c, lines 35–96](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/ipc.c#L35-L96)).

The drain marks connections to stop further queries and caps their timers at
3,000 ms; an additional three-second timer surrounds each event-loop iteration.
This is not a guaranteed three-second total drain deadline
([server.c, lines 3845–3952](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/server.c#L3845-L3952)).
The read handler rejects another query after a prior query on a retiring connection.
The write handler can finish its current answer, then shuts down its write side
([read handler](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/server.c#L4505-L4529),
[write handler](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/server.c#L4912-L4976)).

The read path waits for a complete frame before processing it and switches to
writing before returning to read the next request
([server.c, lines 4634–4785](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/server.c#L4634-L4785)).
Consequently, a client pipeline can contain complete queries that the worker has
not consumed. The implementation also applies the configured send/receive buffer
sizes in its UDP socket path, rather than its TCP socket path
([server.c, lines 1288–1420](https://github.com/NLnetLabs/nsd/blob/6b0d95b44f987ab6ed408006629080f743c7f60e/server.c#L1288-L1420)).
Those configuration values cannot establish TCP backpressure.

The prior fixture completed a warm answer and held only 18 bytes of the next
frame. Its 64 reload-associated EOFs are consistent with this retirement path.
That is an inference from source and observed behavior, not a traced explanation
of each closure. The configured 15-second timeout does not establish a 15-second
retirement window. Preserve the failed connection gate; the result does not answer
whether a complete, processed query's unfinished answer survives publication.

## Proposed bounded native slice

First establish the instrumentation capability in the existing disposable,
patched OpenBSD fixture. Keep the native NSD build/configuration receipts and
ownership checks. Use a public synthetic `bulk.home.arpa.` AAAA RRset, bounded
to 2,000 distinct documentation addresses and a DNS response no larger than
65,535 bytes. Validate native acceptance and the entire returned RRset, including
ID, question, count, TTL, authoritative flags, duplicates and trailing bytes.
Use two generation-specific AAAA RRsets so old-worker answers are identifiable;
keep an independently queried small SOA/A record for publication generations.

Set a small client receive buffer before connecting, record its effective value
and stop client reads temporarily. Observe native TCP buffer settings without
changing kernel limits. Start with one complete request on a fresh connection.
If the server queues the entire answer, report that outcome as already completed;
do not call the paused client an unfinished server response. A separately identified
pipeline variant may use at most 64 requests to fill the connection. Classify every
request independently: some may remain unread by NSD. Do not tune or enlarge the
fixture indefinitely until the desired outcome appears.

| Evidence at the pre-control barrier | Permitted classification |
|---|---|
| Client wrote the full request; no complete server read proved | Client-sent; admission unknown |
| Server read the complete request; response construction not observed | Complete request consumed; processing completion unknown |
| Exact response frame began, but successful writes have not completed that frame | Processed query with unfinished response |
| Successful server writes already cover the entire exact response frame | Server response completed before control |

Read and write evidence must refer to the same owned worker and observed accepted
socket lifetime, with descriptor reuse distinguished. Client receipt of a response
prefix proves response construction, but does not by itself prove the server still
has unwritten bytes. Kernel write completion also does not prove remote receipt.
A write spanning the barrier has ambiguous kernel progress at that instant; do
not infer unfinished bytes solely from its later return. Require complete trace
coverage without an in-progress or unsuccessful write that could account for the
remaining frame before the barrier. Preserve such ambiguous trials separately.

Use bounded base syscall/I/O tracing of the **serving worker**, including the
socket accept, exact request reads and response write progress. Select it through
verified owned-process ancestry, before the connection; retain all recorded PIDs
and reject unrelated ones. Do not broaden tracing to the host, SSH or unrelated
services. If worker ownership or trace completeness cannot be established, retain
the attempted capability result and stop before continuity claims. A worker may
retire and be replaced: tracing an unchanged master PID cannot substitute for
tracing that connection's worker. Clear only the owned trace attachment/file on
all exits; prove worker and guest teardown independently. The existing single-PID
Unbound/UDP analyzers do not validate this NSD/TCP model.

After this capability passes, characterize status, validated single-zone
publication/reload and rejected-candidate controls, with four trials per TCP
IPv4/IPv6 transport for each of two reader-release profiles: 48 trials total.
One profile resumes reads immediately after the control and fresh-state
postcondition; the other deliberately holds reads for five additional seconds.
Record actual intervals. Deliberate delayed-reader expiration remains an error,
reported separately from the prompt-release continuity gate. Neither profile
defines a production timeout policy. Publisher crash cuts remain in their earlier
fixture; this slice need not repeat them.

Use an acknowledged client/native pre-control barrier and a post-control release
barrier, both timestamped in the guest at subsecond precision. Retain control
start/end and fresh-state observation separately. Same-second shell timestamps
cannot order the trace against publication. Preserve equal/ambiguous timestamps
as unknown ordering; invent no clock-skew allowance. Bound each connection to
15 seconds, each trace to 8 MiB binary/16 MiB decoded and the trial sequence to
eight minutes. Exceeding a bound or missing admission coverage is unqualified,
not successful continuity. Trace overhead limits any timing conclusion.

Retain partial response bytes, EOF, reset, timeout and validation failures without
query retry. Require baseline/rejection controls, a valid fresh SOA/A generation,
unchanged intended configurations and honest disk/served state. Report continuity
only for requests independently proved processed and unfinished at the barrier;
require such coverage in every prompt-release publication transport. Old-worker
answers may retain the previous generation and must be labeled accordingly.
Characterization completeness, admission coverage, held-answer continuity and
fresh recovery are separate outcomes.

Implementation must first add behavioral stream tests and host regressions for
fragmentation, truncated frames, duplicate requests, descriptor reuse, failed I/O,
ambiguous admission, missing barriers and false complete-write claims, with bounded
parser fuzzing. Run the native fixture only from a verified signed, clean source
snapshot; preserve failed attempts and original artifacts before later analysis.

No support, load/soak, XFR, concurrency, durable recovery, resolver-failure resolution
or personal-use acceptance follows from this source review or proposed experiment.
