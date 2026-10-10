# Unbound UDP reply processing and timeout evidence

Status: Research evidence and proposed diagnostic. Reviewed 2026-10-10.
Related: [M1 scope](../milestones/M1/README.md),
[retained resolver failures](../testing/native-lab.md#limits-and-next-evidence),
[socket exchange analysis](../testing/native-lab.md#retrospective-socket-exchange-analysis).
This review adds no native run, resolver fix, timeout policy or backend acceptance.

## Pinned source and native boundary

Upstream annotated tag `release-1.26.1`, object
`343a5b81f9803199364f440ebe2fc3195efda25d`, resolves to commit
`13b6717f1716810523ffb60f971a6c9c5e8ce127`.
The ignored `.tools/unbound-timeout-sources.json` records ten decoded files,
lengths, verified Git blob hashes and SHA-256 values. Its SHA-256 is
`8b6c1778ac1ea0e4a01c62d4d2a10d385030b280bd7f749c6c569904158b0350`.
This is a retrieval/integrity receipt; the upstream tag signature was not verified.

| Reviewed file | Git blob | Decoded SHA-256 |
|---|---|---|
| [outside_network.c](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/services/outside_network.c) | `0f22c920f478aa9a2cafeaecb0872533c24b5971` | `2beea5f6b6d951d27db4a3e39e77e37923677ee89be3ffd0f3e62fa5cb3e86b2` |
| [netevent.c](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/util/netevent.c) | `47e7c4b7804581da0ad2f367ace3fc65f0a9a9da` | `5740792d1f019b678584641228e8c2b37e6ba4b7611d4ba6aa0436941ec3f486` |
| [ub_event.c](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/util/ub_event.c) | `9133d446cbd3c2fbc8ddd107b60f06ddbb42d410` | `b114b68b6062e21c86903bffbfb1a68205df2ad97c544e0443e0ad2d18b81141` |
| [worker.c](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/daemon/worker.c) | `8cfc776c6a54739861c7e2a12706fa3704918a76` | `dfae24317133d5c4544cf24842fd634135596ddfbcb9d32eabf2939235ca3a30` |
| [mesh.c](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/services/mesh.c) | `04dedd3296fa38aacc8f55363843b2998e0aff79` | `dc822f5dae4924c768387b0b0228158b933464a5f2a2c8bc310f436558d9b838` |
| [iterator.c](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/iterator/iterator.c) | `cadb95ebd0ab33093f303b2bfe96e0bb3c9f5542` | `2b07067e14728c428fa7426096fce3f92e4bef735620463f2653992a62e31eb0` |
| [log.c](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/util/log.c) | `f2beafc873392759eb69c90785ae11cb5056441c` | `39022452a119eb780a05dcca9b64a11bb6ee5a9cc03c1ec432d58e9844917a49` |

The retained patched OpenBSD 7.9 AMD64 build reports Unbound 1.26.1,
`pluggable-libevent 1.4.15-stable` using kqueue, and a configure line selecting
`--with-libevent=/usr` and `--without-pthreads`. These are existing native build
receipts, including run `55ce95bc-d3f4-4db8-900d-14a293f2ec91`; no new capability
is established here. The version match does not establish that OpenBSD's binary,
local patches, event library or compilation choices equal this upstream source.
Do not substitute upstream's mini-event implementation for the observed backend.

The subsequent [OpenBSD build-lineage review](unbound-build-lineage.md) reconstructs
the signed release plus patch 023 and finds all ten reviewed files byte-identical
to those vendor copies. The patch also matches the tested binary archive's embedded
patch. Subsequent native source authentication, private compilation and a
[stock/rebuilt functional control](../testing/native-lab.md#private-stockrebuilt-serving-comparison)
have retained evidence, including matched active modules and resolved library hashes.
This does not establish byte reproducibility or production confinement.

## What each stage establishes

| Stage | Supported observation | Evidence still needed |
|---|---|---|
| Packet capture | The fixture peer emitted the matching packet on loopback. | Delivery to the correct resolver socket and process. |
| Successful socket read | The exact bytes were copied to the process in an observed FD lifetime. | Pending-query match, accepted reply and callback outcome. |
| Pending-query match | Reply ID/address and communication point match a live pending request. | Its timer cancellation and subsequent query processing. |
| Service/worker callback | An identified query receives an explicit callback error or reply. | Iterator parsing, validation, retry and final result. |
| Iterator error/cache decision | The query produced or cached an error. | Why the earlier event or usable response was absent. |

The UDP read callback updates cached event-base time before its receive loop,
calls nonblocking `recvfrom`, then invokes the communication callback. A loop can
process multiple datagrams; this cached time is not a fresh timestamp for every
subsequent instruction
([netevent.c, lines 1142–1212](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/util/netevent.c#L1142-L1212)).
The libevent branch refreshes that cached time with `gettimeofday`
([ub_event.c, lines 507–523](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/util/ub_event.c#L507-L523)).

`outnet_udp_cb` looks up the pending query by DNS ID and remote address, then
checks that the communication point matches. Missing entries and wrong ports are
dropped. Only after these checks does it disable the pending timer, remove the
tree entry and invoke the pending callback
([outside_network.c, lines 1528–1606](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/services/outside_network.c#L1528-L1606)).
Thus a matching capture/read cannot establish query acceptance. Diagnostic work
also occurs before cancellation; its presence does not establish that it blocked.

There are several distinct timers. A zero-delay serviced-query timer schedules
the first network action; it is not the pending UDP response timer
([outside_network.c, lines 2675–2766](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/services/outside_network.c#L2675-L2766)).
`serviced_udp_send` obtains a per-attempt RTT, records cached send time and logs
the requested timeout before creating/sending the pending request. The pending
timer is armed after the UDP send, not at the preceding log's timestamp
([timeout selection](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/services/outside_network.c#L2992-L3020),
[send and timer arm](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/services/outside_network.c#L2281-L2321)).
The generic timer wrapper invokes the registered callback after updating cached
time; its event operations delegate to libevent in the observed backend branch
([netevent.c, lines 7120–7163](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/util/netevent.c#L7120-L7163),
[ub_event.c, lines 445–470](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/util/ub_event.c#L445-L470)).
These wrappers do not establish which event wins when read readiness and a
timeout are both pending; the actual native event library must be considered.

`pending_udp_timer_cb` logs `timeout udp` and invokes the pending callback with
`NETEVENT_TIMEOUT`. Its optional delay-close timer retains the socket afterward;
it does not extend the failed query's answer deadline
([outside_network.c, lines 1636–1671](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/services/outside_network.c#L1636-L1671)).
The serviced callback can perform EDNS fallback or propagate the error, while
successful replies can require EDNS handling or TCP fallback
([outside_network.c, lines 3351–3494](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/services/outside_network.c#L3351-L3494)).
Per-pending retry/fallback behavior is distinct from iterator target attempts
governed by `outbound-msg-retry`; a configured retry count cannot identify how
many UDP timer firings occurred.

The worker can turn a received but invalid DNS header into `NETEVENT_TIMEOUT`.
The mesh converts several non-success errors into `module_event_noreply`
([worker.c, lines 244–275](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/daemon/worker.c#L244-L275),
[mesh.c, lines 955–966](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/services/mesh.c#L955-L966)).
The iterator's missing-response branch logs `query response was timeout`.
Earlier allocation, parsing, EDNS or scrubbing failure paths can also leave the
response absent; that phrase alone is not a pending-timer firing receipt
([missing response](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/iterator/iterator.c#L3166-L3186),
[response processing](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/iterator/iterator.c#L4355-L4477)).
Final error diagnostics distinguish parse/scrub failures in their counters, but
do not expose the original pending timer identity
([iterator.c, lines 631–656](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/iterator/iterator.c#L631-L656)).
Error caching can amplify one failed resolution into many client SERVFAILs;
query-error counts therefore cannot count independent upstream failures
([iterator.c, lines 296–363](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/iterator/iterator.c#L296-L363)).

File/stderr logging calls formatted output synchronously. A separately opened
logfile uses line buffering on the non-Windows path. The explicit per-message
`fflush` calls in this file are Windows-only; do not infer an OpenBSD flush
operation from them
([log setup](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/util/log.c#L139-L160),
[message output](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/util/log.c#L228-L330)).
Formatting, writes and scheduling can affect the observed workload. A syscall
duration includes tracing/scheduling effects and is not proof of file blocking.

## Retrospective observations from the failed run

The unchanged historical verbosity-4 log has SHA-256
`67cb3d22459c6f7ab68133c0e99c72e506c62b8913e6726e5df20e53c8c495cf`,
from run `da0e86b9-21bc-4676-af4c-971b216a181b`, native execution
`c6c96f14c432814772487c60a6812f212b3e5eb4`, tree
`95e58bf2b676194a4e515ea5f392dfb54641aa6c`.
Its overall failed report, 460 SERVFAIL replies and failed log-volume gate remain.

| Reported preceding RTT, ms | `timeout udp` line | Iterator no-reply line | Error-cache store line | Final SERVFAIL reason line |
|---|---|---|---|---|
| 134 | 84079 | 84083 | 84097 | 84105 |
| 50 | 140949 | 140953 | 140967 | 140975 |
| 50 | 156162 | 156166 | 156180 | 156188 |

Each bounded log window also contains serviced/worker callbacks and the iterator's
missing-response message, in that order. None contains the bad-header, packet-parse
error or received-UDP-reply messages searched by this review. These are positive
log observations consistent with a timeout callback path; absence of another log
does not prove the socket was unread or uniquely join a timer to a pending query.
The preceding 134/50/50 ms values remain unjoined timer-selection logs. Second
resolution timestamps cannot measure callback delay or timer lateness.

Separate ignored `.tools/unbound-timeout-historical-paths.json` has SHA-256
`5b8990f5b3a17a3e6fed4c57fbb67f2601b2f0fccb02eef863094bf3dc54a3c7`.
It binds the line observations to the original log/report, earlier timer analysis
and pinned source receipt. It neither rewrites those artifacts nor upgrades the
33 successful socket exchanges into a failure reproduction. No timer, scheduler,
logging or daemon-defect cause is established.

## Proposed bounded diagnostic

First check whether OpenBSD base facilities can record correlated user-space
boundaries in an owned disposable process. OpenBSD 7.9
[`utrace(2)`](https://man.openbsd.org/OpenBSD-7.9/utrace.2) supports labeled user
records in a kernel trace; [`ktrace(1)`](https://man.openbsd.org/OpenBSD-7.9/ktrace.1)
can select user, syscall and I/O points together. This is documented capability,
with a subsequently passed
[standalone confined native capability](../testing/native-lab.md#standalone-confined-user-trace-capability).
That separate run does not instrument Unbound. Later source/build/serving evidence
provides the narrow matched control; resolver probes remain pending.
Preserve PID/thread headers in the full
[`kdump(1)`](https://man.openbsd.org/OpenBSD-7.9/kdump.1) decode; its label-only
`-u` output omits headers and cannot independently establish process ownership.

A later instrumented resolver remains a research binary. Before building it,
record the exact OpenBSD source/patch lineage, compiler, flags, linked library
identities and an uninstrumented matched build. Do not replace `/usr/sbin/unbound`
or claim the upstream tag is equivalent to that binary. Keep fixture account,
observed daemon confinement and service isolation; the standalone fixture's
`stdio` pledge does not establish the resolver's promises. A rejected tracing syscall
is an unavailable capability, not permission to weaken confinement.

Probe only the fixed public synthetic query/peer. Required observations are
pending-request lifetime and attempt, timer creation/arm/cancel/fire/delete,
UDP send/read results, ID/address/communication-point match or rejection,
service/worker error conversion, iterator parse/scrub/allocation outcome and
final error-cache decision. Distinguish the initial-send, response and delay-close
timers. Object/pointer reuse needs lifetime generations; raw addresses alone are
not stable identities. Represent callback entry and completion separately, with
sequence and monotonic time for intervals; preserve wall-clock trace/capture
timestamps as separate observations. Do not invent cross-clock offsets, infer
exact deadlines from pre-send logs, or silently omit failed probe emissions.
Define the diagnostic record format only in that fixture's implementation design.

Start with bounded positive, silent-peer and deliberately bad-reply capability
cases. Separate an actual pending-timer firing from bad-header conversion and
missing parsed response. Require a successful unique send/read/match chain and
a uniquely identified timer-error chain before running publication diagnosis.
Keep compiler/build changes, probes and tracing as separate interventions:
compare the stock binary, matched build without probes, instrumented build with
probes disabled, then enabled; reverse the enabled/disabled pair on fresh states.
Hold query corpus, retry/cache profile, log destination/verbosity and client
deadlines fixed. Timing differences do not become performance acceptance.

Use the existing disposable supervisor, loopback-only peers, one owned resolver
PID and no trace inheritance or global clearing. Begin with the existing ten-second
opening-window guard, 8 MiB binary/16 MiB decoded limits, 16 MiB resolver-log bound
and 64 MiB transport bound; add finite probe-count and record-size bounds in the
implementation design. Do not enlarge collection indefinitely to obtain a desired
failure. Failed emission, truncation, missing identities, ambiguous object reuse,
clock discontinuity or bounds invalidate coverage while retaining raw artifacts.
Clear only the private trace file on every exit and independently verify teardown.

A passing capability run only establishes instrumentation. A failing resolution
needs its own complete identity chain before attributing a missing read, unmatched
reply, late callback, parser rejection or event-dispatch decision. If no failure
is reproduced within the bound, retain that outcome and leave the original failures
unresolved. No production timeout change, error-cache workaround, M1 load/soak
qualification, M2 backend choice or personal-use acceptance follows from this plan.

The subsequent [scoped probe capability EDD](../milestones/M1/UDP-PROBE-EDD.md) and
[Test Design](../milestones/M1/UDP-PROBE-TDD.md) now define the private record format,
source placements, retirement-safe identities, library return receipts and matched
synthetic matrix. This first capability stops at worker delivery/conversion; iterator
parse/scrub/allocation and error-cache probes need a later scope before publication
failure attribution. No diagnostic patch, new native result or runtime fix is added
by the design packet.
