# Bounded Unbound UDP probe capability design

Status: Draft scoped research design. Owner: Cam. Date: 2026-10-10.
Related: [M1 authorization](README.md), [requirements](PRD.md),
[parent EDD](EDD.md), [Test Design](UDP-PROBE-TDD.md),
[timeout source review](../../research/unbound-udp-timeouts.md).
This document defines the next disposable capability experiment. The portable
record/lifetime, scoped kdump-envelope and in-memory research patch checkers, plus
an isolated C emitter core, are implemented. The owned source-copy adapter has
portable, synthetic native and authenticated official-copy checks. The standalone
[native emitter default-hook capability](../../testing/native-emitter.md) has
scoped evidence. The [first partial source patch](../../testing/service-probe-placement.md)
adds service/worker/startup/shutdown placement with portable checks only. Complete
placements, native diagnostic compilation, collector/raw-trace/summary authentication,
packet correlation and native probe capability remain pending. No production patch
is adopted.

## Question and entry gate

The [native build/control Test Design](NATIVE-BUILD-CONTROL-TDD.md) specifies the
next admitted implementation slice using the unchanged cumulative patch and
[independent full-tree identities](../../research/unbound-probe-build-readiness.md).
Two native builds and no-query mode/summary controls precede serving and packet
qualification; the review packet itself supplies no native result.

Can explicit native records distinguish accepted UDP replies, pending-response
expiry and worker bad-header conversion, while preserving complete object and
callback lifetimes? Historical 25/460 SERVFAIL findings remain unresolved. This
capability must pass before a separately scoped publication-failure experiment.
Iterator parsing/scrubbing/allocation and error-cache probes belong to that later
scope; a worker callback return does not establish iterator or client completion.

The standalone confined USER capability, native source authentication/private
compilation and [stock/rebuilt functional control](../../testing/native-lab.md#private-stockrebuilt-serving-comparison)
now have retained evidence. The latter uses corrected host analysis of the complete
native collection; both original failed reports remain unchanged. Repeat source/
build identity and matched controls in the new guest rather than borrowing those
results for a different executable or probe configuration.

## Research source boundary

Use the exact [OpenBSD source inputs](../../../tools/openbsd-unbound-source.json):
release 7.9 plus authenticated official patch 023. After installed-key verification
and unchanged private compilation, create a separate instrumented tree/object root.
Keep the complete original patched tree immutable. A repository-owned research
patch has an explicit target list, pre/post file hashes and zero fuzz/offsets;
reject missing/extra targets and retain patch/compiler failures. Never patch or
replace `/usr/sbin/unbound`, install the research executable or rebuild libevent.
The official errata and the diagnostic patch have separate receipts and purposes.

The pinned source reviewed for placement is recorded below. These are file
identities, not proof of compiled paths; native configure/library evidence must
again establish the libevent branch. `util/netevent.h` is additionally inspected
for timer metadata and does not inherit the earlier upstream-equivalence claim.

| File under `usr.sbin/unbound` | SHA-256 |
|---|---|
| `services/outside_network.c` | `2beea5f6b6d951d27db4a3e39e77e37923677ee89be3ffd0f3e62fa5cb3e86b2` |
| `services/outside_network.h` | `998398413aac7ba7c73d004b911243ce431da479d7f069e5810f327ee9ace0a0` |
| `util/netevent.c` | `5740792d1f019b678584641228e8c2b37e6ba4b7611d4ba6aa0436941ec3f486` |
| `util/netevent.h` | `bfa8d9f19c6959bb2dcebbf2be6dfa0d16b5c023131d1ee0a2df07ac9c277875` |
| `util/ub_event.c` (read only) | `b114b68b6062e21c86903bffbfb1a68205df2ad97c544e0443e0ad2d18b81141` |
| `daemon/worker.c` | `dfae24317133d5c4544cf24842fd634135596ddfbcb9d32eabf2939235ca3a30` |
| `daemon/unbound.c` | `25024f8fdd8d01dc2337542cb233621fca14fc429df99069f9be44abc71ef65e` |

The diagnostic target list is the six table entries other than read-only
`util/ub_event.c`. Implement the emitter in the already compiled `util/netevent.c`
with declarations in `util/netevent.h`; add no build inputs or make-rule edits.
The wrapper and shipped configure stay unchanged. Do not add external dependencies,
function-pointer callbacks to Unbound's whitelist, resolver options or a management
API. Latch only a fixed research off/on environment value at startup, before
privilege drop; unset means off, and other values are rejected. The patched executable is identical in enabled and disabled modes.
Disabled mode skips identity allocation, clock sampling and emission. Initialize
its added fields to zero without consulting uninitialized service/timer storage.
Keep the same compiled structure changes in both modes to expose patch effects separately.

## Probe placement and lifetime safety

The [native default-hook Test Design](EMITTER-NATIVE-TDD.md) scopes
[#89](https://github.com/gonz0w/nomvium/issues/89) as the standalone core prerequisite
for [#55](https://github.com/gonz0w/nomvium/issues/55). Qualifying real clock/utrace
hooks in a confined synthetic driver cannot satisfy six-target resolver placement,
startup/shutdown wiring or matched native resolver controls.

| Boundary | Required record and caveat |
|---|---|
| `serviced_create` / `serviced_delete` | Assign a service lifetime after the copied query is validated against the fixed corpus; initialize research fields explicitly because this object uses `malloc`. Capture initial zero-delay timer setup before its arm; `sq->outnet` is not yet initialized there, so use the explicit caller context. In the shared destructor, retire the initial timer before the service, and the service before its object is freed. Retained scalar metadata must not read released regional query storage. |
| `pending_udp_query` / `pending_delete` | Assign a fresh pending lifetime per creation and an increasing attempt within its service. Record timer creation, queued/no-FD state and every early free path, including queued-packet allocation failure. A retry/fallback creates a distinct pending identity. |
| `select_ifport` / `portcomm_loweruse` | Tag each active port/communication-point binding with a fresh socket generation and its actual FD. Reuse of the communication object or integer FD is distinct from reuse of a live socket. Close only ends the tag when the last outstanding use releases the binding. |
| `randomize_and_send_udp` | Bracket `comm_point_send_udp_msg`, recording chosen DNS ID, socket generation and its Boolean return. Keep selection/send failure distinct from a sent request. This return does not replace a successful native send syscall. |
| `outnet_udp_cb` | Allocate a receive-event identity on entry. Record short/error, absent ID/address match, wrong communication point or accepted match at the actual branch. Only accepted match joins a pending lifetime. Cancellation and pending callback are separate records. |
| `comm_timer_set` / `comm_timer_disable` | For tagged timers only, bracket add/delete calls and retain their actual integer library returns, requested duration and arm generation. Re-arming invalidates the previous arm; implicit disable inside set/delete is recorded too. |
| `comm_timer_callback` | Record dispatch entry and return for tagged timers; preserve event-bit rejection separately. Copy all metadata before invoking the existing callback, which may delete the timer. Never read `tm` afterward for a probe. |
| `pending_udp_timer_cb` / `pending_udp_timer_delay_cb` | Distinguish response-expiry callback from delay-close callback. Changing the callback keeps the timer lifetime but changes role and arm generation; it does not extend the failed query's response deadline. |
| `serviced_udp_callback` / `serviced_callbacks` | Record entry/return, original error and retry/EDNS/TCP-fallback action. Snapshot identities before nested callbacks or deletion. Track each invocation of an interested worker callback separately. |
| `worker_handle_service_reply` | Record original error and the exact bad-header branch before mesh dispatch. Its conversion to `NETEVENT_TIMEOUT` is distinct from timer dispatch. Snapshot before calling mesh, then record callback return without dereferencing possibly retired query state. |

The reviewed `comm_timer_set` logs a nonzero `ub_timer_add` result but still sets
its internal enabled flag. A Boolean enabled observation or function return cannot
prove event-library success. Record the actual add/delete result without changing
existing control flow. Nonzero results invalidate this capability's timer coverage;
they are retained diagnostic outcomes, not permission for a runtime fix.

Never infer identity from adjacent log lines, DNS ID alone or raw pointer values.
Use process-local nonzero monotonically allocated 64-bit IDs; do not export
addresses. Service, pending, timer, socket, receive and callback identities use one
allocation counter, while arm and attempt generations are local to their owner.
A delay-close pending can outlive its service: copy service/attempt identity into
pending/timer metadata, retaining the ended service as ancestry without dereferencing
it. A nested callback may create a new service and retire its parent. Use a bounded
16-frame context stack with saved values, and reject overflow as lost coverage.
Never change existing query, callback, timer or allocation outcomes to keep probes
working. No dynamic allocation, file open or per-record formatted log is allowed
inside the emitter. Preserve `errno` around all probe-only work.

## Fixture record format

The [reply lookup slice](REPLY-LOOKUP-TDD.md) records a fresh receive identity and
the original callback branch without changing counters, cancellation or cleanup.
Its [portable evidence](../../testing/reply-lookup-placement.md) covers rejected
and accepted paths, service freeing and callback retries. Native read/packet matching,
service callback/action/full graph and matched controls remain open.

The [send boundary slice](SEND-BOUNDARY-TDD.md) brackets the original UDP send
using copied pending/socket ancestry, actual FD, selected ID, requested remaining
length and Boolean result. Its [portable evidence](../../testing/send-boundary-placement.md)
checks original selection/send/counter/timer/queue behavior and sticky faults.
Reply/actions/full graph, actual syscall/packet and native matched controls remain open.

The [socket binding slice](SOCKET-BINDING-TDD.md) adds value-only communication-point
tags at outgoing port setup, last-use close and IPv4/IPv6 shutdown. Its
[portable evidence](../../testing/socket-binding-placement.md) checks shared use,
FD reuse, ambiguous ancestry and original native behavior. Send/reply/action,
actual syscall/timing and all full native gates remain unsatisfied.

The [response/delay timer slice](RESPONSE-TIMER-TDD.md) generalizes the cumulative
arm placement and adds copied pending timer ancestry and saved expiry/delay frames.
Its [portable evidence](../../testing/response-timer-placement.md) retains role/
generation transitions and cleanup after service/timer/pending retirement. Actual
event timing, send/socket/reply/action placement and all full native gates remain
unsatisfied; requested duration does not establish a measured deadline.

The [pending lifetime slice](PENDING-LIFETIME-TDD.md) adds only creation/end records
and a per-service attempt counter to the same cumulative six-target patch. Its
[portable source/behavior evidence](../../testing/pending-lifetime-placement.md)
retains queued-copy failure and cleanup after service retirement using copied
ancestry. Pending timers remain untagged; send/socket/reply/action placement and
all complete native probe gates remain unsatisfied.

This format is private research evidence for this slice, not a product protocol.
Use OpenBSD `utrace` label `nv_udp` with exactly 128 bytes per record. Encode fields
explicitly into a zeroed byte array; do not emit C structs, padding or native
endianness. Multi-byte integers are little endian; signed values use two's-complement
encoding. Native PID/thread and wall-clock timestamps come from full `kdump`
headers, separately from the payload's monotonic clock.

| Byte offset | Size | Field |
|---|---|---|
| 0 | 4 | ASCII magic `NVUP` |
| 4 | 1 | Version, exactly 1 |
| 5 | 1 | Event code from the table below |
| 6 | 1 | Timer role: 0 none, 1 initial-send, 2 response, 3 delay-close |
| 7 | 1 | Reason code from the table below |
| 8 | 8 | Global emission sequence, starting at 1 |
| 16 | 8 | Fresh `CLOCK_MONOTONIC` nanoseconds sampled before emission |
| 24 | 8 | Service lifetime ID |
| 32 | 8 | Pending lifetime ID |
| 40 | 8 | Timer lifetime ID |
| 48 | 8 | Timer arm generation |
| 56 | 8 | Callback invocation ID |
| 64 | 8 | Parent callback invocation ID, 0 outside a callback |
| 72 | 8 | Receive-event ID, 0 outside reply processing |
| 80 | 8 | Socket binding generation |
| 88 | 4 | Signed actual FD, -1 when absent |
| 92 | 2 | DNS ID as an integer, 0 when absent |
| 94 | 2 | UDP wire length, 0 when absent |
| 96 | 4 | Signed operation/error result |
| 100 | 4 | Requested timer duration in milliseconds |
| 104 | 4 | Pending attempt number within service |
| 108 | 4 | Fixed corpus case ID, 1 through 4 |
| 112 | 16 | Reserved, all zero |

Zero means absent for object IDs, not a guessed value. DNS ID 0 is valid; its
presence is determined by the event's wire length, never by nonzero ID. Case ID
comes from exact bounded canonical wire-name/type/class matching at service
creation, never from an operator-provided string. A rejected reply can inherit the
case from its uniquely owned socket binding; it must not borrow a pending ID from
that binding. Ambiguous binding ancestry invalidates the trial. Replies join the externally retained peer/capture bytes
only through a unique completed read in the observed socket generation and the
receive-event interval. Multiple candidate reads/pairs remain ambiguous; the
128-byte syscall display bound cannot validate a missing tail of a longer packet.

| Code | Event | Result interpretation |
|---|---|---|
| 1 / 2 | Service create / end | 0 on an observed lifecycle boundary |
| 3 / 4 | Pending create / end | 0 on an observed lifecycle boundary |
| 5 / 6 | Socket bind / unbind | 0; native syscalls separately establish open/close |
| 7 / 8 | UDP send entry / return | Entry 0; return the existing Boolean |
| 9 | Reply lookup outcome | Existing network error, or 0 with explicit reason |
| 10 / 11 | Timer create / end | 0 for a successfully created/retired tagged timer |
| 12 / 13 | Timer arm entry / return | Entry 0; return actual `ub_timer_add` result |
| 14 / 15 | Timer cancel entry / return | Entry 0; return actual `ub_timer_del` result |
| 16 / 17 | Timer dispatch entry / return | Existing event bits, retained in both records |
| 18 / 19 | Query callback entry / return | Entry native error; return existing result, or 0 for void callbacks |
| 20 | Worker outcome before mesh | Error passed to mesh; explicit reason |
| 21 | Service action | Existing service status; explicit retry/fallback reason |

Reasons: 0 ordinary; 1 queued/no FD; 2 receive error; 3 short packet; 4 no pending
ID/address; 5 wrong communication point; 6 accepted pending match; 7 worker bad
header; 8 original error propagated; 9 UDP retry; 10 EDNS fallback; 11 TCP fallback;
12 non-timeout event rejected. The implementation must specify and validate required/
absent fields per event/reason; unknown combinations invalidate evidence. Callback
entry reasons also identify stages: 13 initial-send, 14 response-expiry, 15 delay-close,
16 serviced-UDP, 17 worker delivery. These codes do not replace native error enums;
retain the pinned enum definitions and numeric values in analysis receipts.

`utrace` success alone does not prove a record was recorded: its effect depends on
tracing being active. Match each USER payload to its CALL and successful RET in
one owned PID/thread, with exact label/length and contiguous sequences. Preserve
clock sampling failure, failed emission, ID/sequence wrap, stack overflow and the
32,768-record cap as sticky faults. Disable further probes on a fault while leaving
resolver behavior unchanged. After orderly shutdown cleanup, write one fixed bounded
stderr summary containing mode, last sequence, successful emissions, clock/emission/
identity/stack/cap faults and remaining live tagged objects. Off mode requires all
counts zero. Enabled coverage requires no faults, no live objects, and a last
sequence/count matching the trace; shutdown failure or a missing summary invalidates
coverage. Do not emit the summary before cleanup creates its final records.

## Matched interventions and bounds

Keep one worker/thread, `_unbound` real/effective/saved UID/GID, primary group only,
observed login class/launch limits, active modules, configuration and linked libraries
matched to the direct-launch control. Retain actual chroot/process/pledge observations
and exact trace flags. The existing fixture's empty chroot/pledge is an explicit
observation, not production confinement. A rejected tracing call remains unavailable;
do not broaden promises, retain root or change accounts to obtain a pass.

Use ten ordered arms: stock; unchanged private build; patched disabled/untraced;
patched disabled/traced; patched enabled/traced; patched enabled/untraced; then
reverse the last four modes. The same patched binary is used for all eight patch
arms. Each of four cases starts a fresh resolver/peer state in every arm (40 trials).
The untraced enabled arm separates probe work from trace recording; disabled traced
separates ordinary syscall/I/O tracing from USER probes. These sequential TCG arms
show intervention-associated observations, not causal overhead or performance acceptance.

Use one TCP IPv4 client query and IPv4 UDP upstream per trial, no client retry,
with eight-second client and ten-second trace deadlines. The fixed public unsigned
`probe.test.` island uses resolver port 15353 and peer port 15554 on guest loopback.
Its four A/IN names, in case-ID order, are `positive.probe.test.` (immediate answer),
`silent.probe.test.` (no reply), `wrongid.probe.test.` (wrong-ID datagram followed
50 ms later by the valid response), and `badopcode.probe.test.` (matching reply
with only the DNS opcode changed to 1 on every request). Only this island is marked
insecure. Return zero-TTL fixed A data `192.0.2.71` for valid replies. Preserve original
question bytes including case, response bytes and every drop/write/error. This
capability does not cover all client/upstream transports or DNSSEC mutation.

Match verbosity 4, stderr to an owned regular file, prefetch/serve-expired disabled,
one outbound target retry, minimum/maximum RTT 50/500 ms, initial unknown-server
limit 376 ms, discard 1900 ms and delay-close 200 ms. Verify actual native values;
record effective EDNS retry behavior rather than assuming the target retry option
counts pending attempts. Require empty initial cache/infrastructure on each fresh
state; apply no flush, publication or reload during the measured window.

After readiness/ownership checks, attach `ktrace -t cui -p` to only the owned PID,
without inheritance, process groups, environment or namei capture. Start the case
only after successful attachment. Retain the full native decode with PID/thread,
absolute timestamps, decimal syscall returns and hexadecimal payloads; label-only
`kdump -u` cannot establish ownership. Use the same traced flags in disabled/enabled
traced arms. Untraced arms must have zero flags and no trace artifacts.

After client completion, allow at most one second for delay-close draining, request
normal resolver stop and reap it while tracing still covers cleanup. Preserve the
shutdown summary and final trace; clear only the owned private trace file on every
exit, including owned-process retirement, before removing it. Verify owned child,
peer/capture and VM disappearance independently. Do not signal or clear a reused PID.

Per trial: ten seconds/100 polls at 0.1 seconds for the trace, 8 MiB binary,
16 MiB decoded, 16 MiB resolver log, 1 MiB peer log and 2 MiB PCAP, zero capture drops.
The 32,768 records at 128 bytes bound USER payload to 4 MiB; syscall headers/I/O still
need their independent bounds. Limit aggregate raw traces to 64 MiB, decodes to
128 MiB and transport to 256 MiB across all trials; fail and retain partial artifacts
if any bound is exceeded. Bound the trial sequence to twenty minutes, each stop/wait
to two seconds, and reuse existing independent source/build/member/VM guards. The
trace's ten-second bound wins over client/drain/stop waits; insufficient shutdown
coverage is a failed capability, never an extended collection window.

Run the existing 27 protocol/security cases separately on stock, unchanged build,
patched disabled and patched enabled/untraced binaries (108 cases). No trace or
corpus capability result can substitute for those expectations. Preserve all
failures before analysis. Successful capability establishes only these probe paths;
production retry policy, earlier failure cause, M2 adoption, load/soak and personal
acceptance remain separate gates.

## Primary references

The [OpenBSD utrace manual](https://man.openbsd.org/utrace.2) documents conditional
recording, returns and label/payload limits. Record the guest header limits and reject
an incompatible ABI; do not rely on the current manual to qualify a 7.9 runtime.
[OpenBSD 7.9 ktrace](https://man.openbsd.org/OpenBSD-7.9/ktrace.1) documents PID-only
selection, `cui`, inheritance and file-scoped clearing;
[kdump](https://man.openbsd.org/OpenBSD-7.9/kdump.1) documents thread/timestamp/payload
output and the ownership information omitted by label-only decoding. The
[pinned source review](../../research/unbound-udp-timeouts.md#what-each-stage-establishes)
links the reviewed implementation boundaries. These references inform design;
only fresh source-bound native evidence can qualify the implementation.

## Portable record-checker implementation slice

[Development-only Go package](../../../tools/udp-probe-record/record.go) decodes the
fixed payload and checks complete metadata lifetimes with standard-library code.
It runs no commands, opens no network or trace, and supplies no native capability
result. Inputs are a bounded record slice and typed shutdown summary with explicit absent/disabled/enabled
mode (a zero-value summary is rejected); the future
adapter must authenticate PID/thread, CALL/USER/successful RET, label, complete
payload and summary provenance before relying on these values. Canonical shapes
and a consistent ledger cannot prove the recorded native events actually occurred.

The per-event field contract is now explicit. Sequence, monotonic sample and case
are required on every record. `Parent` names the active enclosing callback for
ordinary records and the saved parent for callback entry/return. `Callback` is
absent outside invocation/worker-outcome records. Unlisted identity, wire, attempt
and duration fields are zero; absent FD is -1. DNS ID 0 remains valid when a wire
length is present. Native error constants are pinned to `NETEVENT_NOERROR=0`,
`CLOSED=-1`, `TIMEOUT=-2`, `CAPSFAIL=-3`, `DONE=-4`, `PKT_WRITTEN=-5`; known event
bits are `TIMEOUT/READ/WRITE/SIGNAL/PERSIST = 1/2/4/8/16` from the reviewed headers.

| Events | Required or conditional fields beyond the common fields |
|---|---|
| Service create/end, service action | Service only; action carries its declared reason and status 0 through 7. |
| Pending create/end | Service, pending and positive attempt; only creation can carry queued reason. |
| Socket bind/unbind | Socket generation and nonnegative FD only; it does not imply a service match. |
| Send entry/return | Service, pending, attempt, socket, FD, DNS ID and wire length at least 12; Boolean return only. |
| Reply lookup | Receive ID, socket and FD. Error has no wire and a known negative network error; short packet has length below 12 and no decoded DNS ID. Unmatched lookup has wire length at least 12 and no pending ancestry. Accepted/wrong-point lookup additionally has service/pending/attempt and a header-sized wire. |
| Timer operations/dispatch | Service, timer, role; response/delay roles also require pending/attempt. Create has arm 0; arm operations require the next nonzero generation, requested duration (initial 0, response/delay 1 through 60,000 ms). Other operations retain the current generation, including 0 for never-armed cleanup. Only dispatch includes callback ID and event bits. |
| Initial-send query callback | Service and callback ID; no pending or timer fields. The dispatch parent supplies the initial timer identity. |
| Response-expiry/delay query callback | Service, pending, attempt, timer, arm, role and callback ID matching the dispatch parent. Entry error is respectively -2/0. |
| Serviced-UDP callback | Service, pending, attempt and callback ID; accepted cancellation or its explicit expiry parent is required. |
| Worker callback/outcome | Service/callback ID and matching parent; pending/attempt are either both present or both absent for an initial-send failure. Outcome belongs to exactly one worker invocation and preserves its input error, or explicitly records bad-header conversion from 0 to -2. |

The ledger bounds records to 32,768 and callbacks to depth 16, uses one increasing
ID namespace across object/receive/invocation creation, and retains tombstones
across reuse. Analysis is linear in record count with bounded maps; service
retirement uses an initial-timer counter rather than rescanning all timers.
Pending attempt and arm generations must increase without wrap. Operation entry/
return snapshots must agree; failed event-library returns, canceled/stale dispatch,
missing completion, ambiguous FD reuse, changed ancestry or summary faults reject
the entire analysis and return no partial passing counts. Equal monotonic samples
are allowed; decreasing samples and mixed case IDs are rejected.

A dispatch or query callback return uses its entry snapshot, even after nested
retirement/re-arm. A delay-close pending can retain copied ancestry after service
retirement; a late matching reply can cancel that delay arm without reviving the
service or generating a worker reply. This is cleanup, not a successful resolution.
The checker does not infer positive/timer/error capability from counts, reconstruct
missing packet bytes or parse native stderr. C memory access, errno preservation,
probe emission faults, native event effects and full matrix coverage remain later
implementation and evidence.

## Portable full-kdump envelope slice

The [Go envelope checker](../../../tools/udp-probe-record/trace.go) joins the
record ledger to full `kdump -H -T -n -d -x -m 128 -t cui` text. Caller-supplied
scope requires a positive expected PID/thread, fixed case ID and a nonzero expected
SHA-256 of the exact decoded bytes. These must ultimately come from authenticated
collector receipts; a hash computed from supplied text alone cannot establish
native provenance. The package does not run kdump, read files or accept a raw trace.

Every header must name `unbound` and that one PID/thread. USER requires the exact
`nv_udp: 128 bytes` label, complete hexadecimal display and an enclosing three-
argument decimal `utrace(...,...,128)` CALL followed by numeric success RET. Unknown
labels, missing/duplicate USER, nested calls, failed/restarted emissions, another
thread, backward wall time, timestamp overflow and malformed lines reject the
entire result. Payload case must equal the independently declared case. All decoded
records then pass the existing complete ledger and typed summary checks; no
shorter contiguous prefix can stand in for missing final emissions.

Ordinary syscall headers remain part of analysis. At most one initial orphan
`poll`/`kevent` RET is retained as an attachment boundary, without claiming a complete
call. The trace must end at `exit(0)` CALL with no return or later records. Another
unfinished call or a trace stopped before normal exit is rejected, even if every
visible USER paired successfully. This deliberately narrow parser contract still
needs native qualification; an unexpected valid native boundary remains failed
coverage until separately reviewed. Exit CALL is not proof of reaping or trace
clearing. Disabled mode can pass envelope consistency with no USER and zero summary
counts; that alone does not pass the disabled arm's independent I/O/DNS gates.

GIO must belong to a matching read/write-family CALL and FD. Its displayed payload
must contain exactly the first `min(actual bytes, 128)` bytes. Successful numeric
RET must equal the summed actual GIO lengths; failed/restarted/signal returns
retain the displayed bytes with `Completed=false`. No packet correlation uses them
as completed reads. A longer successful read retains its actual length and displayed
prefix without synthesizing a tail. Calls, I/O and probe CALL/USER/RET wall times
remain separate observations from payload monotonic time and event-library deadlines.

Analysis bounds decoded input below 16 MiB, headers to 200,000, lines to 4096 bytes,
payload display to 128 bytes and probe records to the existing 32,768 cap. It parses
incrementally within the supplied bounded byte slice, owns returned payload buffers
and returns no partial evidence on error. The outer raw-trace/decoder/ownership/
stderr-summary/PCAP/teardown authentication adapter, native emitter and all native
capability gates remain pending. No summary text format or product API is introduced.

## Isolated C emitter core slice

The [private emitter core](../../../tools/native/udp-probe-emitter.h) initially
supplied an [injected regression executable](../../../tools/native/udp-probe-emitter-test.c).
Its later [standalone native driver](EMITTER-NATIVE-TDD.md) qualifies real hooks only.
The [first source placement slice](SERVICE-PROBE-TDD.md) embeds the reviewed core in
existing `netevent.c`, with value types/declarations in `netevent.h`, and adds fixed
corpus selection, service/worker callback snapshots and startup/shutdown wiring.
The exact six-target patch gate remains unchanged. Complete pending/timer/socket/
reply/action placements and matched native diagnostic compilation/controls remain
pending; no installed library, extra build file or production patch is adopted.

The next [initial timer slice](INITIAL-TIMER-TDD.md) supplies a cumulative six-target
patch with actual add/delete results, arm generations, rejected event bits and saved
dispatch/initial callback frames. The existing core is unchanged. Its
[portable source/behavior evidence](../../testing/initial-timer-placement.md)
covers actual patched functions with injected hooks, including deletion/reuse.
Response/delay timer and pending/socket/reply/action placement, native compiler/
runtime and complete probe coverage remain unsatisfied.

The process-local core is restricted to the design's one thread. A once-only latch
accepts absent/`off`/`on` input; malformed input is rejected, and reinitialization
cannot clear existing counters/faults. Disabled paths do not consult a supplied
record/generation pointer, allocate IDs, sample time or trace. Added Unbound object
fields still require explicit initialization at their later placements.

All object/receive/invocation IDs share one increasing 64-bit counter. Object begin/
end tracks an aggregate count; native placements must clear retired IDs, and the
Go ledger validates individual lifetimes. This core does not maintain a per-object
tombstone map or prove that a supplied service ID belongs to native storage. Arm
and attempt helpers reject 64-bit/32-bit wrap without changing the original value.
Callbacks/dispatches push complete values into sixteen fixed frames, allocate a
fresh invocation ID and capture the parent. Return compares canonical fields,
ignoring C padding, then emits from the saved ticket without accessing original
storage. Saved frames can unwind after a sticky fault; original callbacks must
always execute independently of a diagnostic ticket or emission outcome.

Each enabled healthy emission validates basic codes/case/FD, enforces the 32,768
cap, samples fresh monotonic time and explicitly packs all fixed offsets into a
zeroed 128-byte array. Signed fields use defined unsigned conversion; native structs,
pointers, padding and query names are not serialized. Invalid/backward/overflowed
clock samples and failed tracing stop further diagnostic work. The last sequence
counts attempted emissions; successful count advances only on zero trace return.
That return still cannot establish USER recording. Clock/emission/identity/stack/
cap faults are sticky 0/1 flags, never reset by retry or context unwinding. Core
operations preserve incoming `errno`; there is no heap allocation, file opening or
formatted per-event logging. Default native hooks call `clock_gettime` and `utrace`
directly; fault hooks are compile-time shims confined to the separate test executable.
Default-hook compilation rejects missing/insufficient guest `KTR_USER_MAXLEN` and
`KTR_USER_MAXIDLEN`, following the [utrace ABI limits](https://man.openbsd.org/utrace.2).
Those compile guards still require actual installed-header/native qualification.

A typed summary snapshot retains explicit mode, last sequence/success counts,
fault flags and aggregate tagged objects plus unfinished frames. After a fault,
object accounting may remain incomplete and cannot describe actual resolver
cleanup. The required post-cleanup native summary writer, bounded stderr format and
authentication remain subsequent integration work. Faulted/incomplete snapshots
cannot pass the Go summary/ledger contract. Host compilation and injected outcomes
do not qualify actual `errno`, ABI, confinement or event effects in OpenBSD Unbound.

## In-memory research patch checking slice

The [private Go checker](../../../tools/research-patch/check.go) prepares complete
candidate bytes for exactly the six target paths above. It performs no filesystem
operations or command execution. Its typed plan supplies one patch SHA-256 and
nonzero pre/post SHA-256 values for every target, with a changed postimage required.
That plan must be reviewed in the signed repository independently of supplied
patch/source bytes: accepting matching caller-supplied hashes authenticates neither
the caller's plan nor official source signatures, tree ancestry or compiler inputs.
No disk manifest or product interface is introduced by this research value.

The accepted patch grammar is LF-terminated UTF-8 text without NUL or CR, consisting
only of `--- a/<target>`, `+++ b/<same-target>` and unified hunks. Each file appears
once, with at least one hunk; file order may vary. Headers have no timestamps or
extra metadata. Hunk headers have exactly `@@ -N[,COUNT] +N[,COUNT] @@`, canonical
decimal coordinates and no section suffix. Omitted counts mean one. Nonempty
ranges are one-based; zero-count ranges anchor immediately after line N, including
N=0 before the first line. Both counts zero is rejected. Context/deletion bytes must
match at the specified source position, new coordinates must match the candidate
position, and counts must agree exactly. No scanning, offset or fuzzy matching is
performed; overlapping old ranges, orphan records and newline annotations fail.

Limits are inclusive: 256 KiB patch, 1 MiB per input/output file, 4 MiB aggregate
inputs and separately outputs, 32,768 lines per text/file, 4,096 bytes per line
excluding LF, and 1,024 total hunks. A patch body prefix counts toward its line cap,
so a changed source line can contain at most 4,095 content bytes. Empty source or
output files are allowed for synthetic checks, with their exact hashes required.
Every preimage is checked before parsing or constructing outputs. Any error returns
no candidate, even after five fully checked targets. Successful output owns its
bytes; caller inputs and fixed target definitions are never modified.

The checker is a prerequisite to the owned-copy adapter below. Installed-key
authentication/application integration and native qualification remain pending.
There is no actual diagnostic patch, native application receipt or new PROBE pass.

## Owned research source-copy adapter

The [Go adapter](../../../tools/research-patch/copy.go) accepts an already opened
`os.Root` capability for a caller-created, exclusively controlled fixture directory.
The fixture root must be owned by the effective UID/GID with exactly mode 0700.
The source is a safe relative path with owned 0755 directory ancestors; the
destination is one absent direct child distinct from the source's first component.
There are no ambient source/destination path opens, command execution, existing-file
replacement, original writes, automatic rollback/removal or durable publication.
The caller excludes concurrent source producers and independently supervises
wall-clock limits, processes and eventual artifact/VM teardown. A private capability
root is a fixture boundary, not protection against privileged or same-identity peers.

Before creating output, read the complete selected Unbound source tree and compare
its independently reviewed file count, byte count, sorted path/content SHA-256 and
sorted path/type/mode SHA-256. These typed research receipts are not a new disk or
product format and do not authenticate OpenBSD signatures or official ancestry.
Regular files must belong to the caller, have one link and exactly 0644 or 0755
modes; directories must be owned 0755. Reject links, special files, unsafe names,
unreviewed empty directories and any content/mode drift, including non-target build
inputs and read-only `util/ub_event.c`. Root-relative opens use no-follow/nonblocking
flags and recheck the opened descriptor and namespace. File/directory identity,
size, mode and modification time must agree across each read.

Tree limits are inclusive: 2,000 entries including root/directories, 16 MiB per
regular file and 32 MiB aggregate bytes for each input/output tree. Directory reads
request only the remaining entry budget plus one, reserving queued entries before
descending; no unbounded listing is allocated ahead of the limit. File reads use a
bounded reader. The in-memory checker retains its stricter six-target/patch limits.
After it accepts the complete patch, calculate the full candidate identity and
reject oversized output before creating anything.

Create the destination exclusively, initially private, and populate new directories
and exclusively created regular files. Check writes, exact modes, file sync/close
and full output content/mode identity before accepting the candidate. Preserve all
untargeted files and directory/file modes. Output uses independent inodes. Finally,
recheck original full content/mode identity, every observed member's inode/size/mode/
modification time, and the source-root namespace. No observed source change or
namespace replacement can produce a complete result, even with identical bytes.

On errors, a created destination is retained beneath the private fixture boundary.
The typed result reports creation, completed file/byte writes and whether the final
original postcondition was established. `Complete` is false and the accepted tree
identity is zero on every error; false `OriginalUnchanged` means unproven state.
No incomplete artifact may be compiled or promoted. Successful observations are
valid at the check, not a future guarantee after the caller releases exclusive
control. Completion also requires the fixture capability root to remain owned and
mode 0700. Caller-owned cleanup must retain failure evidence before removing artifacts.

Portable fixtures qualify these code branches only. The bounded native synthetic
capability below adds target-platform execution, separately from the authenticated
source preparation/unchanged-build/copy chain. The
existing official source authentication gate remains independent; integration must
again verify the entire extracted official tree and unchanged stock binaries around
this selected-source copy. Diagnostic placements/startup/summary, native emitter,
collector/packet joins and all native PROBE gates remain pending.


## Native synthetic copy capability

The isolated `--research-copy-cap` mode cross-compiles only the research package's
Go test executable with the pinned development toolchain. A fresh patched OpenBSD
7.9 AMD64 snapshot receives it at a fixed private path. The native runner verifies
its host-expected SHA-256 before execution and after both arms; the host checks its
retained binary again. This is synthetic source data, with no authenticated official
source extraction, diagnostic placement, compiler or resolver execution in this step.
The lab independently repeats its stock 11 functional and 16 security cases first.

A generated root-owned mode-0700 boundary contains each arm's mode-0700 temporary
parent. Fixture source modes are explicitly declared independently of the creation
mask. The exact eight test parents and 45 subtests run once under each of `022` and
`077`, selected by `^Test(Prepare|Ownership)`. The direct owned child has a 180-second
Go timeout, a 32-MiB per-file native limit, a 4-MiB log cap and an independent parent
poll limit of 1000 at 0.2 seconds. Startup records PID/parent/UID/GID and exact
executable/arguments. Cleanup signals only a matching owned child, waits/reaps it,
exports capped partial public fixture logs, removes the generated boundary and input
binary, and emits success only when removal was verified. The outer lab bounds SSH
execution at 480 seconds and tears down the snapshot even on host/native failure.

The fail-closed report requires all 53 reviewed RUN/PASS nodes per mask, final PASS,
zero exit, matching native log byte counts, resource bounds, owned/reaped children,
empty temporary parents, verified runner cleanup and unchanged stock Unbound,
control and checkconf hashes. Missing/duplicate/unreviewed/skipped/failed/truncated
cases or profile drift reject the capability. Full logs remain private and ignored
before host parsing; framed partial logs are retained before native failure or host
analysis rejection. Only successful outer VM teardown and unchanged pinned inputs
can make the overall report pass. The 2026-10-10
[retained native run](../../testing/native-lab.md#native-copy-capability-evidence)
passed all 106 reviewed nodes and the separate 27 stock DNS cases. Two original
failed reports remain failed; the unsigned-DNSSEC baseline failure is unresolved.

This qualifies native filesystem behavior of the synthetic adapter tests only.
Real UID/GID changes are not performed; substituted stat tests qualify those
branches. Native race instrumentation is not used. Official-source authentication,
full-source copy/unchanged-build integration, six actual placements, native emitter,
collector joins and all PROBE/stability/backend-adoption gates remain pending.


## Authenticated official-copy integration

The [scoped Test Design](OFFICIAL-COPY-TDD.md) integrates installed-key source
authentication and an unchanged private-build control with the owned adapter.
The [fresh source-bound native repeat](../../testing/official-source-copy.md) passed
a separate comment-only six-target candidate, ten rejection/interruption cases,
full original/build/tool postconditions and independent teardown. The first fixture
ancestor-mode/file-limit attempt remains failed. This qualifies the scoped copying
outcome; actual placements, candidate compilation/execution, native emitter/default
hooks, collector/packet correlation, matched interventions and broader PROBE/M1
acceptance remain separate.

## Serviced UDP callback/action component

The [scoped Test Design](SERVICE-CALLBACK-TDD.md) and
[portable placement evidence](../../testing/service-callback-placement.md) extend
the cumulative patch with reason-16 frames before pending clearing, saved returns
after retirement, reason-9/10/11 decisions and reason-17 worker ancestry. Native
error conversions remain observable. Dependent encoding, infrastructure, TCP, caps,
regional allocation and service destructor internals are modeled; full graph,
native controls, authenticated collection and broader PROBE gates remain open.

## Portable composition component

The [scoped Test Design](PROBE-COMPOSITION-TDD.md) composes the unchanged cumulative
patch into four portable actual-body flows and joins emitted payloads/C summaries
to the existing lifetime checker. [Evidence](../../testing/probe-composition.md)
qualifies selected initial/expiry/delay/service/worker and retirement order only.
Injected surroundings and unauthenticated summaries cannot satisfy native matched
resolver controls, packet/client outcomes or the full capability matrix.
