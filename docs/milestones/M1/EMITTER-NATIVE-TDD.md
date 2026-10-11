# Native default-hook emitter qualification

Status: Scoped isolated research Test Design. Owner: Cam. Date: 2026-10-10.
Parent: [probe EDD](UDP-PROBE-EDD.md), [probe Test Design](UDP-PROBE-TDD.md)
and [M1 authorization](README.md).

This prerequisite separates the existing C core's real OpenBSD hooks from the
six-file Unbound placement and matched resolver controls tracked by
[#55](https://github.com/gonz0w/nomvium/issues/55). It covers PROBE-07/PROBE-08
emitter ABI, errno, counters and owned fixture cleanup only. It cannot establish
any resolver reply/timer path or complete PROBE acceptance.

## Native controls

Compile the repository-owned core and separate test driver with the guest base
compiler, C99, optimization and warnings as errors. Supply no clock or trace
shims. The header must accept the installed `sys/ktrace.h` limits; record those
limits, compiler version, source/header/executable and compiler/tracer/decoder
digests. One unchanged executable supplies five fresh direct-child arms:

1. Environment absent, untraced.
2. Explicit off, traced.
3. Explicit on, traced.
4. Explicit on, untraced.
5. Explicit off, untraced.

Latch `NOMVIUM_UDP_PROBE` before privilege drop. Each driver closes inherited
descriptors, enters its owned chroot, drops real/effective/saved UID/GID to
`_unbound`, clears supplementary groups and pledges only `stdio`. Retain measured
IDs/groups and native ownership before/after the traced batch; reassert the same
pledge under trace. These are driver observations, never daemon confinement.

The batch creates a synthetic service, enters a saved callback, executes the
original callback once (return -2, errno ENOENT), ends its service, destroys its
original record storage and returns using the saved ticket. Emit exactly service
create, callback entry, service end and callback return, with IDs 1/2, case 1 and
FD -1. Exercise arm/attempt increments and context observation separately. Require
every probe-only call to preserve errno. This is a core lifetime test, not a fake
DNS exchange or proof of Unbound callback placement.

Write the typed core summary only after this cleanup. Enabled arms require four
attempts/successes, zero faults and live objects; absent/off require all counters
zero. The driver remains alive at a bounded control barrier until the supervisor
clears tracing. Require independent reaping and identical executable/tool/input
and stock resolver identities after all arms.

## Trace admission and rejection

Attach `ktrace -t cui -p` only to the owned direct child after READY, without
inheritance or process-group tracing. Use full `kdump -H -T -n -d -x -m 128 -t cui`.
The enabled trace must pair four exact 128-byte `nv_udp` USER payloads with owned
single-thread CALL/successful RET, contiguous sequences, nondecreasing fresh
monotonic samples and independently packed expected fields/reserved bytes.
Disabled tracing must contain no utrace call or USER payload. Both traces must
contain successful pledge reassertion and exact completed stdin/stdout handshakes;
the typed summary must match the traced output and recorded emission count.
Untraced arms require zero flags and no trace artifacts. A successful untraced
utrace return is not recorded USER coverage.

Bound each control wait to four seconds, child input polling to five seconds,
trace to ten seconds/100 polls, raw trace to 8 MiB, decoded text to 16 MiB and
transport to 64 MiB. A watchdog clears only its owned private file; guard trips,
failed compilation, ownership, collection, decoding or missing summaries keep
the result failed. Retain partial framed logs/raw bytes before host rejection.
Cleanup kills only a still-owned unreaped direct child, clears its trace, waits,
removes private inputs/paths and verifies outer VM/process-group disappearance.

Portable host regressions must reject mutated payloads/sequences/summary counts,
failed or missing syscall pairs, mismatched PID/thread/labels/lengths, disabled
emissions, untraced artifacts, mode/source/executable/tool drift, missing arms,
guard trips and false clear/reap receipts. Inject transfer/collector/host failures
to prove partial evidence is retained without returning a passing result.
Run `make verify` from a signed clean frozen candidate before native execution.
There is no new runtime dependency or source parser fuzz target in this slice;
existing bounded decoder/core fault regressions remain relevant portable checks.

## Remaining gates

No source patch, private resolver build, shutdown writer placement, DNS case,
packet correlation, collector failure matrix, historical SERVFAIL explanation,
performance/soak, backend adoption or personal-use acceptance is supplied here.
The resolver's stderr summary wiring and complete native collector remain later
work. Preserve failed/skipped attempts and exact execution identities separately
from later documentation commits.

The [2026-10-10 native receipt](../../testing/native-emitter.md) passed this
standalone gate on its exact signed code candidate with no native failure or skip.
Broader resolver placement and PROBE/M1 acceptance remain pending.
