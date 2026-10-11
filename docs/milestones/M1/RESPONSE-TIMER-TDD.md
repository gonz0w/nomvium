# Pending response/delay timer placement Test Design

This bounded component of the authorized isolated M1 research spike extends
[pending lifetimes](PENDING-LIFETIME-TDD.md), under the [probe EDD](UDP-PROBE-EDD.md)
and [complete Test Design](UDP-PROBE-TDD.md). Requirements PROBE-03–PROBE-08 apply
only to pending timer operations and expiry/delay callbacks. Full send/socket/reply/
service-action coverage, native resolver builds, collection and matrix remain open.

## Placement boundary

Extend the same six-target cumulative patch against unchanged pinned OpenBSD 7.9/
official 023 preimages. Preserve earlier partial artifacts and the unchanged core;
independently pin cumulative patch and complete pre/post identities. No new native
file, event-wrapper/whitelist change, runtime dependency or runtime fix is allowed.

After successful pending creation, tag its allocated timer using copied service/
pending/attempt/case values. Queued timers are tagged but not armed; queued-copy
failure must retire timer before pending. Generalize existing arm probes to exact
millisecond requests: initial duration 0, response/delay 1–60,000. Reject negative,
overflowing or fractional-millisecond requests as sticky lost diagnostic coverage,
while retaining original event-library calls/returns, errno and enabled flags.

Response expiry snapshots role 2/arm ancestry and enters stage 14 with timeout -2.
The native interested callback may retire its service. In the existing delay branch,
change only research role to 3 before the original delay arm; retain timer lifetime
and advance generation. Original expiry/dispatch returns retain their entry role/
generation after re-arm. Delay callback enters stage 15 with error 0, performs
original port/pending cleanup and waiting-query service, then returns from a saved
ticket. No return probes read freed timer/pending/service storage. Preserve normal
no-delay and waiting-list branches, nullable interested callbacks and all cleanup.

## Portable acceptance

- Admit all six complete postimages and reject final-source drift without partial
  output; reproduce artifacts and unchanged originals with independent checks.
- Compile actual patched timer, pending constructor/destructor and expiry/delay
  callback bodies using injected native-library hooks. Retain a bounded public BSD
  excerpt, normalized only for trailing whitespace and never a native build input.
- Verify independent full payloads for response expiry, role/generation changes,
  delay cleanup after actual service free, queue/never-armed cleanup, non-timeout
  rejection, failed add/delete and saved returns after timer/pending storage reuse.
- Check initial compatibility, 1/60,000 ms boundaries and invalid durations, wrong
  role/ancestry/zero arm, wrap and sticky clock/trace faults. Original calls, callback
  order, flags and errno must remain observable even when diagnostics stop.
- Run strict warnings, memory/undefined-behavior sanitizers, relevant race/bounded
  fuzz, clean signed/DCO `make verify`, and compatibility/documentation updates.

## Limits

Injected hooks do not establish actual event-library timing, native confinement,
real send/read/packet correlation, complete callback graph or native resolver
qualification. Requested duration is not a measured deadline or dispatch lateness.
Failed library returns and rejected events cannot supply passing expiry coverage.
Earlier native core/source-copy receipts retain their original candidates. Full
#55, collection #56, matrix #57, M1 #22, historical failures, backend/performance/
soak and personal use remain open; a component merge accepts none of those gates.
