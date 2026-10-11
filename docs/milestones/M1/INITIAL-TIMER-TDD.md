# Initial serviced-query timer placement Test Design

This bounded component of the authorized isolated M1 research spike extends
[service placement](SERVICE-PROBE-TDD.md) under the
[probe EDD](UDP-PROBE-EDD.md) and [complete Test Design](UDP-PROBE-TDD.md).
Requirements PROBE-03–PROBE-08 apply only to initial-send timer instrumentation.
Complete response/delay timers, pending/socket/reply/action placement, native
resolver builds, collection and the matched matrix remain separate acceptance.

## Placement boundary

Extend the same six-target cumulative research diff against the unchanged
OpenBSD 7.9/official patch 023 preimages. Preserve the original service-only patch
and its receipts as historical artifacts. Store independent cumulative patch and
pre/post identities. No additional native file, event-wrapper modification,
whitelist change or build rule is allowed. The existing core remains unchanged.

Add value-only metadata to `comm_timer`, explicitly initialized by the original
`calloc` constructor. After service creation and successful native timer allocation,
tag only that service's initial-send timer with a fresh lifetime ID. An allocation
failure must create no timer ID. Untagged and disabled timers allocate no probe
IDs, sample no probe clock and emit no records. Original library operations still
run once in their original order.

Bracket actual `ub_timer_add`/`ub_timer_del` calls, preserving return values and
errno. Initial arms require exactly zero requested duration and monotonically
increasing arm generations. Record implicit cancellation during re-arm and delete,
including never-armed deletion. Keep the original internal enabled-flag behavior
even after library failure; a Boolean flag cannot establish successful arming.

Copy dispatch metadata and event bits before checking the timeout branch. A
non-timeout event records distinct rejected dispatch entry/return and invokes no
callback. For timeout, push a saved dispatch frame, then the existing initial-send
callback frame. Both the normal-send and deletion branches must unwind saved
frames. The original callback runs once independently of probe faults. It may
delete/reuse its timer and service, so all post-callback probes use tickets only.
Retire the timer before freeing it and before service retirement in the shared
destructor. No real pointer/name/address is emitted.

## Portable acceptance

- Admit all six cumulative postimages through the exact checker; independently
  reproduce the reviewed diff and keep original sources unchanged.
- Compile the actual patched timer functions and initial callback body with
  injected event-library hooks. Check zero-work disabled/untagged paths, creation
  failure, never-armed cleanup, re-arm cancellation and actual nonzero returns.
- Independently verify payload bytes, generation/parent nesting and errno;
  explicitly retain failed add/delete and non-timeout rejection as failed coverage.
- Execute callback deletion and storage reuse before dispatch return, successful
  send and no-callback/send-failure deletion branches, nested re-arm and sticky
  clock/trace faults. Original operations must still execute once and in order.
- Run strict host warnings and memory/undefined-behavior checks, clean signed
  `make verify`, relevant race/fuzz gates and compatibility/documentation updates.

## Evidence limits

Portable hooks do not prove real libevent timing, native confinement, compiler
closure or recorded `utrace` coverage. The current record graph still omits
pending and reply identities; a successful send cannot pass complete probe
acceptance. Preserve the earlier standalone native core receipt without rebinding
it. Full placements/native controls remain #55, collector #56, matrix #57 and M1
#22; historical failures, backend adoption and personal use stay open.
