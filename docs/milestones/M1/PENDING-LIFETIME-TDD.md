# Pending UDP lifetime placement Test Design

This bounded component of the authorized isolated M1 research spike extends
[initial timers](INITIAL-TIMER-TDD.md), under the [probe EDD](UDP-PROBE-EDD.md)
and [complete Test Design](UDP-PROBE-TDD.md). Requirements PROBE-03–PROBE-08 apply
only to pending creation/end and per-service attempts. Response/delay timer tags,
send/socket/reply/action probes, complete native builds and collection remain open.

## Placement boundary

Use the same six-target cumulative patch and unchanged pinned OpenBSD 7.9/official
023 sources. Preserve both earlier partial artifacts and the unchanged emitter
core. Independently pin the cumulative patch and complete pre/post identities.
No native build input, event-wrapper/whitelist change or new dependency is allowed.

Explicitly zero the attempt counter in the malloc-owned service initialization
block before any fallible work. Original pending calloc zeroes value-only metadata;
the red-black-tree node remains first. After successful pending/timer allocation,
allocate a fresh pending ID and next positive attempt for a tagged service. Failed
pending/timer allocation creates no ID or attempt. Mark queued/no-FD creation from
the actual branch predicate, without implying a packet was queued successfully.
Packet-copy failure still requires pending end before native free.

Retain service/case/attempt values in the pending object. Shared deletion removes
queue/tree references and deletes the original timer/packet in their original order,
then ends the pending before free. End does not read its service pointer: a delay
pending may outlive service retirement. Neither probe failure nor counter exhaustion
may change allocator, send, queue, busy-flag, library or free behavior. Disabled and
untagged paths allocate no IDs, sample no clock and emit nothing. Preserve errno.

## Portable acceptance

- Independently reproduce all six postimages; checker admits complete outputs,
  reads back unchanged originals and rejects last-preimage drift without admission.
- Compile actual patched pending constructor/destructor bodies with injected
  allocation, timer, packet-copy, tree and send hooks; bind the bounded public BSD
  excerpt to the pinned postimages. Strip trailing whitespace only in this test
  excerpt; the cumulative source patch preserves exact original context.
- Verify complete independent 128-byte payloads, attempt/ID monotonicity and queue
  reason, including ordinary send, failed send, queued-copy failure and retirement
  after service free. Exercise same-storage reuse with new IDs/attempts.
- Cover both allocation failures, never-armed timer cleanup, queue head/middle/tail
  removal, null-outnet cleanup, disabled/untagged behavior, duplicate tag, attempt/ID
  exhaustion and sticky clock/trace faults. Check original call order and errno.
- Verify the actual added service initialization block on poisoned malloc storage.
  Run strict C warnings, memory/undefined-behavior sanitizers, race/bounded fuzz,
  clean signed/DCO `make verify` and compatibility/documentation updates.

## Limits

Pending timers remain untagged. Actual send/socket/reply matching, response expiry,
delay-close callback placement, event timing and full graph/native resolver coverage
are absent. Pending metadata after service retirement is copied ancestry only.
Do not credit earlier core/source-copy receipts to these placements. Full #55,
collector #56, matrix #57, M1 #22, historical failures, backend selection and
personal use remain open. A merged component cannot accept any broader gate.
