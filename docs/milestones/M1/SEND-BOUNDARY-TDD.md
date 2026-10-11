# Outgoing UDP send boundary placement Test Design

This component of the authorized M1 research spike extends
[socket bindings](SOCKET-BINDING-TDD.md), under the [probe EDD](UDP-PROBE-EDD.md)
and [complete Test Design](UDP-PROBE-TDD.md). PROBE-03–PROBE-08 apply only to the
UDP send-call boundary; native syscall/packet/reply/full graph gates remain open.

## Placement boundary

Extend the cumulative six-target patch against unchanged OpenBSD 7.9/official 023
preimages; preserve earlier artifacts/core and independently pin complete postimages.
No native build input, wrapper/whitelist change, dependency or runtime fix.

After original ID/port selection succeeds, snapshot copied pending and socket
ancestry, actual FD, selected ID and requested bytes before the existing
`comm_point_send_udp_msg`. Use its original `sldns_buffer_begin` pointer and
`sldns_buffer_remaining` length, not limit or inferred capture length. Validate
12–65,535 bytes and 0–65,535 ID, matching first header bytes, service/pending/attempt/
case and socket/FD/case agreement. Invalid metadata causes sticky lost coverage;
the original call, truth-value branch, counter and timer behavior still execute.

Return probe uses the saved value, preserves errno and records the actual Boolean
0/1 result. Other results cause lost coverage while original truth-value behavior
remains. No return probe reads original pending/socket/buffer storage. Selection
failures emit no send pair. Send failure releases its port before pending/timer
cleanup, without incrementing the outgoing count or arming a response timer.
Successful send increments the original count then arms exactly as before.

## Portable acceptance

- Reproduce six-target patch/manifest/bounded public excerpts without source writes;
  independently admit all postimages and reject drift without partial output.
- Compile actual patched ID selection, port selection/release, send, pending
  constructor/destructor, queue promotion and timer operation bodies with modeled
  surroundings/injected hooks. Retain original BSD notices; normalize only trailing
  whitespace. Excerpts are never native build inputs.
- Independent complete payloads check success/failure with actual result, DNS ID 0/
  65,535, FD 0, remaining-length vs limit, IPv4/IPv6, ID collision/exhaustion, no
  family, queue promotion, shared socket/new attempts and nested callback parents.
- Exercise byte bounds, header mismatch, invalid ID/ancestry/FD/result, disabled/
  untagged zero work and sticky clock/trace faults. Original calls, order, flags,
  counters and errno remain observable when probes stop. A saved return remains
  unchanged after original metadata is overwritten/freed in a direct helper check;
  do not free objects that original native code still needs in a send hook.
- Run strict compiler warnings, ASan/UBSan, checker race/bounded fuzz, clean signed/
  DCO `make verify` and source-bound design/evidence/compatibility updates.

## Limits

Hooks/model types do not establish native ABI, event timing, successful syscall,
complete transmitted bytes, reply lookup, real callback ancestry or full resolver
qualification. Fixture-only retry bounds are not native profile changes. Full
#55/#56/#57, M1, historical failures, performance/soak and personal use remain open.
No production patch adoption, installation, runtime support or failure fix.
