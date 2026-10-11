# Outgoing UDP reply lookup placement Test Design

This scoped component of authorized M1 research extends
[send boundaries](SEND-BOUNDARY-TDD.md) under the [probe EDD](UDP-PROBE-EDD.md)
and [complete Test Design](UDP-PROBE-TDD.md). PROBE-03–PROBE-08 apply to the reply
lookup component only; full native packet/callback/collector gates remain open.

## Placement and safety

Extend the cumulative six-target artifact against unchanged OpenBSD 7.9/official
023 preimages. Preserve six earlier partial artifacts/generators/plans and emitter
core; independently pin complete postimages. No installed software, native build
input, wrapper/whitelist, dependency or runtime fix.

At `outnet_udp_cb` entry copy a tagged receiving communication point's socket
case/generation/actual FD and allocate a fresh receive ID. This is a callback
invocation identity, not proof of a successful socket read. Emit event 9 once at
the original branch: reason 2 receive error; 3 short buffer; 4 no ID/address match;
5 wrong communication point; 6 accepted match. Parent is the copied current callback
ID. Errors use no buffer/header access; short buffers retain length with absent ID.
Full buffers use original limit and ID read by native code. Length is bounded to
65,535 and ID to 65,535; accepted/wrong-point outcomes copy matched pending service/
ID/attempt/case only. Rejected unmatched records carry no borrowed pending ancestry.

Malformed/mixed tagged metadata and errors outside the pinned -5..-1 enum range
cause sticky diagnostic coverage loss without changing original branches. Untagged
traffic adds no allocation/clock/emission; a tracked pending found on an untracked
receiving point loses coverage. Keep original unwanted counters, threshold action,
return value, errno, timer cancellation, tree removal, callback, last-use close,
pending deletion and waiting-list promotion. No new probe runs after a callback or
threshold action; they may free/reuse metadata. Receive metadata is not a lifetime
object and must not change summary live counts. Native lookup remains authoritative.

## Portable acceptance

- Exact read-only generator/manifest/excerpt reproduction and independent complete
  postimage admission; reject final-preimage drift without partial output.
- Compile actual patched ID/port/send, pending comparison/constructor/destructor,
  reply callback, queue promotion and timer bodies with modeled surroundings. Keep
  BSD notices and trailing-whitespace-only excerpt normalization; no native ABI claim.
- Independent complete 128-byte vectors for accepted, wrong ID/address, wrong point,
  error/short, IPv4/IPv6, DNS ID/FD zero, repeated receives, nested parents and cleanup
  after a callback frees service state. A callback retry must allocate a fresh pending
  attempt and preserve shared socket identity until its final release.
- Observable original return/errno/counters/threshold action/order; no cancellation
  or delivery on rejected replies. Test absent/off/untagged zero work, bounded lengths,
  metadata/error rejection, receive-ID wrap, clock/trace faults and continued native
  accepted/drop behavior after probes stop. Direct snapshot use survives freed inputs.
- Strict C99 and ASan/UBSan in both port modes; checker race/bounded fuzz, clean signed
  DCO `make verify`, compatibility and source-bound evidence updates.

## Limits

A copied lookup outcome establishes no completed syscall, packet match, byte capture,
real native ABI/timing, service/worker callback chain or full resolver graph. Real
red-black tree mechanics and socket/address library ABI remain modeled. Threshold
and interested callbacks use injected hooks; their internals are outside this scope.
Native diagnostic compilation, #55/#56/#57, M1, historical failures, performance/soak,
backend adoption and personal-use acceptance remain open.
