# Serviced UDP callback and action placement Test Design

This scoped component of authorized M1 research extends
[reply lookup](REPLY-LOOKUP-TDD.md), under the [probe EDD](UDP-PROBE-EDD.md)
and [complete Test Design](UDP-PROBE-TDD.md). PROBE-03–PROBE-08 apply to callback/
action source placement only; native and full graph/collector gates remain open.

## Placement and safety

Extend the cumulative six-target artifact against unchanged OpenBSD 7.9/official
023 preimages. Preserve seven earlier artifacts/generators/plans and emitter core;
independently pin complete postimages. No installed software, native build input,
wrapper/whitelist, dependency or runtime fix.

Before `serviced_udp_callback` clears `sq->pending`, copy its service/case and UDP
pending ID/attempt into a reason-16 callback frame, preserving the original error.
Allocate a fresh callback invocation and copy its parent from the bounded core
stack. All six original returns use the saved ticket only, including after service
callbacks delete the service. No return probe dereferences service/pending/region
storage. Disabled/untagged inputs allocate/sample/emit nothing; invalid tagged
ancestry or error enum causes sticky lost coverage without changing native behavior.

Event 21 uses only saved service/case and current parent callback, recording the
original branch's resulting status: reason 9 UDP retry, 10 EDNS fragmentation or
no-EDNS fallback, 11 TCP fallback. Record after the original status change and before
its existing dependent call. Validate pinned status values 0..7 and reason codes;
the record establishes a decision, not transport or infrastructure-cache success.

Extend the existing interested-worker entry helper to copy pending ID/attempt from
its reason-16 parent, validating matching service/case. Preserve parent-free initial
service delivery behavior and saved worker return. Worker error conversion remains
observable; a changed native error cannot be silently rewritten to fit a ledger.
Original callback registration/removal, regional backup, caps checks, service
retirement, retry thresholds, status/retry changes, RTT/EDNS calls and errno remain.

## Portable acceptance

- Exact read-only generator/manifest/bounded excerpt reproduction and independent
  complete postimage admission; reject final-preimage drift without partial output.
- Compile actual patched `serviced_udp_callback` and full `serviced_callbacks`, plus
  prior selection/send/pending/reply/timer bodies, against modeled surroundings.
  Retain BSD notices, normalize trailing whitespace only; no native ABI qualification.
- Independent complete payloads for ordinary success/error, worker delivery, service
  deletion before saved return, timeout retry/exhaustion, fragmentation/no-EDNS and
  TCP decisions, failed dependent send, new pending/attempt and nested ancestry.
- Behavioral hooks verify list removal, multiple worker deliveries/backup restoration,
  caps conversion and failure, status/retry/RTT/EDNS behavior and original return/errno.
  Dependent UDP encoding/infra, TCP initiation, caps/parser, region and service
  destructor hooks are modeled; qualify only caller decisions and observable order.
- Exercise disabled/untagged paths, missing/mismatched pending metadata, error/status/
  reason bounds, callback ID wrap, stack overflow and sticky clock/trace faults.
  Original callbacks/actions still execute; copied metadata survives input freeing.
- Strict C99 and ASan/UBSan in both port modes, checker race/bounded fuzz, clean signed
  DCO `make verify`, compatibility and candidate-specific evidence updates.

## Limits

Direct timeout invocation is a modeled caller, not native response expiry. Dependent
TCP, UDP encoding, infrastructure/caps/parser/region/destructor internals and real
callback registration mechanics are outside this component. No packet, completed
syscall/read, native ABI/timing, complete graph or matrix is accepted. Native matched
compilation/controls and collector work remain in #55/#56/#57; M1, historical failures,
backend adoption, performance/soak and personal use remain open.
