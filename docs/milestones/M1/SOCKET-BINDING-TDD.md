# Outgoing UDP socket binding placement Test Design

This bounded component of the authorized M1 research spike extends
[response/delay timers](RESPONSE-TIMER-TDD.md), under the [probe EDD](UDP-PROBE-EDD.md)
and [complete Test Design](UDP-PROBE-TDD.md). PROBE-03–PROBE-08 apply only to outgoing
socket binding metadata. Send/reply/service-action, complete native resolver and
collector/matrix qualification remain open.

## Placement boundary

Extend the cumulative six-target patch against unchanged OpenBSD 7.9/official 023
preimages. Preserve all earlier artifacts/core; independently pin patch and complete
postimages. No event-wrapper/whitelist, native build input or runtime dependency.

Store a value-only socket tag in the communication point, zeroed by its original
UDP constructor's calloc. After the original port setup/listening call, allocate a
fresh binding ID with actual FD and the pending's fixed corpus case; do not copy
service/pending/attempt into socket boundary records. Shared same-case use retains
one generation. Reuse of a communication object/FD after closure gets a new ID.
Reject duplicate tags, invalid/mismatched FD, sharing with untagged or different-case
ancestry and reusing an untracked active binding as sticky lost coverage. Preserve
native selection/return/reference counts, retries and errno even when probes stop.

Before last-use close, retire only a tagged binding; a nonfinal use emits no end.
Retire tags before unused-list/active IPv4/IPv6 shutdown communication-point deletion.
Use only copied case/FD values, never a retired service. A binding is not a completed
open/close syscall or successful event registration. No send success is inferred.

## Portable acceptance

- Validate all preimages before construction; reproduce cumulative artifacts and
  bounded actual-source excerpts without source writes. Independently admit full
  postimages and reject drift without partial output; earlier identities unchanged.
- Compile actual patched `select_ifport`, `portcomm_loweruse` and full
  `outside_network_delete` bodies with modeled surrounding types/injected native
  hooks. Retain original BSD notice and only trailing-whitespace normalization;
  excerpts never become native build inputs.
- Test both explicit/randomized and disabled-randomization branches; independent
  full payloads for open/final close, same-case shared use, repeated FD/object reuse,
  cleanup after service retirement and active/unused IPv4/IPv6 shutdown.
- Exercise no-family, shared-port selection exhaustion, socket unrecoverable/in-use
  failures and bounded retry, connect rejection, event-listening failure observation,
  duplicate/invalid/mismatched tags, ambiguous/untracked shared ancestry, identity
  wrap and clock/trace faults. Original calls/order, flags, returns and errno remain.
- Run warnings-as-errors, ASan/UBSan, checker race/bounded fuzz, clean signed/DCO
  `make verify` and candidate-specific documentation/compatibility updates.

## Limits

Modeled native structures/hooks cannot qualify native ABI, syscall outcomes, real
library/timing behavior, actual send/read/wire correlation or complete graphs.
Pending/service shutdown callbacks outside this socket component are not accepted
by socket cleanup. Full #55/#56/#57, M1, historical failures, performance/soak and
personal use stay open. No runtime patch adoption, installation or support claim.
