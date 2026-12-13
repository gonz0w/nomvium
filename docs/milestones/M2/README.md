# M2 focused private record-model packet

The maintainer adopted the [serialized intended-state owner semantics](owner-state-semantics.md)
on 2026-10-21: durable intended state, review-only integration first and pending
native failure blocking further normal changes until authorized recovery.
Physical storage, caller/lifetime proof and positive owner integration remain
unimplemented/unqualified as detailed there; no native authority follows.
The [bounded owner/backend proposal](owner-backend-proposal.md) now recommends a
co-located owner, fixed checkpoint files, joint final review admission and an
explicit operator-fenced restore/clone profile. That checkpoint/cold-recovery
direction was adopted for scoped source work at12:16:56UTC on2026-10-21.
The [first pure checkpoint contract](checkpoint-source-contract.md) and
[codec/staged startup source](../../testing/owner-checkpoint.md) add no
successful owner provider, actual IPC or native publication operation. Future
publisher authority and unannounced rollback/live-clone support remain excluded.

Status: Adopted for scoped source implementation after independent design review
on 2026-10-20. Refs #63/#64; DNS-03/DNS-06.
Read [requirements](records-PRD.md), [design](records-EDD.md) and
[tests](records-TDD.md) together. R-M01/1's in-memory draft model is in scope.
This is no adoption of a DNS daemon, zone-file format, storage system, apply API,
DHCP provider contract, serving path or native authority.

The independently reviewed R-M02/1 extension adds a bounded supplied-draft manual-change preview:
[requirements](manual-preview-PRD.md), [design](manual-preview-EDD.md) and
[tests](manual-preview-TDD.md). Its design and independent vectors were reviewed
before implementation; no publication authority follows from a preview.

The independently reviewed R-M03/1 [requirements](manual-admission-PRD.md),
[design](manual-admission-EDD.md) and [Test Design](manual-admission-TDD.md)
add a fixed-snapshot manual-admission policy under Cam's approved single-admin,
explicitly assigned private-zone scope. It compares a separately authenticated
principal, exact stamp/current/candidate revisions and both changed record zones.
Identity verification and live-owner freshness remain separate; the returned
complete review is not an apply capability. Native validation, generation
allocation, serialization, persistence and recovery are not implemented here.

The broader M2 packet and M1 backend/publication/privilege/recovery decisions
remain incomplete. #63 is materially advanced, not wholly closed. #64 gains a
bounded implementation after scoped review; its native publication and ownership
acceptance remains open. The [portable cleanup repair](https://github.com/gonz0w/nomvium/pull/213)
covers #212. [Bootstrap qualification](https://github.com/gonz0w/nomvium/issues/177)
still requires native construction, ownership, lifetime and memory evidence
within the strict 134217727-byte gate.

The [administrator access decision](admin-access-decision.md) and its scoped
[PRD](admin-access-PRD.md), [EDD](admin-access-EDD.md) and
[Test Design](admin-access-TDD.md) describe selected **model A**. Source and
runtime qualification remain separate from that adoption. They compare a dedicated appliance secret with an enrolled
OpenBSD-account verifier and recommend the former with explicit local custody,
recovery and session invalidation. The operator selected dedicated-secret model A;
the bounded verifier/session core supplies source identity only. No credential,
listener, current-owner or publication authority is created.

The bounded [A-CORE/1 contract](admin-core-contract.md) freezes the first real
verifier/session source increment. Real provisioning, transport and native
publication authority remain unavailable.

[A-BOOT/1](admin-bootstrap-contract.md) continues the same capability with a
fixed protected verifier-file loader and one-attempt shared management bootstrap.
Its opaque policy label establishes no active owner or zone rights. Independent
configuration/operation/state expectations were signed before bootstrap Go;
actual provisioning, service/HTTP/CLI wiring and native qualification remain
separate. A failed first startup cannot be reset or retried in the same process.

[A-HTTP/1](admin-http-contract.md) adds the finite authentication protocol and
in-memory handler source: exact parsed-request grammar, shared prebody login and
authenticated work slots, stateless five-minute prelogin MAC/CSRF pairing,
nonrenewing final session admission, bounded templates/fixed errors and exact
new-row cleanup on failed output. Prelogin pairing can replay within its window;
clearing its cookie does not establish single use. The original26constructor,
12crypto,219request and8script/52step independent literals were signed at
7a6e4083776773748625d2d9adde258e6823ea7d before HTTP Go. Later focused Unicode
and clock-panic regressions close review findings without changing that freeze.

These are in-memory handler checks, not a running management service or complete
CLI. A real entrypoint must enforce connection/header/raw transport bounds and
qualify actual deadline/no-drain behavior; net/http parsed fields and handler
Read/Close counts do not prove raw framing or server cleanup. The current-owner
bridge, policy-reference resolution, real assignments/current revisions, durable
nonreused ownership generations and publisher caller enforcement still require
their own design and integration. No successful owner provider is fabricated.
Native provisioning/ownership/lifetime/RSS/publication qualification is unrun;
strict134217727bytes remains unchanged.
