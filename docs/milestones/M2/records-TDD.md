# R-M01/1 source Test Design

Status: Adopted scoped source Test Design, independently reviewed 2026-10-20.
Native/serving acceptance remains unexecuted.

Before implementation, an independent reviewer supplies literal normalized
catalogs and canonical export/hash vectors using a separate Python oracle.
Include set permutations, IPv4/IPv6 reverse ownership, mixed manual/external
provenance, TTL boundaries and exact opaque-source fidelity. No product helper
calculates expected bytes or transition outcomes.

Exercise byte/container/collection/label/ID/TTL exact and cap+1, malformed and
duplicate JSON, Unicode/surrogate repair attempts, family/scope/mapped/multicast/
unspecified addresses, invalid reverse owners, cross-zone names, overlap,
unsupported types, duplicate records/RDATA and owner/RRset-TTL conflicts.

Independently enumerate manual transition oracles: add/delete/update manual,
unchanged external, external change/delete/relabel/re-ID, new external, manual
takeover of a protected name and zone changes. Export/ParseDraft round trips and
caller/returned-byte mutations must preserve the original draft and revision.
No query, command, socket, timer, key, daemon, lease or publication fixture.

Run bounded ordinary/race/parser-fuzz checks and repository verification after
source and fixture review. Portable passes qualify only this model. Real native
authority, authenticated callers, durable desired/published/observed state,
import/export privilege, drift/recovery and M1/M2 acceptance stay open. Keep all
failed attempts and the existing resource/native/deployment restrictions.
