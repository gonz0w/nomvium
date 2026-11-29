# Publisher runtime resource rebaseline

Adopted for source/profile work on2026-10-22 00:20:49 UTC, user reply
Sentinel_dd9ddaaf5ec08191b26a42a826330f08 to
Sentinel_1053f862cbf481918bde48ed789b414d. This supersedes earlier publisher
**runtime**134217727-byte ceiling statements. Evidence/export and M1 logical
retained-storage ceilings stay unchanged. No native execution, live limit or
security change, DNS publication, credential operation or deployment is approved.

## Requirement and finite policy

The original lab<128MiB limit governed evidence export/additive retained storage,
not whole-product RAM. M1 separately proposes a2GiB lab and<=256MiB steady
resolver RSS. Later publisher contracts applied128MiB to complete runtime
accounting; that extension remained binding until this explicit adoption.
The current decision retains the existing Go P/M architecture and cryptography.

The aggregate runtime planning ceiling is **805306367 bytes**, strictly below
768MiB. The finite group allowances are independently frozen before Go changes:

| Group | Maximum bytes |
| --- | ---: |
| P, including entry/target peak | 100663296 |
| M, including inherited P fork peak | 100663296 |
| Largest overlapping helper, including inherited P fork peak | 100663296 |
| All target resolver processes | 268435456 |
| All overlapping NSD authority generations | 134217728 |
| Foreground owner, stable bootstrap/pre-limit/setup/kernel costs | 33554432 |

The maximum allocated sum is738197504 bytes (704MiB). The remaining67108863
bytes is **unallocated**: no group may borrow it or another group's spare budget.
Every required group must have a nonzero closed bound. Any individual cap+1,
missing term or overflow refuses even when the aggregate would fit. This also
supersedes a universal128MiB per-process reading for DNS daemons. Go role
allowances remain below128MiB. These allocations are design ceilings, not a
numeric qualified profile and not promises that the proposed daemon peaks fit.

Retain `max(entry peak, DATA hard + STACK bound + other resident)` for each role,
child hard-limit inheritance, full shared/fork mapping charges and
`P + max(P,M) + max(P,largest-helper) + fixed groups`. Split the existing private
fixed-group envelope into resolver, all authority generations and owner/setup
bounds so a complete total cannot hide a group overrun. There is no default
profile, headroom field, parsed authority, new constructor or qualification
issuer. The existing sealed qualification interface still requires exact native
proof; arithmetic cannot produce it. Installed public entrypoints keep refusing.

## Source acceptance and remaining qualification

The versioned [independent literals](../../../internal/adminauth/testdata/publisher-runtime-v2-independent.json)
freeze exact caps, maximum fixed/M/helper charges, unallocated bytes and refusal
families. Preserve the earlier v1 fixture byte-for-byte as historical evidence.
Test exact arithmetic maxima; each group/role/entry cap+1; zero/missing/overflow;
inheritance; fork charging; retained claims, profile-change and cleanup behavior.
Use the existing connected transaction/OS-boundary fixtures rather than adding
a model framework. Native resources and process operations do not execute.

Before any positive profile, qualify exact P/M/entry/helper/loader images,
independent daemon startup bounds/configuration/caches, every generation and
thread/mapping/kernel term, compatible inherited limits and actual cleanup.
Unknown costs cannot consume the unallocated reserve implicitly. Source limits
and RSS samples alone do not establish the native upper bound. Native filesystem,
reload settlement, continuity, crash/recovery and stability gates stay mandatory.
No native publisher rewrite or alternate cryptographic snapshot is adopted.

The one separately approved full `make verify` on clean fde2feac passed in
138.118 seconds: source/tool hashes unchanged,425 recorded fixture targets absent,
owned launcher reaped/absent, no timeout/ledger error. That grant is consumed and
is not attributed to this later source change. The superseded2a990b54 request
remains unrun historical scope. New full verification needs its own exact-head
scope; focused checks and independent review accompany this source increment.
