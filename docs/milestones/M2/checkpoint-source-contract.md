# O-CP/1: immutable checkpoint codec and staged startup

Status: scoped source contract cleared by independent content review before Go.
2026-10-21. Implements the first pure slice of the
[adopted checkpoint/cold-recovery direction](owner-backend-proposal.md), not its
filesystem, lifetime, policy-loader, auth bridge or native publisher adapters.
Read the [logical owner semantics](owner-state-semantics.md),
[R-M01](records-EDD.md), [R-M03](manual-admission-EDD.md) and their Test Designs.

## Scope, data and authority

Add `internal/ownercheckpoint`, Go standard library and existing internal/records
only. `Parse([]byte) (*Checkpoint, error)` accepts untrusted bytes and returns
immutable unbound data. `Export() []byte` returns a detached canonical encoding.
`Summary() Summary` returns detached value metadata, including a copied zone list.
`StageStartup(*Checkpoint) (*Checkpoint, error)` stages a data-only next startup
checkpoint. Nil/zero objects are invalid; there is no exported field constructor,
setter, reset, file path, callback, clock, entropy, goroutine, socket, process,
store, authority factory, auth-manager input or native operation.

Copying a Checkpoint value may alias immutable private storage safely. It does
not copy an ownership reservation. Parsing or repeatedly staging the same input
does not allocate, consume, reserve or issue a generation. Only a future real
serialized owner and qualified durable commit could do that. Summary fields and
checksum are data, never AuthorityStamp/current-owner/native evidence. No
production current-owner provider or bridge is introduced.

The codec preserves asserted intended/pending/historical-ack data; it neither
authenticates those assertions nor observes DNS. Current policy, seed provenance,
namespaces/assignments, process lifetime, final owner/auth admission and independent
publisher rights remain mandatory external gates. No local counter/checksum
detects unannounced VM rollback/live cloning. Strict process maximum remains
134217727 bytes; byte/cardinality caps are not RSS/native qualification.

## Exact binary checkpoint format

All integer fields are unsigned big endian, with no padding. `u8`, `u32`, `u64`
have widths 1,4,8. Fixed digests are raw32 bytes; all byte values, including zero,
are permitted. They are not credentials or authentication tags.

The whole file is:

1. Exact ASCII magic `nomvium-owner-checkpoint-v1\n` (one LF, no BOM/NUL/CR).
2. `u32` payload length, exactly the following payload's byte length.
3. Payload in the order below.
4. Raw32 SHA-256 of `nomvium-owner-checkpoint-checksum-v1\n` followed by the
   exact magic, length and payload (the checksum excludes itself).

The payload is:

| Order | Encoding and constraints |
|---|---|
| Incarnation | `u8` length1..32 then bytes: first lowercase ASCII letter, remaining lowercase ASCII letters/digits/hyphen (R-M03 identifier syntax). |
| Generation | `u64`1..MaxUint64. This is asserted/staged data only. |
| Policy digest | Raw32 bytes; no policy-reference resolution or scope follows. |
| Durable phase | `u8`: Ready=1, Pending=2, RecoveryRequired=3. No Busy/Retired phase is persisted. Ready means asserted review-ready intended state, not healthy DNS. |
| Intended catalog | `u32` length1..65536 followed by canonical R-M01 Export bytes. |
| Historical-ack presence | `u8`0 or1. If0, no historical fields follow. |
| Historical ack, if present | `u64` attempted generation1..current generation; raw32 opaque receipt digest; `u32` catalog length1..65536 and canonical R-M01 Export bytes. This is an unverified historical assertion. |
| Pending presence | `u8`0 or1. If0, no pending fields follow. |
| Pending, if present | `u64` attempt generation1..current generation; raw32 intended R-M01 revision digest; raw32 base-ack revision digest (zero32 when ack absent); `u8` operation=1 (manual-records); `u8` count1..8; each zone is `u8` identifier length1..32 then bytes, strictly increasing by ASCII bytes. |

No other field, suffix, trailing byte, alternative encoding or optional padding.
The whole input, including magic/framing/checksum, is at most196608 bytes.
The current format's structural maximum may be lower; do not pad to the cap.

Embedded catalogs pass existing ParseDraft and must byte-equal its Export result;
reject semantically equivalent noncanonical JSON. Do not expand R-M01 syntax,
cardinality, provenance or namespace rules. This is not a new public record API.
R-M01 revision means `sha256:` plus the digest over its existing domain and
canonical Export bytes. The pending intended digest must equal that revision's
raw digest. With ack present, pending base digest must equal its catalog revision
and pending attempt generation must be greater than the historical ack generation.
Without ack, base digest is exactly zero32; the presence byte carries absence.
Zero is not used to reject a real digest. Pending zones must exist in the intended
catalog, with no duplicate/noncanonical order; codec membership is not permission.

Ready requires no pending intent. Pending and RecoveryRequired require one.
Historical ack is optional in every phase. Catalogs retain complete external
context; the codec does not select a native backend or authenticate history.
It does not compare last-ack/current native effects or grant a zone transition.

## Parsing, export and errors

Exported fixed errors: ErrInput, ErrLimit, ErrExhausted. Every parse refusal
returns nil with ErrInput or ErrLimit, no partial object/raw error/content.
Parser order:

1. Input longer than196608: ErrLimit before parsing/length-based allocation.
2. Invalid magic, missing framing/checksum, declared payload length unequal to
   actual bytes, or incorrect checksum: ErrInput before decoding payload fields.
3. Decode payload in the table's order. A catalog length above65536 or pending
   count above8 returns ErrLimit when encountered. Zero lengths/counts, overlong
   identifiers, invalid enums/flags, truncation or bad fields return ErrInput.
   Validate scalar constraints immediately as decoded, including generation
   nonzero. Generation upper/order relations between fields are cross-field
   checks, deferred until the whole payload. Check declared field bounds before
   slicing/allocating. Never allocate by an unchecked wire length or retry a
   parser. Pending count0 is ErrInput.
4. Existing catalog parse/canonicality failures map to ErrInput. Once the complete
   payload is decoded, refuse leftover payload bytes, then validate
   phase/presence, digest/generation relations and pending zone membership.

Checksum comparison is fixed-width, not a credential check. No warning/log echoes
bytes. The parser retains only detached strings/digests/immutable parsed Drafts
and at most eight privately retained zone IDs. Export rebuilds this exact format
with a bounded writer, preserving metadata, complete catalogs and the digest.
Nil/zero Export returns nil; nil/zero Summary returns all zero/empty fields and
nil zones. Export/input/view mutation cannot change retained state or its copies.
No public accessor returns a mutable map/slice/backing catalog byte buffer.

Summary has Incarnation string, Generation uint64, PolicyDigest [32]byte,
Phase (Ready1/Pending2/RecoveryRequired3), IntendedRevision string,
HasAck bool, AckGeneration uint64, AckRevision string, AckReceiptDigest [32]byte,
HasPending bool, PendingGeneration uint64, PendingIntendedRevision string,
PendingBaseRevision string, PendingZones []string. Absent fields remain zero or
empty/nil. PendingBaseRevision is empty when historical ack is absent, even
though the pending wire field then contains the fixed zero32 absence sentinel;
do not display that sentinel as an asserted R-M01 revision. Phase uses numeric
values1/2/3 in independent fixture JSON, with digest fields as raw32 hex strings
and errors named input/limit/exhausted. This is detached diagnostic metadata,
not a trusted owner snapshot.

## Pure startup transition

StageStartup nil/zero -> nil/ErrInput. MaxUint64 -> nil/ErrExhausted, original
unchanged. Otherwise create immutable data with generation+1 and all other
metadata/catalog/ack/intent fields preserved, except Pending becomes
RecoveryRequired. RecoveryRequired stays so; Ready stays Ready. The pending
attempt generation does not advance with startup. Its exact target/base digests
and complete catalogs remain unchanged; no failed attempt is cleared or retried.

No mutation, durable commit, clock/entropy or active-owner check occurs here.
Calling StageStartup twice on the same input deliberately yields identical
candidate bytes. This is NOT a singleton allocator, rollback detector, generation
consumption receipt or permission for either candidate to become current.
The future real owner still needs write admission, durable commitment, final
still-active check, unique lifetime and shared Manager final admission. Retire
after write admission can leave disk committed while forbidding Ready exposure;
this pure data function cannot implement or qualify those operational facts.

## Test Design and freeze before implementation

An independent reviewer authors a separate standard-library oracle and literal
valid encodings/revisions/checksums, malformed packets, expected Summary/error
results and exact staged-startup outputs before product Go exists. Freeze and
hash contract+oracle+generated literals in a signed DCO commit first. Original
expectations stay retained; later regressions have explicit later provenance.

Cover all three phases, missing/present historical ack, pending with/without ack,
same-catalog newer attempts, exact MaxUint64/exhaustion, restart retention,
repeat staging and detached input/export/view/value-copy mutation. Include
identifier/case/ordering/duplicate/unknown-zone, all flag/enums, length/count
zero/exact/cap+1, huge declared lengths, truncation at every field boundary,
wrong magic/declared total/checksum/trailing bytes, recomputed-checksum invalid
semantic fields and noncanonical/malformed embedded R-M01. Use public synthetic
digests and reserved private test catalogs only; never real credentials, policy,
host inventories, live state, provisioning or native operations.

Run bounded ordinary/race tests, focused vet/static analysis, parser fuzzing and
OpenBSD/amd64 compile-only evidence through the owned portable runner. Run the
required ordinary repo checks; applicable advisory checks must use reviewed
local data/access and remain distinct from native/security deployment gates.
Fixture sizes/input/workers/runtime are capped; no listener, real owner-store,
native subject or live DNS fixture. Independent source review must check both
the codec and the absence of authority/operational effects. Portable passes never
qualify real storage, caller/lifetime/RSS, restore, auth bridge or publication.
