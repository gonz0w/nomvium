# SC-E01: closed charged envelope and one-use diagnostic consumer

Status: **Approved for inert source implementation only, 2026-10-19.**
Date: 2026-10-19. Refs #177/#55/#22.
Parent: [SINGLE-C/1](SINGLE-C-CLOSED-OWNER.md), reviewed in PR210 at
`9ff575a5f18b0034a8cde75544b70579fadc5e1a`.

Delegated engineering adoption: the maintainer authorized the smallest complete
charged producer/consumer implementation under the reviewed parent contract,
including required source-contract adoption after independent review. Fresh
design review cleared revision SHA-256
`51490480db0c31299c27c40d9bf7c26b56caa457c139099559b0ac78402ded47`
after resolving preflight ownership and repeated-result accounting; review report
SHA-256 `7e02f6239ac1b8f7512eb00c576b0396e144b0c40dab22d4826fb242300c8fcb`.
This decision adopts only the scope below. Implementation needs its own fresh
review and checks. No positive native entry or complete memory proof is adopted.

## Exact source slice

Implement a closed job-1 preparation envelope and its single-use diagnostic
consumer. This is the first bounded producer/consumer component, not the complete
native owner. It closes arbitrary argv/backing and result-consumer shapes for
this component. It never calls the old callback-bearing runner, opens a file,
starts a process or grants positive admission. The full job's parser/control/
failure/authority/baseline proof remains missing and is reported on every result.

Use fixed-size value-only input facts: a canonical absolute root in a 1024-byte
array with an explicit length, scalar original entry/end/ordinal values, fixed
source/image identities, and one fixed typed *preparation failure observation*.
The latter preserves its raw operation/return/errno/status/identity/offset values;
it is not a replacement or cap for the complete native failure journal. No input
contains a string, slice, map, function, interface, FD or pointer-owned backing.
The caller must not mutate borrowed input during preparation. Input stays with
its precharged caller owner until preparation copies it into prepaid storage;
later mutation is detached.

The producer derives only the fixed outer image `ROOT/supervisor`, argc 1,
COMMAND/v2/job1/ordinary/root-child EUID0 and the exact registry identity of
`./fixture zero` under the existing fixed environment. Validate root/path bounds
and canonical segments before deriving the image. The **whole image path** must
fit the existing 1024-byte route bound; no arbitrary smaller argv or evidence
limit. Root must name a nonempty canonical directory below `/`, consistent with
the future exclusive private namespace; `/` itself is not an exclusive root.
No `[]string`, caller vector, executable selector or callback is produced.
This value envelope is not evidence of installed image/path authority.

## Accounting and lifetime

An object-local accounting owner is a value-model seam with **no production
issuer**. Its zero value and copied identity reject. Tests construct synthetic
accounts; numeric baseline/remaining values do not authenticate a complete B or
permit a native job. The future enclosing trusted native producer must issue it
only after its real full-plan proof; that issuer is absent in SC-E01.

Keep L=134217727. The existing account, borrowed input, caller pointer/scalar
argument/result slots and bounded constructor/preparation/consumer scalar call
workspace belong to the already retained caller baseline B. Synthetic fixtures
supply that baseline; its numeric value is **not** evidence of real B. No full
array is passed or returned by value. Nil/zero/copied/busy/insufficient accounts
return only a scalar status before reading or copying input; original raw facts
remain in the caller's charged input. No production account constructor exists.
The full native producer and authenticated B issuer remain absent.

A constructor atomically checks and debits a source-derived fixed component
charge **before any component-owned allocation or input validation**. It creates
exactly one owner and one detached output cell, returns their pointers and a
scalar status, and binds both to that account. The charge includes their full
inline capacities (retained facts, envelope and output copies) and conservative
fixed digest-comparison/vector-literal workspace. Account/input/callframe storage is in B and
is not charged a second time. There are no caller manifest rows, arbitrary error
objects, functions, strings, slices, maps, formatting, refunds or repeated
construction. Checked arithmetic rejects negative/out-of-range B, overflow and
cap+1 before debit. Source-derived `unsafe.Sizeof` sizes bind the target layout;
they prove this fixed component's logical storage only, never Go heap/RSS or the
whole-job manifest. Every unpriced whole-job family remains explicit.

Preparation burns its single attempt and copies the complete fixed input into
its already debited owner **before validation**, preserving raw preparation
observations even on malformed roots/lengths/identities/epochs. It records a
separate validation status and derives the fixed image only for valid facts.
Nil input records a separate missing-input status. Repeated/busy/copied calls
return only scalar statuses and cannot replace retained facts or allocate backing.

Consumption burns the owner before writing exactly once into its prepaid output
cell. It returns **only a scalar status**, never a diagnostic array/error/result.
Calling it before preparation burns the owner and records that refusal. The
output always reports missing whole-job proof and denies native entry. Callers
must observe/mutate output only after consumption has completed and serialize
output access; it is detached from the retained owner. There is no accessor that
materializes new copies. A self-identity check precedes locking; account owner
identity rejects copied owners. TryLock refuses contention without a queue.
Repeated/busy/copied consumption cannot modify the first output, refund, reset,
or create further component-owned backing. These scalar refusal paths do not
create another result: their pointer/scalar/callframe storage remains the caller's
precharged boundary, including adversarial extra calls. They do not license an
additional large copy/export/recheck under this reservation. The future enclosing
finite call graph still must price every caller activation and export.

### Implemented component manifest (reviewed 64-bit layout)

| Site/owner | Maximum count and capacity | Acquisition/retention/failure |
|---|---|---|
| Owner allocation, account-owned | 1 x 2384 bytes | After debit; retained through the enclosing arm, including validation/consume refusal |
| Detached output allocation, enclosing arm | 1 x 2360 bytes | After debit; written once by consumer, retained through the arm; no later accessor/copy |
| Fixed zero comparisons and vector literal | 3 x 32 bytes | Conservative additive workspace allowance; prepaid even when validation stops early |
| **Component debit** | **4840 bytes** | No refund; `B + 4840 <= 134217727` only permits this inert component |
| Account/borrowed input/scalar caller frames | **Pre-existing B, unproved** | Caller-owned before construction; every refusal preserves caller input without a new diagnostic allocation |

Owner includes 24 pointer-header bytes, 1192 fixed fact bytes, 1160 envelope
bytes and 8 bytes of rounded status/flags. Output includes facts, envelope and
8 rounded status/missing-proof bytes. Tests independently derive these layouts.
Source `unsafe.Sizeof` derives the debit without a caller override. The constructor
refuses unreviewed pointer widths. No production account issuer or actual B exists.
Runtime allocator/stack overhead, native resources and all whole-job families
remain separate missing proofs, never inferred from these component sizes.

## Test Design and evidence limits

| ID | Required portable behavioral observation |
|---|---|
| E-ENTRY | Only fixed job1/v2/ordinary/argc1 and existing registry identity are produced; no vector/callback/FD/launch API |
| E-BOUNDS | Exact whole-path bound accepted; cap+1/length overflow/NUL/dot/duplicate-slash/nonabsolute roots preserve raw facts and reject derivation after the prepaid debit; UTF-8/ordinary path bytes are not rewritten |
| E-DETACH | Mutating prepared input or the returned result cannot change retained facts; no string/slice/map/interface/function backing is retained |
| E-CHARGE | Independently derive every manifest size/count; exact L total accepted as a component debit only, L+1/negative/overflow/zero or copied account rejects; no refunds |
| E-FAIL | Nonzero and unusual original typed return/errno/status/identity/offset values remain exact, with the independent component refusal separate; no native failure is synthesized or repaired |
| E-ONCE | Concurrent consumers, a copied owner and a copied account cannot obtain a second retained result or debit; failed and successful consume attempts cannot reset the object |
| E-DENY | Every complete component result still denies full native admission; current ten-job pre-side-effect refusal and all existing evidence retention remain unchanged |

Also test insufficient constructor refusal without reading input, consuming before
preparation, repeated malformed preparation and unchanged prepaid output on every
later refusal. Derive the B/component boundary independently in each case.

Use finite synthetic fixed values, deterministic concurrency barriers and ordinary/
race/bounded input fuzz tests. No OS child, socket, certificate, native ABI or
installed-file qualification is involved. Run required `make verify` on the clean
signed implementation candidate. Independent review must verify the complete
component manifest and all constructors/consumers, not infer bounds from observed
allocations or small payloads. Host measurements cannot prove Go heap/RSS.

Adoption covers **SC-E01's inert source scope only** after independent review and
the delegated engineering decision recorded here. Parent SINGLE-C/1's positive
entry, actual native main/guards/FDs/complete original-failure journal and full
enclosing memory proof remain unadopted/unimplemented until separately proved.
All original caps, deadlines, authorities and native/DNS acceptance stay intact.
