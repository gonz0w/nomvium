# Single C component memory admission — proposed contract and Test Design

Status: **Proposed; unadopted; positive admission denied.**

The [SINGLE-C/1 closed producer/consumer recommendation](SINGLE-C-CLOSED-OWNER.md)
now specifies the proposed argv, fixed operation/failure boundary, consumer
lifetime and complete additive budget rule. It does not supply an implemented
producer or a passing memory proof; the historical worksheet below is unchanged.
Owner decision required: Cam. Initial source reviewed: `edfe7975d0f8f859a9f95b3d23b19f8d3542ac15`.
The worksheet below incorporates the subsequent line-cursor scratch change;
its historical subtotal is preserved explicitly. This is not design adoption.
Scope: one fixed COMMAND/v2 component in existing Draft #206, connected to #177.
Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01, M1-09.

This proposal does not change the adopted [completion transport](NATIVE-COMPLETION-TRANSPORT-TDD.md),
[C owner](C-SUPERVISOR-TDD.md) or [complete integration](NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
contracts. It neither grants native execution nor implements a positive admission
entry. The current ten-job entry remains denied. Existing individual component
methods remain research seams requiring their caller's authority; their existence
is not a complete memory-admission guarantee. No new operator/API selector,
permission, retry, fresh clock, budget refund or reduced cap is introduced here.

## Exact useful workload and existing authority

The candidate is **one existing job 1**, COMMAND/v2, `completionOrdinary`, inner
registry vector `./fixture zero`, through
`completionRunner.runCOwnerQualification(ctx, spec, facts)`. It checks one ordinary
zero-status publication, complete history, capsule/source/image comparisons and
outer cleanup. Its isolated outcome can diagnose transport/lifecycle integration;
it cannot substitute for the ten distinct qualification jobs, inert ABI/clock
prerequisites, full bootstrap controller, compiler replay or artifact admission.

The accepted transport adoption permits bounded reader/comparison/accounting
research. The C owner contract already requires a fixed authenticated registry,
complete reservations and no caller-supplied argv before connecting a native
caller. It does **not** provide the closed Go producer or memory proof proposed
below. Job 1 uses one primary job and, when natively implemented, two controlled
processes: outer supervisor and direct inner fixture. Host tests with an actual Go
outer and modeled inner evidence do not demonstrate those two native processes.

Preserve the ordinary 1-second/100-poll C execution, 10-second Go completion and
existing cleanup windows, plus original enclosing stage/guest/VM ends. No compiler
or other job is included. All previous source, installed-input, namespace, ABI,
clock, wait/cleanup and VM authority remain independent prerequisites. A successful
memory check would grant only this component's byte reservation, never those facts.

## What is and is not provable at the reviewed source

| Fact | Source evidence and boundary |
| --- | --- |
| Fixed inner command | `c_owner_history.go:cOwnerVector(1)` and the native bootstrap registry select `./fixture zero`; `cOwnerKind(1)` is ordinary. This does not enumerate the still-unwired outer native launch argv. |
| Existing reservation | `c_owner_completion.go:cOwnerV2HandoffReserve` charges 8,732,679 bytes before launch: original history/streams/capsule prefixes and the separate packet decode allowance. It is not complete job storage. |
| Three successful-path history parses | Initial parse in `runCOwnerCheckedLocked`; fresh parse via `compareCCompletionPacket` → `checkCOwnerQualification`; another fresh parse in the final qualification check. A caller's later recheck/export would be additional. |
| Parser major buffers | On the tested 64-bit layout, per parse P=24,080,384 logical bytes: 2H+R*480, H=8,200,192, R=16,000. Three calls give 72,241,152 bytes cumulatively, without subtracting last use. This excludes conversion/error/fixed cursor work and allocator costs. |
| Ten successful-path publication reads | Two outer original streams, three inner original streams, three inner rereads and two outer rereads. Each reader can allocate a 32 KiB scratch buffer plus its extent-capacity result. Failure-only attempts and all guard work require a separate path proof. |
| Two callback copies | `supervisor_completion.go:runLocked` independently copies outer output/stderr before calling the C checker, up to two stream maxima. These are additional to the retained outer originals. |
| No ten-item snapshot in this call | The individual method does not call `collectCOwnerInventory` or `inventorySnapshot`. This does not waive their existing independent charge if any consumer later invokes them. |
| Args are not bounded before copying | `runCOwnerCheckedLocked` and `runLocked` clone `Launch.Args`; current shape checks only require a nonempty list with the expected first path. The adopted fixed-vector premise is not yet implemented by a closed native producer. |
| Error and callback storage is not bounded | Guard/provenance/reservation functions can capture arbitrary state or return arbitrary error objects/strings. `errors.Join`, outer history and failure receipts can retain them before export text is clipped. A deadline supplies no byte ceiling. |

The last two gaps are **mathematical non-bounds of the current callable shape**,
not missing benchmark measurements. A list of m arguments alone requires at least
m string headers for its first clone; m has no enforced maximum. A callback may
retain an arbitrary L-byte string even if it returns immediately. No finite
constant derived from observed successful fixtures bounds either family. This
argument does not execute large allocations or establish that arbitrary inputs
possess native authority; it shows why the missing trusted producer is necessary.
For example, 8,388,608 empty-string arguments need 134,217,728 bytes of copied
string headers on the tested 64-bit layout, exceeding the strict ceiling before
binding checks. This is a nonexecuted counterexample, not a stress-test result.

Other gaps are finite-looking source obligations whose complete bounds have not
been derived: maximum guard/control/digest invocations on success and failure,
outer history growth and copies, checked-read extents after short reads, temporary
format/conversion buffers, namespace/path/error backing and all enclosing retained
state. Compiler allocation behavior, allocator metadata/size classes, stack growth
and OS RSS cannot be proven by adding logical slice lengths. The existing export
ceiling must not be relabeled as an RSS guarantee.

## Proposed closed producer and consumer obligations

These are requested design obligations, **not accepted policy or implemented APIs**.

1. A source-bound trusted producer constructs only job 1 and its exact outer launch
   vector from a reviewed registry. Enumerate every outer argument and derive its
   count and byte maximum from fixed literals/canonical bound fields before any
   clone. Do not invent a smaller arbitrary argv cap. The absent native outer main
   and its exact argv are an explicit unresolved adoption input.
2. Canonical namespace/held-route strings must have validated bounds before copying
   or path resolution, including backing ownership and temporary filepath/error
   strings. Existing 1024-byte route constraints may inform the proof, but they
   cannot retroactively bound allocations made before their checks. A producer
   must include caller-owned backing in its retained baseline or establish a
   reviewed bounded-copy boundary; a short substring is not small backing.
3. Replace arbitrary callback implementations with independently authenticated,
   source-bound fixed implementations whose captured state, operation count and
   allocation/error behavior have a complete derivation. A boolean claiming
   "bounded", an opaque certificate or a no-op callback is not proof. Runtime
   validation cannot inspect an arbitrary closure to establish these properties.
4. Specify a bounded failure representation before invocation, including original
   operation/raw errno/status/identity and required diagnostics. Existing 4096-byte
   exported strings are not such a producer contract. Preserve original failures
   and any explicit truncation; silently discarding error objects, replacing a
   failure with success, or shrinking failure retention to fit is prohibited.
   Any representation/ownership change needs explicit adoption and tests.
5. Enumerate every original, callback copy, parser call, control verification,
   digest/read buffer, snapshot/export and failed/skipped frame for this one
   producer/consumer path. Use enforced source maxima, not emitted lengths as
   authority. Short reads charge full allocated capacity, even with a tiny len.
6. Retain all mandatory originals through the existing postchecks and failure
   export. Charge additive allocations conservatively without a refund for last
   use, assignment replacement or assumed GC. Any alternative reuse/transfer
   design requires its own explicit ownership and lifetime proof/adoption.
7. The fixed consumer must enumerate later rechecks/copies or reject them as outside
   this reservation. Its retained result remains charged to the enclosing arm.
   Do not grant a fresh 128 MiB allowance because this component is smaller.

## Complete charge worksheet — unresolved cells mean denial

Let L=134,217,727 bytes, M=65,537, H+=8,200,193 and C+=4097. The enclosing trusted
producer supplies an independently proven retained/reserved baseline B, including
other required stages; it is not caller-selected free capacity. Every addition and
multiplication must be checked before committing any debit. Counts refer to source
operations and allocation ownership, not to observed small successful outputs.

| Charge term | Known amount or required derivation | Current status |
| --- | --- | --- |
| Existing v2 handoff E | 8,732,679 bytes; retain existing reservation unchanged | Known necessary charge |
| Three parser major-buffer sets 3P | 72,241,152 bytes cumulatively on tested layout | Known structural subtotal only |
| Callback outer copies | At most 2M=131,074 logical bytes on successful path | Success path known; include failure paths in final proof |
| Five successful reread payloads | H+ + 4M=8,462,341 logical bytes | Success path known; allocated cap, not returned len |
| Ten reader scratch buffers | 10×32768=327,680 bytes on successful path | Success path known; failure-expanded call ceiling unresolved |
| Fixed spec, receipt, owner/history frames | All copies, exact target layout, initial and failed returns | Unresolved complete count/layout |
| Parser extras | Token work values, scalar conversion/formatting/errors per bounded row, all three calls | Unresolved complete additive charge |
| Control and digest work | Expected/original/last/deferred capsule copies; per-verification reads; 128 KiB digest scratch per call and auxiliary state | Unresolved invocation-count and storage proof |
| Outer owner and failure work | Up to the existing 4096 history rows, backing growth/copies, every error chain/string and cleanup path | Unresolved complete charge |
| Inputs and consumer | Closed Args/path/callback/error state, retained baseline B, subsequent consumer rechecks/copies/exports | Mathematically unbounded until closed contract is implemented |
| Allocation/containment margin | Defined acceptance metric and independently supported implementation/environment evidence | Cannot infer RSS from this table |

The listed success-path portions sum to **89,894,926 bytes**, excluding B and all
unresolved rows. The arithmetic difference L−89,894,926=44,322,801 bytes is **not**
an available approved margin or evidence that this workload fits. Repeated control
verification or failure allocations may consume more. A complete producer may
still prove this workload impossible at unchanged maxima; that result must deny.
The three-parse count is a path fact, not a claim that only two live parses or a
later GC collection permits subtracting the third allocation.

At the initial reviewed source, the line-header slices added 256,032 bytes per
parse: P=24,336,416, 3P=73,009,248 and partial total=90,663,022 bytes. The current
cursor removes only those three transient slices (768,096 logical bytes total).
It does not remove field/original backing or any mandated reservation, and does
not resolve a single producer, ownership, failure or admission prerequisite.

## Proposed acceptance algorithm

This describes future obligations; no executable admission API is added.

```text
require explicit adoption of this fixed workload and complete producer/consumer
require independently valid source/input/namespace/ABI/clock/cleanup authorities
require exact job1/version2/ordinary/fixed vectors and original enclosing budgets
validate all input cardinalities/backing/path constraints BEFORE clone/callback
require every allocation/operation count and failure branch has a source bound
require baseline B is independently complete and 0 <= B <= L
remaining = L - B
for each mandatory charge (including failed/skipped/retained state):
    checked multiply count * bytes; reject negative, missing or overflow values
    require charge <= remaining; remaining -= charge
require no unpriced callback, copy, recheck, retry, error object or consumer action
atomically reserve the complete fixed charge; only then permit this single job
on any drift/overrun/uncertain cleanup: fail, retain originals and consume reservation
never retry, reset an enclosing budget, refund by GC, or advance ten-job qualification
```

At the reviewed source the first and completeness requirements fail. Result is
**Denied** before an admission debit or authorized child. No implementation may
skip an unresolved cell merely because the partial sum is below L. All ordinary
checks continue after a future memory reservation; memory feasibility is not
source/authority, expected status, cleanup or native qualification.

## Test Design and adoption checkpoint

| Case | Required observation after an adopted implementation |
| --- | --- |
| Exact closed job1 | One source-bound job, original expected zero semantics and full raw evidence; all independent authority gates remain; no ten-job/ABI/compiler promotion. Native process counts require native evidence. |
| Bounded arithmetic | Exact L accepted only with a complete actual fixed proof; L+1, negative/overflow/missing term, unknown count, or incomplete baseline rejected before any debit/callback/child. Small fabricated numeric tables establish arithmetic only. |
| Unsupported workload | Any other job, kind, vector, caller callback/argv extension, missing consumer binding or additional copy/recheck is refused without fallback. |
| Args/path backing | Overcount/oversize/substring/aliased backing and namespace drift reject before clone/resolution/launch; original owner objects are untouched. |
| Failure retention | Early/late guard/read/parse/cleanup failures keep original status and prefixes; explicit truncation cannot become success; short-read full capacity and all failure callbacks remain charged. |
| Lifetimes and callbacks | Mutation after freeze/snapshot cannot alias originals; callback state/errors have fixed enforced representation; no implicit refund from scope exit, replacement or GC. |
| Worst case and overrun | Maximum legal rows/bytes, three parses, all derived guard/read counts and every failure branch stay within the fixed complete reservation or deny before execution. No cap shrinking or time-based guess. |
| Regression scope | Existing grammar, parser fuzz/race, original ten-job denial and all current failure/ownership gates remain unchanged; native execution is separately authorized. |

Adoption must identify the exact closed outer argv/producer, error and backing
contract, consumer lifetime, accounting metric and complete charged implementation.
Only after independent review and explicit adoption may a separately reviewed
source batch implement positive admission and its meaningful success/failure
fixtures. This proposal supplies no such acceptance, and no native run or new
portable execution is needed to review this design-only checkpoint.
