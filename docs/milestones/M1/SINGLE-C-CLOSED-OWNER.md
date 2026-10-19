# SINGLE-C/1 closed producer, consumer and memory contract

Status: **Proposed for independent review; positive admission remains denied.**
Date: 2026-10-19. Owner: Cam. Refs #177/#55/#56/#57/#22.
Source basis: `b5e15be01fc05c5f4bde4061a33434ed6cbadb3a`.
Read the [original worksheet](SINGLE-C-COMPONENT-MEMORY-TDD.md),
[transport contract](NATIVE-COMPLETION-TRANSPORT-TDD.md) and
[C-owner contract](C-SUPERVISOR-TDD.md) together.

## Recommendation and exact outcome

Recommend a new closed **job-1-only** producer and synchronous consumer, rather
than admitting the current callback-bearing research methods. Keep the existing
additive reservation rule, mandatory original evidence and strict aggregate
ceiling `L = 134217727` bytes. No refunds, GC credit, ownership-transfer discount,
smaller output/history caps or changed clocks are proposed. This deliberately
permits the complete proof to conclude that even one job cannot fit.

The producer selects COMMAND/v2, job 1, ordinary zero-status qualification,
ordinal bound to the original enclosing plan, and inner vector `./fixture zero`.
It cannot select another job, compiler, mode, target, duration, argv or callback.
Its result is component evidence only. It does not advance ten-job qualification,
bootstrap admission, DNS serving or native support. The current ten-job entry
continues to refuse before its first callback/debit/child.

This document closes the *recommended contract shape*, not the missing allocation
proof or native authority. A future implementation PR must supply the complete
source-derived allocation manifest and enforce every debit. A caller table,
"complete" flag or measured small workload cannot stand in for that manifest.

[SC-E01](SINGLE-C-ENVELOPE-TDD.md) adopts and implements only a closed inert
preparation envelope and one-use diagnostic consumer. Its component debit is not
the complete producer/consumer charge below. Parent positive-entry adoption and
the real full-plan proof remain pending; every SC-E01 output reports that denial.

## Closed construction and entry

The trusted bootstrap preparation owner alone can construct the producer from
its already authenticated source/image/ABI/clock/namespace/VM facts and original
plan reservation. Construction receives typed fixed facts and held descriptors;
it receives no functions, arbitrary `error`, `[]string` or caller-selected paths.
Private Go types alone are not authority: the only production call graph must
start at that verified owner. Keep legacy research seams disconnected.

Recommend the missing outer C image main accept **argc 1**, with argv containing
only its exact canonical authenticated image path. The owner derives that path
from its held exclusive root and fixed image basename, validates the existing
1024-byte route bound before copying, and clones the bounded backing. The main
rejects extra arguments before capsule parsing or process creation. It captures
the actual entry epoch before parsing, then uses the existing FD0–2, unused FD3,
FD4–10 inner routes and FD11/12 capsule/image mapping. There is no new flag,
environment selector or descriptor. The selected inner vector remains the fixed
registry vector; argv0 does not authenticate the image.

The native main is currently absent. This recommendation specifies its argv;
it does not invent a working native producer. Original installed-file, source
closure, held image, credential, entry/clock, permit and cleanup authorities must
still be independently constructed and compared before this entry is reachable.
Use the existing fixed environment and original enclosing deadlines, including
ordinary execution/completion/cleanup limits. No restart creates a fresh budget.

## Ownership and consumer lifetime

| State | Sole owner and permitted action | Required end condition |
|---|---|---|
| Prepare | Enclosing arm owns all source/input backing, held FDs and retained baseline B | Validate bounds before any clone/path expansion; no child or positive debit yet |
| Reserve | Closed producer computes the complete source-bound charge | Atomically debit B plus every component charge within the same arm; otherwise deny |
| Run | One synchronous owner holds runner serialization and all borrowed FDs | Sole wait/group authority, no published mutable receipt, no reentry or retry |
| Check | Fixed internal consumer performs the existing three history parses, packet comparison and original rereads | All originals remain held; successful comparison grants no native authority |
| Finalize | Same owner performs independent outer cleanup and safe failure snapshots | Preserve first observations and separate cleanup failures; uncertain cleanup stays failed |
| Retain | Enclosing arm owns a detached immutable result and original evidence | Every required copy is charged; no mutable slice, held FD, callback or continuation escapes |
| End | Original arm finishes evidence export and teardown | No later parse/recheck/export under this reservation; no refund, even after last use |

The only consumer is the fixed synchronous finalizer. It may return fixed status,
counts/digests and the charged immutable evidence object to the enclosing arm.
It exposes no `check` callback or reusable mutable completion receipt. The arm's
single bounded export is part of the manifest. An additional consumer, inventory
snapshot, retry or recheck requires a new complete proof **inside the original
remaining arm budget**; it is refused by this producer. No fresh 128-MiB account.

## Fixed operations and original failures

Replace production function-valued provenance/guard/reservation/checker hooks
with one source-bound implementation operating on fixed typed state. Retain
synthetic injection only in tests. The implementation must enumerate each
ordinary, failure, deferred-read and cleanup operation, including bounded poll
repetitions, before its maximum call count can be priced. A time deadline alone
does not bound the number or storage of errors.

Recommend a typed append-only failure journal. Each row contains the operation
ID, phase/ordinal, original return value, raw errno or fixed parse failure class,
original observed identity/status/offset, and a reference to the already retained
first evidence prefix. Controlled paths are stored once in the charged namespace
table and referenced by index. Fixed errors preserve all constituent failures in
order; they do not replace `errors.Join` with only its last member or success.
Foreign error objects and arbitrary `.Error()` text cannot cross this boundary.
For fixed OS operations, errno/return/path-slot are the original failure facts;
rendered prose is a bounded derived view, never their sole retained form.

Any required unstructured diagnostic uses the existing cap plus overflow
sentinel, preserving its original prefix, observed size/read status and explicit
truncation. No new lower cap is selected. The first failed/attempted read cannot
be retried or repaired. A failure-only read may collect only an independently safe
previously unattempted stream after cleanup. A full journal is never allowed to
erase a cleanup error: reserve a slot for **every possible operation**, including
the refusal itself and all independent cleanup actions, before invocation. If
that count cannot be derived, deny before construction/launch.

## Complete budget contract

The metric is conservative **additive reservation of logical allocated/retained
storage**, not peak live Go heap or RSS. Existing export accounting remains a
separate mandatory check within the same strict ceiling. Allocator overhead,
stacks/runtime and OS memory require separate native resource evidence; this
document makes no RSS guarantee and cannot turn an export bound into one.

The immutable allocation manifest is generated/reviewed with the closed code and
binds source/tree, target Go/ABI layout, exact fixed producer/consumer, enclosing
baseline proof and operation graph. It is not supplied by the job caller. Each
row names an allocation site or fixed object, maximum count and **allocated
capacity/backing**, acquisition, required retention, error branch and owner.
Shared storage may be counted once only when it is the same allocation with a
proved single identity; separate copies are always additive. No last-use credit.

| Mandatory family | What the complete manifest must charge |
|---|---|
| Enclosing baseline B | All previously retained/reserved arm/source/plan state and unrelated mandatory future-stage reservations, including the admission owner itself |
| Existing handoff | The unchanged 8,732,679-byte v2 reservation; overflow prefixes and decode allowance remain mandatory |
| History work | All three parser allocations, original/string backing, exact step arrays, cursor/scalars/conversions and failure values; current major-buffer subtotal is 72,241,152 bytes on the reviewed 64-bit layout |
| Publication work | Initial and repeated reads on every branch; full-capacity short-read results, 32-KiB scratch per invocation, retained originals and both checker copies |
| Controls and hashing | Expected/original/last/deferred capsule copies, every source/image digest scratch (currently 128 KiB per call), guarded metadata and path/namespace work |
| Fixed execution state | Full specs, snapshots, launch argv/path backing, FD tables, owner/event/history arrays and any stack/heap workspace counted by this metric |
| Failure and cleanup | Complete typed journal, all bounded diagnostic/error backing and formatting, failed/skipped result frames and failure-only reads; no success-only counts |
| Result and export | Detached result, every mandatory original/result copy, final consumer/export buffering and its failed-publication evidence |

For every path p through the finite operation graph, compute
`C(p) = sum(checked_count(site,p) * charged_capacity(site))` and reserve
`B + max_p C(p)` **before any component allocation/callback/child**. A common
prefix is counted once per path, repeated allocations on that path are additive,
and mutually exclusive branches use their maximum including deferred cleanup.
Producer setup allocations must either already be included in B or be debited
before acquisition; no uncharged preflight is allowed. Checked integer overflow,
unknown layout/count/backing, incomplete B or any unpriced branch means denial.
Require total `<= L`; exactly 134217728 bytes rejects. No debit refund follows.

The existing known success-path subtotal is 89,894,926 bytes **before B and the
remaining families**. It is not an available allowance. The existing ten-job
floor is 350,781,740 bytes before additional work on the reviewed host layout and
therefore cannot fit. No positive value is asserted for this new closed producer:
its implementation/manifest do not yet exist. This is the complete rule for
pricing them, and the current result is **Denied** without a child or positive
reservation. A source-derived total over L is a useful final proof of denial.

## Test Design and delivery gates

| ID | Portable acceptance for the later implementation |
|---|---|
| SC-ENTRY | Only exact v2/job1/ordinary/registry/argc1 reaches construction; arbitrary argv/path/backing/callback/consumer inputs reject before clone or side effect |
| SC-AUTH | Missing/drifted source, held FD/image, ABI, identity, original epoch/permit or cleanup authority refuses independently of memory arithmetic |
| SC-BUDGET | Reproduce the manifest from exact source/layout; independently check all sites/branches. L fits only with a complete proof; L+1, overflow, absent row/count/baseline or unknown backing rejects before debit/child |
| SC-FAIL | Every early/late syscall/parse/control/read/cleanup failure preserves original ordered facts and prefixes; overflow/truncation stays explicit; failure-only collection cannot repair an attempted read |
| SC-LIFE | Mutation of caller backing or returned projections cannot change held facts; no second consumer/recheck/retry or result-owned FD; all copies stay charged through arm export/teardown |
| SC-COUNTS | Deterministic maximum-poll/failure barriers establish call ceilings and every deferred branch; source review proves no other allocator/callback edge exists |
| SC-REGRESS | Existing transport/history/race/fuzz and ten-job pre-side-effect refusal remain; a small arithmetic fixture grants no production authority |

First deliver the closed producer/consumer and manifest as a separately reviewed
source batch, keeping its entry denied until all SC gates and independent review
pass. Host models cannot supply installed/native facts. Native compilation,
two-process lifecycle, measured resources and full bootstrap/DNS acceptance need
their own fresh packet; no native run is authorized here. No product choice about
larger memory or reduced evidence is requested. If the unchanged cap cannot fit,
report the exact complete charge and retain denial.
