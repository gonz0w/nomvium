# C history storage and lifetime analysis

Scope: adopted COMMAND/v2 disposable research, under the existing completion
transport TDD. This is an implementation analysis, not a new ownership contract or
positive native admission. The strict aggregate remains 134,217,727 bytes. The
concrete ten-job entry still refuses its 350,791,469-byte necessary additive
reservation floor on the tested 64-bit layout; reducing scratch does not reduce
those mandated reservations or authorize a refund.

## Enforced parser structure

Let H=8,200,192 history bytes and R=16,000 STEP rows. Input byte size, ASCII and
R+2 newline count are checked before allocating field backing. BEGIN/END remain at most 4096 bytes
each including newline; each 28-field STEP remains at most 512 bytes including
newline. Canonical widths, ordering, event identity and semantic checks are
unchanged. Fixed 12/28/12 token arrays retain empty fields for the same grammar
checks, reject missing/extra fields, and reference the parser-owned immutable
string. A checked cursor walks that string without allocating a line-header slice,
preserving empty and trailing lines. BEGIN/END width checks still precede BEGIN
semantic parsing. Direct shared-event field equality replaces temporary joined strings.

After valid BEGIN binding/clock, Steps is allocated once with capacity exactly
the counted STEP rows. Append never grows that backing array. At the maximum,
this reserves R*sizeof(cOwnerStep), including when the first STEP later fails.
Preallocation therefore does not reduce allocation for every malformed input.
Failures return a zero parsed history; raw original failure bytes remain owned by
the caller/receipt. No assumption is made about when unreachable storage is freed.

Mutation checking compares each field and exact TAB/newline directly against the
independently retained original, with bounds checked before indexing. It creates
no reconstructed row/history strings and rejects oversized modeled fields before
scanning them. BEGIN/END, scalar fields and STEP values are then independently
reparsed and compared; row counts agree before indexed comparison. The successful
parser still owns separate immutable field backing and mutable original bytes;
caller mutation cannot change either, and original mutation cannot alter fields.

## Ownership and overlap

The table describes source-level logical storage, not allocated size classes,
stack growth, RSS, allocator metadata, or a complete reservation producer.

| Storage / source | Creation and logical bound | Owner, last use and overlap |
| --- | --- | --- |
| Publication original (`readBootstrapPublication`) | Extent=min(observed size, limit+1); history<=H+1, each stream<=65537. A 32 KiB read buffer exists alongside the extent-capacity result. | Receipt retains returned backing. A short read can have small len but full extent cap; len alone undercounts storage. Held rereads allocate another result while original remains live. Failed prefixes and read errors remain evidence. |
| Parser immutable string | At most H-1 bytes after initial checks. | Field strings reference this independent backing as long as parsed Steps survive. Caller and cloned original do not alias it. |
| Parser line cursor | Fixed string/bool cursor and bounded indices; no (R+2)-element line-header slice. | Walks the independently owned immutable backing; field strings still retain that backing. This removes only transient headers, not either original backing copy. |
| Parser cloned original | At most H logical bytes; clone after valid BEGIN. | Returned history owns it for mutation checks/reparse. Receipt original coexists. Clone capacity/allocator rounding is separate from logical length. |
| Parsed Steps | Exactly row_count*sizeof(cOwnerStep), row_count<=R; fixed token working arrays 12/28/12 string headers. | History retains Steps. Malformed STEP input can allocate maximum capacity before rejection. Fixed row/previous-row copies and scalar work also exist; their placement is compiler-dependent. |
| Semantic fresh parse (`checkCOwnerEvidence`) | Same parser bounds again. | Fresh parse coexists with outer parsed history, receipt originals, packet and potentially inventory snapshot. It lasts through scalar/STEP comparison and semantic checks. Subsequent check calls can allocate again; there is no GC refund contract. |
| Row mutation comparison | Bounded byte/field walk; no concatenated history, row strings or split slices. | Uses the existing parsed history and original. Portable regression measures zero helper allocations; this is not a total-parser/native/RSS claim. |
| Capsule controls | Canonical expectation, controls.expected clone, initial capsule, verification read, controls.lastCapsule clone, deferred receipt LastRead clone, inventory copies; each admitted prefix<=4096(+1 overflow in failure retention). | Multiple distinct originals/expectations coexist. Replacing lastCapsule does not establish allocator reclamation. Digest verification also uses its existing 128 KiB buffer. |
| Completion packet and snapshot | Fixed decoded value; independent owned inventory copy plus canonicalization buffers within the separate packet decode contract. | Failed decoded packets remain owned and charged regardless of comparison flag. Neither snapshot nor parser change permits sharing mutable receipt backing. |
| Frozen inputs (`freezeCOwnerInventory` / handoff) | Args slice clone, bootstrap value and ChildEUID clone, followed by per-call clones. | Clone occurs before a complete independently enforced Args count/backing bound. Caller strings and callback state must be included by a future trusted producer, not assumed small because examples use fixed vectors. |
| Errors / other stages | Callback errors and errors.Join may retain arbitrary backing before bounded snapshot text is copied; source closure, outer-owner histories and other stages also overlap. | Bounded exported strings do not bound pre-snapshot error objects or caller-owned state. Full bounds remain unresolved. |

On the tested 64-bit layout, the three major parser buffers have logical maxima
2H + R*480 = 24,080,384 bytes per parse (using H as an upper bound for
the H-1 string). This is a structural subtotal, not an admission allowance:
fixed work values, bounded formatting/conversion allocations, error objects,
caller inputs, repeated parses/reads, prior retained data and allocator costs are
not included. Two overlapping parses require two such sets; later unreachability
cannot be subtracted as an automatic refund.

The earlier source at `edfe7975d0f8f859a9f95b3d23b19f8d3542ac15` included
16,002 string headers and totaled 24,336,416 logical bytes per parse. Removing that
slice subtracts 256,032 bytes from this structural subtotal. Earlier receipts
remain evidence for their original source, not execution of the new cursor.

## Remaining decision and validation

A positive schedule needs a reviewed ownership/retention design with enforceable
release and overlap rules, or trusted smaller bounds enforced on every read,
parser and retention path. This change adopts neither. It does not shrink caps,
trust child lengths as authority, change callback ownership, or qualify native
execution. Impossible or incompletely proven schedules continue to fail closed.

Portable regressions cover every parsed field mutation, original/input aliasing,
BEGIN/END and delimiter mutation, missing/extra rows, exact 16000/overflow rows,
maximum-count early failure, fixed field shapes and allocation-free bytewise
comparison. Existing ordinary/diagnostic/failure checks and bounded history fuzzing
remain applicable. Receipts must name the exact tested source and retain failures;
portable checks do not prove native memory layout or total process consumption.

Cursor regressions additionally compare exhaustive short delimiter placements
against `strings.Split`, cover zero rows, 4096/4097-byte BEGIN/END and 512/513-byte
STEP boundaries and rejection order, and check allocation-free maximum-row
traversal. Their execution must be established by candidate-specific receipts.

A [proposed single-job component contract](../milestones/M1/SINGLE-C-COMPONENT-MEMORY-TDD.md)
selects existing job 1 for feasibility review, enumerates known successful-path
parse/read costs, and makes the missing closed Args/callback/error/consumer proof
explicit. It remains unadopted and denied; it changes no concrete entry or cap.
