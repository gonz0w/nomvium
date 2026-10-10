# Bounded Unbound UDP probe Test Design

Status: Draft scoped research Test Design. Owner: Cam. Date: 2026-10-10.
Related: [probe EDD](UDP-PROBE-EDD.md), [parent Test Design](TDD.md),
[M1 requirements](PRD.md). The portable record/lifetime and scoped kdump-envelope
checkers, an in-memory research patch checker and an isolated C emitter core are
implemented; the owned-copy adapter has portable and native synthetic filesystem regressions. Native probe integration
and results remain pending.

## Required observations

| ID | Parent | Behavioral gate |
|---|---|---|
| PROBE-01 | M1-01, M1-09 | Authenticate original source; retain separate research patch target/pre/post identities, native tools/build/config/library identity and unchanged stock/original tree. Enabled/disabled modes use one identical patched executable. |
| PROBE-02 | M1-02, M1-03, M1-04, M1-07 | All 27 independent protocol/security expectations pass on each of four baseline binary/mode combinations. Forty separately fresh capability trials retain configuration, class, IDs/groups/confinement, cache and corpus evidence in exact intervention order. |
| PROBE-03 | M1-07, M1-09 | Immediate positive: unique successful native send/read and captured wire pair, accepted pending lookup, successful timer cancellation, complete serviced/worker callback chain and exact independent client A answer. No response-expiry dispatch for its canceled arm. |
| PROBE-04 | M1-07, M1-09 | Silent peer: observed successful sends with no peer replies, actual response-arm dispatch, complete timeout callback and later delay-close lifecycle, bounded independent SERVFAIL without data. Count pending expiries independently from client errors. |
| PROBE-05 | M1-07, M1-09 | Wrong ID: two exact peer writes/reads, unmatched lookup before accepted reply, no cancellation/callback attributed to the unmatched datagram, then the complete positive chain and exact A answer. If the wrong ID matches another request, the trial is invalid. |
| PROBE-06 | M1-07, M1-09 | Bad opcode: matching ID/address/socket, accepted lookup and cancellation, service delivery with no initial network error, explicit worker header conversion to `NETEVENT_TIMEOUT`, complete callback returns and eventual bounded SERVFAIL without data. A canceled arm cannot supply a timer-expiry receipt. |
| PROBE-07 | M1-09 | Full native trace pairs each exact 128-byte USER record with an owned PID/thread CALL and successful RET; contiguous sequence, monotonic samples and zero reserved bytes. Final shutdown counters equal recorded emissions, with no live tagged objects or sticky faults. |
| PROBE-08 | M1-09 | Bounds and failures preserve partial logs/trace/capture/summary and original overall failed report. File-scoped clear, command-group/path cleanup and independently observed child/VM disappearance are required even on interruption. |

PROBE-03 through PROBE-07 require both enabled/traced repetitions. Disabled/traced
arms require completed syscall/I/O and capture coverage without any `nv_udp` USER
record. Disabled/untraced and enabled/untraced arms cannot pass USER coverage; their
client/peer/source/confinement and summary observations remain separate controls.
All ten arms require their declared independent DNS outcomes. Even complete
capability coverage cannot pass historical-failure diagnosis or full M1 acceptance.

## Portable implementation checks before native execution

Exercise byte encoding with exact known 128-byte vectors, including maximum IDs,
DNS ID 0, signed -1 FD/error values and every declared event/reason. Reject native
struct padding, wrong endian, wrong magic/version/length, nonzero reserved bytes,
unknown codes, inconsistent required/absent fields and incompatible guest header
limits. Run bounded parser fuzzing; mutated or arbitrary payloads cannot become a
partial passing chain. Source patch application tests reject changed inputs, added
or missing targets, symlink ancestors and fuzzy/offset/partial application. Never
write rejected inputs outside owned directories.

Behavioral lifecycle tests must create a service whose callback starts a retry,
ends its service/timer and reuses the same synthetic address/FD. The later lifetime
needs a new ID; post-callback probes may use only snapshots. Exercise delay-close
outliving service deletion, implicit cancellation during re-arm/delete, queued
pending objects and all early free paths. A timer firing requires a prior successful
arm of that generation; failed add, stale arm, wrong timer role and a canceled arm
cannot supply expiry coverage. Non-timeout dispatch remains a separate rejection.
Callback entry/return must have unique IDs and a bounded nested parent stack, allowing
a saved parent return after object retirement without authorizing later object access.

Inject clock/utrace failures, counter wrap, context overflow, missing summary and
probe cap exhaustion. The original resolver operation/error and `errno` must remain
unchanged, while the diagnostic records failed coverage. Zero `utrace` return
without a matching recorded USER cannot count as emission coverage. No per-event
log, dynamic allocation or secret/query-name string may be introduced by the emitter.
Host regressions reject final-counter disagreement even when every visible syscall
returned success; missing emissions cannot be hidden by a contiguous shorter prefix.

Trace/PCAP tests retain completed and unsuccessful reads separately, reject other
PID/thread ownership, mismatched lengths, dropped/truncated captures, duplicate wire
candidates, descriptor reuse and unclosed/boundary-only socket lifetimes. Exact
byte correlation requires every displayed byte plus a retained complete peer/capture
wire where the trace display is partial; never invent the unseen read tail. Timer
intervals use fresh monotonic records in one process, while native wall-clock/capture
offsets stay signed separate observations. Backward monotonic samples fail; equal
samples are permitted at finite clock resolution. Neither pre-send logging nor
arm-return time defines an exact event-library deadline or dispatch lateness.

Run `make verify`, relevant Go supervisor race checks and bounded parser fuzzing
from a clean signed frozen implementation before native execution. For this design
PR, `make verify` validates repository links/policy and the existing foundation;
no encoding, lifecycle, fault-injection or native probe test is claimed executed.

## Native failure and teardown cases

Before the full matrix, force one owned collector stop during a trial and one
small test-only guard bound. Preserve their failed reports and diagnostics; neither
counts toward the forty complete trials. Establish private-file trace clearing,
resolver/peer/capture reaping and VM teardown on both paths. Do not inject emission
failures into a live or shared resolver. Test-only guard overrides must be fixed
internal fixture modes, retained in receipts, and absent from the complete matrix.

The complete run independently verifies actual loopback-only endpoints, fixed names/
types/classes/bytes, matching options and fresh cache/infrastructure. Record native
FD launch limits separately from effective daemon limits; do not label an inherited
limit as measured effective confinement. Compare source, stock/private binary and
library hashes after all serving; changed input, ownership, active modules or unexpected
confinement invalidates coverage without weakening controls. A missing deadline,
summary, trace clear, child exit, command-group absence or source/image integrity
receipt keeps the overall result failed even if DNS replies match expectations.

If a slow TCG guest misses an eight/ten-second bound or bad replies trigger a
previously unanticipated service branch, retain the outcome and narrow the claim.
Do not change retry/discard settings, extend collection, discard trials or convert
missing completion into expected timeout to obtain a pass. A revised design and
fresh signed execution must identify any later change separately.

After this capability passes, design iterator/error-cache identity coverage and a
bounded publication attempt around the historical failure. No reproduced failure
means its cause remains unresolved. This Test Design grants no production resolver
patch, timeout-policy adoption, backend selection, installation or personal use.

## Record-checker slice evidence

The [portable tests](../../../tools/udp-probe-record/record_test.go) exercise an
independently packed boundary vector, exact lengths/reserved bytes/endianness, DNS
ID 0, signed results and event-field rejection. [Ledger regressions](../../../tools/udp-probe-record/lifetime_test.go)
cover complete positive/wrong-ID/header-conversion/expiry streams, re-arm and
cancellation, queued cleanup, nested service creation, callback return after timer/
pending/service retirement, late delay-close replies, FD reuse, library failures,
missing worker outcome and faults/missing emissions in the final summary. Include
the full 32,768-record boundary, depth overflow and independent concurrent analyses.

`FuzzDecode` requires exact canonical payloads or an empty rejected value.
`FuzzLifetimes` uses complete four-case synthetic seeds and bounded 128-record
mutations, requiring deterministic immutable analysis, no partial passing counts
and rejection of a changed emission summary. Full-size boundary regressions stay
separate from this small mutation budget. Run both for thirty seconds and repeat
the new package with `-race`; `make verify` includes its tests/vet and an OpenBSD
AMD64 library cross-build. Cross-builds and synthetic streams are portable evidence.

These tests validate metadata interpretation and ledger rules only. No native
CALL/USER/RET/packet/summary authentication adapter, C emitter or source patch is
implemented by this slice. Native fault/teardown cases and all PROBE-01 through
PROBE-08 capability gates remain pending; a zero-error synthetic stream cannot pass
any of them or resolve the historical failures.

## Kdump-envelope slice evidence

[Synthetic envelope tests](../../../tools/udp-probe-record/trace_test.go) put all
four complete record cases inside owned CALL/USER/RET streams. They reject changed
PID/thread/name/case/digest, label-only input, wrong labels/lengths/arguments, omitted
or duplicate USER, failed/restarted/signal returns, nested/orphan/mismatched calls,
payload corruption/truncation, backward/overflowed clocks and invalid numeric
returns. Complete emissions followed by missing shutdown, unfinished I/O, failed
exit or post-exit records return no partial evidence. Ledger errors and missing,
faulted or disagreeing summary counters also reject the joined result.

Keep completed 129-byte reads with their exact 128-byte display prefix separate
from failed copyout GIO, restart/signal returns and zero-byte completed reads.
Test FD/direction/length disagreements, every incomplete line-aligned prefix,
exclusive 16 MiB input bounds, oversized lines and the exact 200,000-header boundary.
Disabled/empty-probe consistency, optional poll/kevent attachment edges and terminal
exit remain parser observations, not native arm coverage. Concurrent analyses must
leave input unchanged and own their returned display buffers.

`FuzzTrace` seeds the four complete enabled cases plus a disabled stream. It bounds
mutations to 64 KiB, checks deterministic immutable results, requires empty evidence
on rejection and rejects changed final emission counts after any accepted input.
Run it for thirty seconds with the package race check and `make verify`. Full-size
header/input boundary regressions remain separate from the small fuzz budget.

These tests qualify portable envelope interpretation only. Expected PID/thread/
digest and typed summary are caller inputs. Authenticating raw trace, kdump/decoder,
ownership, source/build, summary stderr, captures and teardown remains subsequent
collector work. No native run, emitter, fault-injection capability or PROBE-01 through
PROBE-08 gate is passed by this slice.

## Isolated emitter core checks

[Python regressions](../../../tools/tests/test_udp_emitter.py) compile the private
C core through its separate test executable with C99, optimization and warnings
as errors. Independent little-endian `struct` packing checks the boundary vector,
maximum sequence/time/IDs/attempt, DNS ID zero, signed FD/error, all reserved bytes
and a two-record emitted service lifecycle with fresh timestamps. The harness
injects clocks and trace returns; it cannot call native tracing accidentally.
Compile-time guards reject probe-only heap/file/format calls while permitting the
separate executable to print its final outcome and fixed vector bytes.

C behavioral checks cover absent/off/on/invalid/repeated latch, untouched disabled
record/generation inputs, shared identity allocation, live-count underflow/overflow,
arm/attempt/identity/sequence wrap, the full 32,768-emission cap and stopped work
after a sticky fault. Inject syscall failure, malformed/negative/overflowed/backward
clock samples and equal finite-resolution samples. Failed tracing advances attempted
sequence but not successful count. Successful tracing deliberately clobbers `errno`
too; every core path must restore the caller's value.

Nested callbacks create and retire different tagged objects, overwrite original
storage and return using saved ancestry. Verify original callback invocation/result/
errno remain intact. Test the sixteen-frame limit, wrong return order, mutated
tickets, duplicate return, padding-independent equality and context unwinding after
entry or mid-callback emission failure. Missing retirement or unfinished frames
remain nonzero summary observations. The shutdown writer is not implemented.

Run `make verify`; the foundation now inspects `.h` as source text and the C tests
run inside the existing Python gate. A host build with AddressSanitizer and
UndefinedBehaviorSanitizer additionally checks these injected branches, without
claiming native sanitizer availability. No new parser is added by this core.
Native base-compiler/default-hook/ABI tests, authenticated source patch placement,
actual syscall pairing and all PROBE-01 through PROBE-08 gates remain pending.

## In-memory research patch checks

[Synthetic Go regressions](../../../tools/research-patch/check_test.go) compare all
six complete candidate files with independently supplied expected bytes. They cover
context, deletion, insertion into empty files, insertion before/after existing text,
deletion to an empty file, blank lines, header-like source contents, shifted later
hunks and reordered files. Rejections include a wrong postimage on the sixth file,
changed/unpinned inputs, duplicate/missing/unknown targets, renames/traversal/absolute
paths, metadata, malformed/overflowed coordinates, omitted/truncated/orphan body
lines, overlapping or offset hunks, unsupported annotations, binary/CR/invalid UTF-8
and unterminated text. Every rejected call must return nil, with no partial candidate.

Exercise inclusive patch/file/aggregate/line/hunk budgets and immediate overflow;
resource fixtures must reach their intended budget rejection. Concurrent callers
can mutate their returned candidates without changing original sources, plans or
other results. The target list is copied. `FuzzPatch` mutates patch and first-source
bytes with independently pinned expected postimages, requiring deterministic
rejection or exactly the complete expected output and immutable inputs.

Run `make verify`, the new package's race gate and a bounded `FuzzPatch` session.
The standard verification gate includes its tests/vet and OpenBSD AMD64 library
cross-build. These are portable checks. The filesystem adapter below adds synthetic
rejection/write/postcondition checks; native filesystem execution and actual
source-tree authentication/application remain pending alongside all native probe gates.

## Owned-copy adapter checks

[Filesystem regressions](../../../tools/research-patch/copy_test.go) compare independent
full-tree receipts and actual copied bytes/modes for all six changed targets and
untargeted build/read-only inputs. Accept direct and nested source paths, preserve
empty directories and prove separate inodes by mutating output after acceptance.
Distinct concurrent candidate copies preserve the shared original and independent
complete results. Run the package race gate.

Before creation, reject root/ancestor/member symlinks, dangling destination links,
hardlinks, FIFOs, ownership/mode disagreement, unsafe paths, source/destination
overlap, existing destinations, missing/unapproved tree identities, target or
non-target drift, changed empty directories and invalid patches. Verify that
pre-existing files/links remain untouched. UID/GID/link-count regressions use
substituted stat observations to avoid requiring host chown privileges; real
hardlinks and link/type/mode fixtures exercise the filesystem paths.

Exercise exact inclusive entry/file/aggregate budgets and immediate overflow,
including patch growth that exceeds the full candidate tree budget before creation.
The expected identities come from fixture-declared bytes/modes, independently of
the adapter's enumeration and digest implementation. Bounds failures must reach
the intended resource gate. No full unbounded directory listing is read first.

Injected interruptions before creation and after four complete writes must preserve
honest progress, error and original postcondition observations. Exclusive-create
collisions retain partial files. Loss of mode-0700 fixture protection clears
completion. Candidate content/hardlink/namespace drift fails
full postconditions. A candidate parent redirected toward the original cannot write
outside its `os.Root`; original bytes/modes remain intact. Original content,
modification-time, byte-identical inode replacement and byte-identical namespace
replacement must clear the accepted candidate identity and report an unproven
original postcondition. Retained failed output never passes as complete.

Run `make verify`, fresh package race checks and the existing bounded `FuzzPatch`
gate. Verification also cross-compiles the Go filesystem test executable for
OpenBSD AMD64; compilation is not native execution. All fixtures use disposable
host directories with automatic teardown. The native synthetic gate below executes
the filesystem cases in a disposable VM. No authenticated official-tree application,
compiler execution or new PROBE pass is claimed.


## Native synthetic filesystem execution

Run `.tools/venv/bin/python3 tools/dns-lab.py --research-copy-cap` from a clean
signed candidate after `make verify`, package race and bounded patch fuzz gates.
Require fresh patched OpenBSD 7.9 AMD64 execution of the eight owned-copy test
parents and 45 subtests under both creation masks, including actual link/FIFO,
mode, inclusive/overflow budget, redirected-write, partial-artifact, metadata and
namespace cases. Each arm must end in PASS with all 53 reviewed nodes; no skip or
unreviewed output is accepted. The expected tree bytes/modes remain independent of
the adapter's enumeration. Fixture creation must set explicit intended source modes.

Verify host/native executable SHA-256 before/after, exact child ownership, bounded
runtime/file/log usage, zero exit, reaped children, empty temporary parents, removed
runner/input paths, unchanged stock binaries and outer snapshot/process-group
teardown. Preserve failed logs/reports without later promotion. Synthetic parser
regressions reject mismatched OS/masks/hashes, missing/duplicate/failed/skipped/extra
cases, false byte counts, guard trips, owner/reap/temp drift, invalid framing or
missing cleanup. Mocked harness regressions prove failed transfers never run and
both native failure and host rejection retain partial evidence. A cross-build alone
cannot pass this gate. The [2026-10-10 native evidence](../../testing/native-lab.md#native-copy-capability-evidence)
passes this synthetic filesystem gate, with both earlier failed reports retained.

Do not credit official-source copy integration, native emitter/probe qualification,
full protocol/load/soak/recovery, backend selection or personal-use readiness from
these synthetic filesystem tests.


## Authenticated official-copy checks

The [integration Test Design](OFFICIAL-COPY-TDD.md) and
[candidate-specific native evidence](../../testing/official-source-copy.md) cover
PROBE-01/PROBE-08 source-copy admission and failure/cleanup observations. The fresh
repeat passed all 12 native nodes and 27 independent stock cases with unchanged
original/private-build/tool identities. The first fixture setup failure is retained.
These observations do not satisfy native actual-placement/emitter/collector/matched
matrix requirements or broader acceptance.
