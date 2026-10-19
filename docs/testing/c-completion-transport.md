# COMMAND/v2 completion transport implementation

Status: completed portable transport/parser/refusal research in PR #206, available
for scoped source review. Positive memory admission and complete connected/native
qualification remain blocked; this status does not satisfy or close #177.
Scope: the maintainer-adopted [transport Test Design](../milestones/M1/NATIVE-COMPLETION-TRANSPORT-TDD.md)
under #177, LIMIT-02/04/05, CONTROL-03, PROBE-08 and M1-01/09.

The adoption records the maintainer's explicit 2026-10-18 decision against original
document blob `e310cad1b05bd71cae8e7e36eee154040dbedc1d`. It permits portable
implementation/research, without freezing #53 or admitting any native campaign.

## Source boundaries

- The fixed C encoder lists every field in the adopted rows, including both
  event slots and all 65 bytes of each digest array. It counts a bounded body and
  header before a single publication write, preserving the original result/errno.
  Summary and stop remain separate operations under the existing completion policy.
- The source-only native adapter now binds that encoder to actual FD1; no
  callback or packet supplies a new output route. This native source has not been
  compiled or executed. Its entry, qualified authority and admission are unwired.
- The fixed source inventory includes the new encoder header, retaining existing
  file/count/byte limits. The prior 18-file inventories remain historical receipts;
  the current inventory adds one header without claiming native qualification.
- The Go parser owns fixed-size decoded values, arrays, prefixes and summary;
  strict framing/width/canonical checks do not confer authority. Failed semantic
  values remain representable for evidence, rather than being repaired.
- The independent comparison reconstructs owner values/counters and control hash
  accounting from complete checked history, frozen ABI/capsule/source expectations
  and held-file sizes. The C native digest loop uses 128 KiB chunks; each complete
  controls verification hashes source and image. Initialization contributes one
  cycle; each actual non-cleanup before/after guard contributes another. Successful
  errno values are retained and carry no failure/success authority.

The owner takes an unlogged two-second absence-phase epoch after the final reap
and before the first PID probe. Comparison bounds the emitted owner deadline by
those independently checked rows; it does not invent its exact timestamp or use
that emitted deadline as clock authority. Existing history phase/envelope checks
and the separately qualified native clock remain required.

The wire binding exports CLD_KILLED, CLD_DUMPED and ECHILD in addition to existing
ABI values. Corresponding value-only expectation fields have been added to
`cOwnerABI`; wire comparison rejects missing values instead of learning them from
the packet. No native producer or successful guard stub is supplied. Historical
v1 evidence checks retain their own boundary.

## Portable evidence and remaining admission work

On 2026-10-18, focused portable C/Go golden/extreme/malformed/fault and independent
comparison tests passed. The first ordinary/race attempts failed host compilation:
nested `main` macros redefined the completion model entry. The fixture now names
that entry through `NV_COMPLETION_TEST_ENTRY`, preserving the default standalone
entry and the independent owner-model entry. The original failed receipts remain
retained; later passing results do not replace them.

The final ordinary and race checks selected
`^Test(CCompletion|COwnerCompletionPolicy)`, covering both the new transport and
the changed existing completion-policy fixture. Parser fuzzing ran for 20 seconds
with two workers, completed 418 executions and found no failure. Each run used
offline pinned Go, `-p=2 -parallel=2`, a 240-second owned-process deadline and
verified child reap with no remaining observed owned-group members. Receipts are
retained locally as `20261018T191018-ordinary`, `20261018T191029-race` and
`20261018T190937-fuzz`. These are narrow host results, not full foundation,
cross-build, handoff/inventory, native or runtime acceptance.

The Go handoff now selects the envelope only from the frozen v2 binding, after
actual outer provenance, held control verification and complete history reading.
It compares decoded values against those independent inputs before passing only
the extracted summary to the ordinary or diagnostic checker. A pending diagnostic
requires a nonempty packet with an empty summary. Historical v1 fixtures retain
their legacy summary path. The original held packet is re-read after checking;
late failure revokes comparison without replacing the first bytes.

The inventory owns an optional independent copy of the fixed decoded packet and bounded
raw-byte snapshots, re-parses the raw packet, compares every retained decoded
value, and repeats history/control comparison using guarded held-file sizes.
Retained-byte accounting includes every nonnil packet even when its comparison
flag is false, plus step values and text. Skipped/denied receipts carry nil packet
pointers. The handoff allocates owned packet storage after its prelaunch decode
reservation; the inventory deep-copies that fixed value only after its snapshot
reservation. Failed decoded evidence is retained without pointer aliasing. Before launch, v2 reserves the existing 256-KiB
bounded decode allowance; inventory collection separately reserves its maximum
independent snapshot, including overflow prefixes, strings and step storage.
Redundant temporary command/history clones were removed from the final recheck.

The concrete `inventoryCOwner` entry now rejects the complete current ten-job
schedule before taking the runner lock, freezing inputs, calling provenance or
guards, charging any per-job reservation, or starting any child. It derives its
charges from the same fixed handoff/snapshot constants used by collection; no
caller-supplied smaller allowance or permissive callback can bypass the preflight.
Checked arithmetic rejects missing/nonpositive charges and overflow before any
side effect. The strict aggregate remains 134,217,727 bytes (<128 MiB).

Ten existing per-job reservations total 350,781,740 bytes (about 334.53 MiB) on
the tested host layout, plus the fixed inventory and bounded failure-error
frame. This is a sufficient lower bound on the **required additive reservation**,
not a lower bound on actual live memory. The exact layout-dependent floor is
reported by the portable regression. Those conservative maxima already exceed
the aggregate before unresolved scratch/outer costs. A numerically fitting
synthetic arithmetic case cannot be supplied to the concrete entry. Even if the
known floor later fits, entry still refuses until complete memory/lifetime
accounting is implemented under an adopted contract.

The additive `ReserveBytes` contract has no refund or ownership-transfer operation.
History parsing retains a full string, cloned original and an exact-capacity
parsed-step array. Fixed token arrays and bytewise mutation comparison now avoid
per-row token slices and whole-history reconstruction. The reader still rejects
more than 16002 lines before allocating immutable field backing; checked line
iteration now avoids a transient line-header slice. A malformed early row may pay the complete
step capacity after a valid header. The packet's 256-KiB decode allowance does not
cover this history work. The [history lifetime analysis](c-history-lifetimes.md)
records enforced logical bounds and unresolved overlap/allocator costs. Frozen input copies, scratch overlap,
other bootstrap stages and allocator overhead do not yet have a complete bound.
Counting fixed skipped/failure frames in the necessary floor is not a complete
Go heap or native admission proof.

Positive admission requires a separately reviewed and explicitly adopted
ownership/retention/bounds decision, followed by its complete enforcement. The
[proposed fixed single-job contract](../milestones/M1/SINGLE-C-COMPONENT-MEMORY-TDD.md)
is unadopted: exact outer argv/producer, bounded argument/path/callback/error
backing, original-failure preservation, fixed consumer lifetime and complete
enclosing accounting remain unresolved. It is not a substitute for ten-job
qualification. Positive ten-job admission likewise needs an adopted contract
with explicit overlap and release points, or trusted smaller prelaunch bounds
actually enforced by every read/parser/retention path. Neither arbitrary reduced
caps, output-derived lengths, successful test payloads nor assumed Go collection
can supply that proof. Existing per-file limits and ownership remain unchanged.
The private collector and test-only host wrapper continue to exercise sequencing,
failed-original retention and snapshot aliasing as component research; they grant
no authority to the concrete entry. The earlier partial-launch aggregate receipt
remains historical evidence; the new entry regression proves refusal before the
first callback or child, including when all per-job callbacks would approve.

The individual package-private `runCOwner` and `runCOwnerQualification` seams do
not perform whole-plan admission and can copy arbitrary arguments or retain
arbitrary callback/error backing. Their callers are currently research tests;
no external/CLI positive producer is connected. Package privacy is not a future
security boundary. This work does not claim that every callable per-job seam is
bounded or always refused. Connecting any admitted producer requires the separate
adopted contract and complete proof above.

The October 19 portable integration check uses pinned offline Go with two workers,
a private HOME and write caches, a 210-second Go timeout and a 240-second outer
process deadline. It covers ordinary handoffs, all ten diagnostic jobs, compiler
value-model separation, corrupt/changed packets, retained decoded-copy mutation,
failed originals, reservation-before-launch and independent outer cleanup. The
inner C lifecycle, ABI and authority remain synthetic; no OpenBSD C image,
compiler route, VM, scan, deployment or downloader is executed by this check.
That integration receipt alone did not establish full foundation or race coverage.
Subsequent candidate-bound evidence below completes the portable research checks.
This coherent transport/parser/refusal outcome can undergo scoped source merge
review while the independent ownership/bounds decision blocks positive admission;
it does not waive clean-candidate publication/review gates or broader acceptance.

Actual installed source/kernel/header/ABI/profile/credential/clock/VM/permit
producers, native compilation/qualification/replay, constructor/eight-arm and wider
DNS/security/recovery/load/soak/stability/personal-use gates remain open. Earlier
failed source-audit/unsealed-disk and Darwin ownership/EPERM evidence is unchanged.
No dependency, extra descriptor, service, runner, host setting, deployment or live
DNS/network change is introduced.

The first October 19 integration check passed before compiler-route value cases
were added. The subsequent check failed those new cases because the fixture kept
`QUALIFICATION` for compiler jobs 4/12. The continuation corrects their existing
`REPLAY`/`ADMITTED` phases through the shared test capsule constructor; production
phase policy is unchanged. Both earlier receipts remain preserved. Current
continuation results are bound to the final source manifest outside this checkout.

In that earlier bounded continuation, `make verify` was inspected but not invoked: its Go
wrapper selects four workers, shared `.tools` caches and network proxies; the
aggregate target also includes unrelated cross-builds and helper execution.
Those checks used direct pinned offline Go with two workers and private writable
state. That historical selection alone made no full foundation-verification claim.

The first full portable attempt retained failures from a private `/tmp` tree whose
inherited group differed from the test process, and from denied process-state and
loopback operations in the sandbox. It also exposed an existing accounting test
that expected only 129 point-string bytes despite the newly counted fixed receipt
storage; that assertion now checks the 129-byte delta from an empty inventory.
Production ownership and namespace checks are unchanged. The corrected harness
uses a private directory under the user-owned temporary root with matching group
and scoped host-test capability; previous failures are not replaced.

On October 19, the line-cursor candidate passed focused transport/history/inventory
checks, history race checks and a 15-second configured history fuzz run with two
workers and no observed remaining owned process group. Clean signed source
`c75f8c9aaf1d4aa6681646d072c5a82654a8c0fc`, tree
`5b8cc67c0ca29093b93852661543aa2465eb23ec`, then passed literal `make verify`
in 129.971 seconds using the private offline two-worker tool adapter. Its recorded
base was `a7d6711baf21f590235f81597a43c45d35f687f2`; later source/base changes
require their own publication evidence. Receipts are retained as
`dns206-line-scratch-checks/result.json` and
`dns206-line-scratch-literal-verify/result.json`. These passes establish the scoped
portable research evidence, not native compilation/execution, positive admission,
complete #177 integration or broader DNS/stability acceptance. All original failed
receipts and the adopted full connected/native acceptance criteria remain intact.
