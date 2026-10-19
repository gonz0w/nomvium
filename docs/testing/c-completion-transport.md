# COMMAND/v2 completion transport implementation

Status: work in progress in Draft PR #206. The portable COMMAND/v2 handoff and
inventory integration is implemented; complete native qualification remains open.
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

## Remaining work and evidence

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

These reservations are conservative and do not increase the strict 128-MiB
aggregate. Ten worst-case histories plus independent snapshots and diagnostics
cannot all fit that ceiling. A real coordinator must reject an insufficient
reservation; tighter proven per-job bounds or ownership transfer require separate
review. Native whole-inventory reservation/admission is therefore still open.
Most portable fixtures use synthetic reservation callbacks and cannot prove
aggregate admission. A separate concrete Go-handoff regression applies the
existing strict aggregate to additive reservations and verifies denial before
the next child, while preserving and reaping earlier children. No clock, process, file or execution limit is relaxed.

The additive `ReserveBytes` contract has no refund or ownership-transfer operation.
Neither a smaller arbitrary allowance nor assumed release of earlier originals is
justified by the adopted design. The history reader also allocates transient
strings, a cloned original, parsed steps and reconstructed history; the packet's
256-KiB decode allowance does not cover those history-parser allocations. These
retained/export charges are not a bound on the Go process's total live heap or
allocator overhead. The caller must still reserve baseline fixed inventory frames, including an
immediate failed return, before calling this internal collector. That outer
reservation producer remains unwired. Completing native whole-inventory sizing
remains a separate reviewed prerequisite; this batch demonstrates conservative rejection only.

The October 19 portable integration check uses pinned offline Go with two workers,
a private HOME and write caches, a 210-second Go timeout and a 240-second outer
process deadline. It covers ordinary handoffs, all ten diagnostic jobs, compiler
value-model separation, corrupt/changed packets, retained decoded-copy mutation,
failed originals, reservation-before-launch and independent outer cleanup. The
inner C lifecycle, ABI and authority remain synthetic; no OpenBSD C image,
compiler route, VM, scan, deployment or downloader is executed by this check.
Full foundation/race/native acceptance is not claimed. Keep the PR Draft; no
helper merge or broader issue closure follows from this work.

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

`make verify` was inspected but not invoked for this bounded continuation: its Go
wrapper selects four workers, shared `.tools` caches and network proxies; the
aggregate target also includes unrelated cross-builds and helper execution.
Applicable checks use direct pinned offline Go with two workers and private
writable state. No full foundation-verification claim follows from this selection.

The first full portable attempt retained failures from a private `/tmp` tree whose
inherited group differed from the test process, and from denied process-state and
loopback operations in the sandbox. It also exposed an existing accounting test
that expected only 129 point-string bytes despite the newly counted fixed receipt
storage; that assertion now checks the 129-byte delta from an empty inventory.
Production ownership and namespace checks are unchanged. The corrected harness
uses a private directory under the user-owned temporary root with matching group
and scoped host-test capability; previous failures are not replaced.
