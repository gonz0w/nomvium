# Native post-start resource-profile Test Design

Status: Reviewed scoped research design, merged in
[PR #130](https://github.com/gonz0w/nomvium/pull/130) on 2026-10-12; this packet
supplies no native evidence.
Owner: Cam. Date: 2026-10-12. Tracking:
[#129](https://github.com/gonz0w/nomvium/issues/129), under
[#55](https://github.com/gonz0w/nomvium/issues/55). Parent requirements:
[M1 PRD](PRD.md), [probe EDD](UDP-PROBE-EDD.md),
[build/control Test Design](NATIVE-BUILD-CONTROL-TDD.md) and
[fixed failure Test Design](NATIVE-CONTROL-FAILURE-TDD.md).
Specifications fall within the authorized isolated M1 research scope. The
[portable stopped-child prerequisite](../../testing/owned-stop-supervisor.md),
tracked in [#131](https://github.com/gonz0w/nomvium/issues/131), implements only
single-wait-owner stop/resume and cleanup. The [native stopped-child capability packet](NATIVE-STOP-CAPABILITY-TDD.md),
tracked in [#133](https://github.com/gonz0w/nomvium/issues/133), reviews that next
synthetic prerequisite. Capability implementation/execution, observer
implementation/admission and fresh resolver qualification remain separate.

## Question and evidence boundary

Can the owned, reduced resolver report every supported soft/hard resource limit
at worker entry and after its no-query dispatch loop returns, with authenticated
process, descriptor, source and cleanup evidence? The complete profile is missing
from CONTROL-03 / PROBE-08 / M1-09. Existing inherited FD `6144/6144`, sampled
`ps lim` and file-size guards remain useful observations, not this profile.

The [merged failure sequence](../../testing/native-failure-qualification.md)
qualifies #127 only: two intended native failures admitted separately and a fresh
normal repeat. Its original failures remain failed. This design adds no resource
measurement, pressure/load result, production limit or complete CONTROL-03 pass.

## Primary-source findings and placement audit

[OpenBSD 7.9 getrlimit(2)](https://man.openbsd.org/OpenBSD-7.9/getrlimit.2)
reads the calling process's soft/hard limits. A helper's values therefore cannot
stand in for the resolver's. Preserve native infinity and saved-value sentinels;
read errors invalidate a complete snapshot.
[OpenBSD 7.9 ps(1)](https://man.openbsd.org/OpenBSD-7.9/ps.1)
provides only a soft memory limit through `lim`; a process-table sample is not
all resource pairs. Do not import Linux `/proc`, `prlimit`, or an unverified
foreign-process resource API.

A read-only host audit checked all 413 files of the pinned official patched
Unbound tree against content digest
`5c578ca91b18994d2793b2acb5c310d01ff28cdd5b3a7b36c0b0500d7f7b0d47`.
It regenerated the existing cumulative diagnostic postimages in memory and matched
the committed manifest; original content/inode/mode/mtime snapshots were unchanged.
This is source review, not installed-key authentication or compiled-path evidence.
The ignored audit has SHA-256
`f7c69f63fdbbf84aa4bcc166d02f1f458a4152b2b75eec095bc016e18c1f5244`.

| File in pinned `usr.sbin/unbound` | Official patched SHA-256 | Reviewed path |
|---|---|---|
| `daemon/unbound.c` | `25024f8fdd8d01dc2337542cb233621fca14fc429df99069f9be44abc71ef65e` | `setusercontext` line 568; `perform_setup` line 715 precedes `daemon_fork` line 723. |
| `daemon/daemon.c` | `23693b2baae43e7b01f8db882488af2c74a7051f80210efb754615c4e1abf164` | Main-worker initialization lines 1122/1137 precedes `worker_work` line 1156. Compiled branch must be established natively. |
| `daemon/worker.c` | `dfae24317133d5c4544cf24842fd634135596ddfbcb9d32eabf2939235ca3a30` | `worker_work` line 2496 directly calls `comm_base_dispatch` at line 2498. |

The official `perform_setup` comment explicitly says `setusercontext` applies
login-config resource limits before the final UID/GID reduction. The existing Go
launcher explicitly sets both NOFILE limits because Go can otherwise restore its
original soft limit in exec children. Neither observation measures later child
values. The diagnostic worker postimage
`ebe2d2330c27992dcd382c229541ffe450dafb534f310570e894217294dbfe57`
preserves the complete `worker_work` body. These findings support the proposed
placement; native configuration, one-worker execution and identities must prove it.

## Requirements and inventory

| Check | Parent | Observable criterion |
|---|---|---|
| LIMIT-01 | CONTROL-03 / M1-01 | Inventory the installed release's complete supported resource set and capture each exact soft/hard value in the resolver itself. |
| LIMIT-02 | PROBE-08 / M1-09 | Bind both checkpoints to the same owned reduced PID/TID, executable, identities and authenticated stderr route; reject early/helper/borrowed snapshots. |
| LIMIT-03 | CONTROL-01–CONTROL-03 | Preserve original controls and independently compare common-observer private unchanged/diagnostic variants, including all mode/error cases. |
| LIMIT-04 | CONTROL-03 / PROBE-08 | Reject missing/duplicate/corrupt/failed/incomplete observations, parser overflows, wrong stage/identity and unproven cleanup without repairing originals. |
| LIMIT-05 | M1-01 / M1-09 | Fresh native source/build/header/runtime/trace receipts and independently absent owned paths/process groups/VM; limitations remain explicit. |

Expected OpenBSD 7.9 inventory follows the release manual and
[base resource header](https://github.com/openbsd/src/blob/master/sys/sys/resource.h).
The latter is a moving reference, not a pinned build input. Before implementation
review, verify installed `sys/resource.h`, `RLIM_NLIMITS`, `rlim_t` width and
sentinel definitions against authenticated target inputs; retain their digests.
Reject a changed or unsupported inventory rather than borrowing host constants.

| Resource | Units / interpretation |
|---|---|
| CPU | Seconds of process CPU time. |
| FSIZE | Bytes per created file. |
| DATA | Bytes of data/anonymous memory. |
| STACK | Bytes of main-thread stack. |
| CORE | Bytes per core file. |
| RSS | Compatibility value in bytes; OpenBSD documents it as unenforced. |
| MEMLOCK | Bytes eligible for locked memory. |
| NPROC | Processes for the user ID, not a private process-group allowance. |
| NOFILE | Open-file limit; report both values separately from observed FD use. |

Collect nine named pairs for each checkpoint; names, numeric resource IDs, units,
return status and any errno belong to the same snapshot. Store `rlim_t` losslessly:
finite unsigned decimal or explicitly classified native sentinel, never float,
negative shorthand, truncated int or a substituted zero. An unresolved saved-value
sentinel is retained but does not qualify a fully known profile. Do not invent
RLIMIT_AS, treat RSS as enforced, or assert actual peak usage from these limits.

## Proposed observation mechanism and trust boundary

Use a separately reviewed, common in-process observer in private research copies
only. Its only prospective source target is `daemon/worker.c`: a local helper and
calls bracketing the original `comm_base_dispatch`. Preserve errno, original
function arguments/return/control flow, resolver settings and all resource values.
The observer reads; it never calls `setrlimit`, changes UID/GID/login class,
allocates a persistent descriptor or handles DNS. It uses base C facilities;
management/runtime dependencies and the UDP record protocol are unchanged.

The observer runs independently of the UDP diagnostic mode. Both observer variants
receive identical helper/call-site changes. It emits a bounded, distinct resource
receipt on existing FD 2, separate from UDP USER records and `NV_UDP_SUMMARY`.
Before coding, review exact patch/pre/post/full-tree identities, header additions,
record representation and error handling in a bounded implementation issue. Do not
rewrite the existing six-target manifest/checker to bless these new postimages.
The common observer delta must be independently identical on official unchanged
and cumulative-diagnostic worker preimages; all other differences must match the
existing six-target patch. No added source/make rule or library replacement.

The current collector attaches after startup; an earlier observer write cannot
inherit its write-authentication result. Use a fixed owned stop barrier immediately
before the entry observation: the private observer stops itself once with SIGSTOP.
The supervisor alone observes the unreaped child's actual stopped WaitStatus,
checks exact ownership/reduced identities and FD 2, attaches the file-scoped native
collector, verifies attachment and resumes only that child with SIGCONT. Retain
both actual stop/resume outcomes. No operator PID, signal, path or command input.
A separate lifecycle review must establish one wait owner; do not race Wait4 against
`exec.Cmd.Wait`, infer a stop from logs, or consume another child's status.

After resumption, authenticate a complete entry-begin write before accepting the
nine complete getrlimit CALL/RET pairs and full entry receipt write. Record exact
PID/TID, real/effective/saved IDs/groups and checkpoint identity. Boundary records
from stopping/resuming remain retained and explicitly incomplete; they cannot
satisfy these calls. Keep the existing normal full-envelope validators unchanged;
the observer uses a separately reviewed resource envelope beginning at that complete
marker. An empty/partial trace or borrowed full normal envelope is insufficient.
[OpenBSD ktrace(2)](https://man.openbsd.org/ktrace.2) supplies file-scoped tracing
and syscall returns; do not infer pointed-to limit values from a CALL address.
Values come from the authenticated observer receipt and actual C reads.

Observe owned listeners, executable, process/thread flags, IDs/groups and FD 2
independently after entry. Take bounded FD-use samples separately, marking their
sampling times; these are not atomic with the limit snapshot or a peak measurement.
After only the owned orderly SIGTERM, the dispatch return emits the exit snapshot
before original cleanup. Require the same process and all pairs unchanged across
both snapshots for this no-query profile; explain any mismatch and keep it failed.
Complete dispatch/cleanup, actual zero exit and diagnostic summary remain required.
Two snapshots do not prove continuous resource state between them or after reload.

A read/write/format error or short receipt is sticky failed evidence; it cannot
change successful reads into defaults or bypass original cleanup. Preserve original
errno/control flow and export the failure separately. A zero exit does not admit
an incomplete resource receipt. No arbitrary failure knobs enter the native CLI.

## Matched fresh native sequence

Freeze one clean signed/DCO implementation with make verify, relevant supervisor,
parser and source-copy race checks and bounded parser fuzz. Record source/tree,
resolved base, actual PR title and every input. Use two separate fresh restricted
OpenBSD 7.9 AMD64 snapshot guests, 2 TCG CPUs / 2 GiB, revoked bootstrap and reviewed
signed patches/reboot, with no live systems or external DNS.

1. **Unmodified control guest:** repeat installed-key source/tamper checks, both
   matched five-binary builds, 11 stock protocol/16 stock security cases and the
   unchanged ten-arm/two-full-trace normal sequence. There is no observer patch or
   stop barrier in these executables. Existing failure receipts remain unchanged;
   this repeat cannot stand in for the observer experiment.
2. **Observer guest:** independently repeat authenticated inputs/tamper checks and
   the 27 stock cases. Build two fresh five-binary private observer variants, one
   over official patched sources and one over the admitted cumulative diagnostic.
   Match wrapper/configure, flags/options, header/tool/library closure, original
   and candidate inventories; report the additional observer delta explicitly.
   Do not claim either observed executable is an unmodified control.
3. Run observer-unchanged and diagnostic absent/off/on arms sequentially with the
   identical synthetic no-query configuration. The diagnostic arms share one
   executable hash. Authenticate entry/exit pairs and actual stop/attach/resume,
   writes, getrlimit returns, FD use and teardown separately for every arm. Match
   all resource pairs across the private observer-unchanged and diagnostic arms.
4. Repeat the three diagnostic invalid-value arms: empty, `ON`, `invalid`. Reject
   before daemon/observer startup with the fixed original diagnostic; no listener,
   stop, resource receipt or summary. A successful observer is not evidence for
   invalid-mode rejection. Stock behavior remains the independent 27-case control.

Preserve the current per-guest two-build operation deadline (10,800 seconds),
per-command/build bounds, ten-second startup/shutdown waits, 30-second/300-poll
trace bound, 8-MiB raw / 16-MiB decoded per-arm bounds, 2-MiB stderr and 128-MiB
export cap. Stop/attach/resume belongs inside the startup deadline. Each checkpoint
receipt is at most 2 KiB with two snapshots per valid arm and a fixed complete
resource inventory. Decode bounded input incrementally; parser fuzz input is at
most 65,536 bytes, 30 seconds/two workers. Never increase a bound or truncate exports
to claim success; a capacity failure requires a reviewed scope correction and fresh
sequence. These are fixture safety bounds, not #53 production/performance budgets.

## Rejection and recovery tests

Portable tests use real owned disposable child processes where lifecycle matters,
and explicitly synthetic native identities/headers where unavailable. They do not
qualify OpenBSD. Review at least these behavioral groups before native pickup:

- Missing/duplicate/unknown resource, stage/order, negative/overflow/float values,
  unresolved sentinel, soft/hard contradiction, read errno and partial output.
- Parent/helper or wrong PID/TID/executable/run, root/early/pre-worker snapshot,
  wrong UID/GID/groups, FD route/inode drift and borrowed header/inventory.
- Wrong/missing/double stop, stop before reduction, exited/reused child, foreign
  wait status, failed/late attach or resume and termination during the barrier.
- Missing/reordered/failed getrlimit returns; boundary calls borrowed as reads;
  failed/partial writes, raw/decoded/stderr mismatch and guard/deadline rejection.
- Changed resource pairs within or between arms, disabled-observer substitution,
  unexpected UDP emissions, invalid mode reaching startup and cleanup bypass.
- Original/candidate/header/compiler/library drift, wrong observer delta, extra
  patch targets, symlinks/hardlinks, retained helpers/process groups or unknown VM
  teardown. Repeat analysis must be idempotent and originals byte-identical.

Native tests must establish the installed header inventory and real stop/attach/
resume/read/write semantics on the owned reduced child before resolver execution.
Use a separately reviewed synthetic capability prerequisite for the new lifecycle;
then a reviewed implementation/admission issue and a fresh resolver qualification
issue. Every failure retains its original nonzero result, actual signal/error,
partial artifacts, source identity and cleanup uncertainty. Do not relax normal
validators, replay a successful arm into a failed one or mark cleanup unknown as
absent. Clear the owned trace file, bound signal/reap operations and independently
check helper/child groups, source/object/temporary paths and VM group absence.

## Review and remaining work

This issue closes only for its merged review packet and clean signed/DCO repository
checks. The packet adds no observer code, patch, parser, native run or resource
profile. Subsequent slices must supply reviewed manifests/contracts and portable,
synthetic native and resolver-specific evidence before claiming LIMIT-01–LIMIT-05.
Implementation cannot close #55 solely because this design merged.

Complete probe/CONTROL-03 coverage, packet/emission #56, capability #57, reviewed
budgets #53, historical EOF/25/460 SERVFAIL, production confinement, backend
adoption, publication/reboot/pressure recovery, load/soak, M1 #22, release and
explicit personal-use acceptance remain open. This one-worker direct-launch design
does not specify production login classes, multiworker limits or appliance policy.
No installed/base resolver patch, third-party patch adoption, public service,
Actions workflow, new dependency, service installation or network cutover.
