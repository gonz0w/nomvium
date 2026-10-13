# Fixed bootstrap qualification caller

Scoped research outcome [#163](https://github.com/gonz0w/nomvium/issues/163), under
#55 and broader #22. Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03,
PROBE-08, M1-01 and M1-09. Read the merged
[bootstrap Test Design](../milestones/M1/NATIVE-COMPILER-BOOTSTRAP-TDD.md),
[constructor packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md) and
[event owner](bootstrap-event-owner.md).

This batch connects fixed self-child actions, held route guards, preparation
reservation and owner orchestration. Supporting tests, documentation, evidence
and [review-batch guidance](../engineering/github-workflow.md#review-batches)
travel in one PR. It supplies no compiler Exec vector, C-owner qualification,
quarantined build, artifact admission or native result. The parent caller remains
internal; no management handler or operator command launches qualification jobs.

## Fixed child and orchestration

The research executable recognizes only `--bootstrap-self-child` followed by one
fixed selector: zero, seventeen, alias256, negative, large, signal or pending.
Unknown/extra vectors fail. On OpenBSD/amd64, before stopping itself the child
checks the exact clean environment, private current directory, three distinct
fresh fixed regular file routes, owner/mode/link/access/inheritance flags and its
private process group/session. The sole parent owns stop/registration/authorization
and resume. After the barrier, the selector only exits with a fixed value,
signals itself or remains pending. It cannot select a compiler, arbitrary command,
PID, signal, file path or numeric exit value. Other platforms reject this research
entry. There is no shell, cgo, unsafe trampoline or new dependency.

The internal native parent always chooses the fixed executable/selector vector
and existing native queue profile. It performs launch, prepare, authorize, resume,
non-reaping observation and cleanup as one operation. A nonnil owner is always
cleaned after failed birth/post-launch checks. No background waiter or compiler
runs. The test-only adapter reexecutes the Go test binary and uses Darwin's distinct
queue profile; it does not execute the OpenBSD child profile or establish native
support. The wrapper retains the complete event-owner receipt and joined caller
failures. An intentionally nonzero/signal mode can provide ownership observations;
that is not compiler success. The caller rejects a terminal encoding inconsistent
with the fixed selector, including an unexpected pending-arm exit, and retains
raw data. The explicit low-eight-bit comparison (not Go BSD ExitStatus, which retains
upper encoded bits) cannot recover a full signed exit or
distinguish the zero/256 alias. EncodedZero remains provisional only.

## Routes and trust

The caller receives a separately authenticated expected executable SHA-256 and
bounded trusted proof, resume authorization and reservation callbacks. Canonical
absolute executable/root routes reject symlinks at construction. Extra held
executable/root references are caller-owned; FD0/1/2 remain the enclosing owner's
responsibility and are passed explicitly to StartProcess.

Before/after ordinary transitions the caller checks actual held-versus-path
inode identity, private root ownership/mode, executable content digest and no
write-by-group/other or special privilege bits, single links, three distinct fresh
0600 files, access flags and parent close-on-exec flags. Input is empty/read-only;
output/error are read-write and each capped at 64 KiB. Executable digest reads are
bounded by 64 MiB and use independent section readers without moving held offsets.
Replaced root/executable/output, changed input, extra links, closed files, changed
permissions/inheritance or exceeded caps prevent new work. These are fixed
qualification-file limits within existing research ceilings, not new compiler
or collector capacities. Guard checks observe files; they cannot prevent a writer
from exceeding a cap between observations.

Hash equality authenticates only the expected bytes supplied by the trusted caller.
It does not manufacture release/patch/header/kernel/toolchain authenticity. Installed
queue/Go ABI/stop/raw status, complete runtime FD/thread/process/profile and descendant
behavior remain separately unqualified. No generic hash manifest, wire receipt or
future compiler API is introduced. The enclave must exclude untrusted concurrent
writers, root actors and external reapers. Route checks do not promise continuous
protection from races by an actor with the same authority. Proof/authorization/clock
callbacks must be bounded, trusted and free of independent waiters.

Cleanup uses a separate positive reservation callback after ordinary route, budget
or context failure, so drift does not strand a still-reserved owned child. It cannot
restore lost ownership. The existing owner checks original group/session and sole
wait, attempts group kill before terminal reap and independently proves absence.
A failed signal stays failed even if later reap/absence succeeds. Darwin zombie
EPERM observations remain failures, not an OpenBSD exception. Unproven ownership,
reap or containment requires independent VM teardown; this batch provides no VM
owner or permission to mutate a former child/group after reap.

## Preparation and failure boundaries

A serial reservation uses the existing 120-second preparation allocation. Every
qualification job must have at least 47 seconds remaining before birth, covering
the complete existing execution/cleanup allowance; it consumes actual elapsed
time rather than silently extending the phase. At most seven self-child jobs may
start, matching the fixed selector inventory. Repeats also consume that inventory;
this is a cap, not a receipt that every selector ran. Execution retains the event
owner's 30-second/3,000-poll bound and independent bounded cleanup. Monotonic zero,
rollback, expiration, concurrent jobs or insufficient remaining time fail.

The budget object covers this qualification subset only. It does not reserve C
qualification/compile/ABI/constructor work, all preparation source transfers or
the guest/VM/eight-arm inventories. A future enclosing driver must reserve them
within the reviewed allocations before starting. None may borrow the arm reserve,
invent retries or widen phase deadlines. Synchronous callbacks/file reads/syscalls
are checked before/after but cannot be forcibly cancelled; independent VM bounds
remain essential. Cancellation inside launch proof prevents birth. Late failures
retain raw owner facts while the caller fails; they never confer admission.

## Evidence and remaining acceptance

Behavioral tests cover fixed terminal action order, unknown/incomplete/denied stop,
serial reservation/full cleanup allowance/expiration/job cap, real filesystem
replacement/content/link/mode/access/inheritance/closed-FD/cap drift, initial
symlink/nonfresh/missing inputs, digest offset independence, prebirth cancellation
and reentrant caller rejection. Real disposable Darwin children demonstrate an
empty output before authorization, fixed status/signal/alias observations,
registration/resume/event/reap agreement and independent PID/group absence.
Denied proof/authorization, stopped-route replacement, expired reservation and
pending interruption preserve failed results and cleanup. They are host receipts.

Required clean candidate evidence: full make verify, full-range contributor SSH
signature/author DCO checks, focused behavioral/host tests, relevant race and
OpenBSD/amd64 test cross-build. No new parser/wire input exists; new parser fuzz is
inapplicable. Cross-build compiles the native child and fixed parent, not installed
ABI, private namespace or native cleanup behavior. No native execution, compiler,
artifact, browser/performance/security/recovery/release acceptance is claimed.
Preserve historical failures/skips, EOF/25/460 SERVFAIL and broader #55/#22 gates.
