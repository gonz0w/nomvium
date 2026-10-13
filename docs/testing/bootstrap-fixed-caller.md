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
and existing native queue profile. It checks trusted proof, held routes, context
and preparation reservation before allocating a queue, then repeats the ordinary
guards inside the owner. It performs launch, prepare, authorize, resume,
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

The internal diagnostic inventory orders zero, seventeen, alias256, negative,
large, signal and pending against one fresh preparation. Used/active/expired
preparation is rejected, and the caller lock spans the whole sequence so another
run, inventory or close cannot interleave. Each fixed item retains whether its
caller was attempted, its copied owner history and its unchanged error; attempted
does not imply queue allocation or child birth. The first failure/cancellation
stops all later calls without retry. Their items remain explicitly unattempted.
History is copied before another callback can reuse storage and again on snapshot.
Late cancellation retains raw cleanup facts but fails the item. Pending stays
last and failed, including an unexpected terminal outcome; no special expected
failure becomes success. This diagnostic record contains no accepted/qualified
bit or admission token, and is not complete native qualification. The enclosing
authenticated native driver and its acceptance policy remain unfinished.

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
and reentrant caller rejection. Ordered diagnostic tests reject reused preparation,
preflight proof/cancellation/route failure before queue allocation, unexpected
encodings/missing reap/pending completion, interleaved callers and callback history
reuse. A real denied Darwin inventory child is reaped and independently absent;
all later selectors remain unattempted. Real disposable Darwin children demonstrate an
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

## Clean candidate receipt

Executed signed candidate `6d685ae1783b876433d20b73479302ae6d9202e6`, tree `e27fc7d336a79e8a2c060be1b7161ebaf606b9d7`, resolved main base
`31120e660b059c67d4cf8ffd30de48ab7e45db9f`; title `feat(lab): integrate fixed bootstrap qualification caller`. Checks ran from `2026-10-13T03:48:05.089034+00:00` through
`2026-10-13T03:49:15.336475+00:00` UTC on `Darwin 27.0.0 arm64`, `go version go1.27.1 darwin/arm64`. Relevant race receipt binds
to the same candidate and all 13 implementation/test input hashes.

Full-range contributor SSH signatures and matching author DCO passed separately.
Clean make verify passed repository content/license/links/pins, ShellCheck/Gitleaks,
305 Python tests, Go fmt/vet/tests and configured OpenBSD builds. All 177 focused
test/subtest entries passed without failure/skip. Relevant bootstrap/stopped-child
race passed. Additional CGO-disabled OpenBSD/amd64 test binary cross-build passed,
SHA-256 `1ff67c2da59f724e139a3e6e32f1d7ab64555506164fc19a8da9ae5701b2349e`; the native binary was not executed.

The first signed batch `7bd24296238693a56fef1bc0abbc215dfc6028eb` separately passed full verify, 166 focused
entries, relevant race and test cross-build; it predates encoded-mode comparison.
The subsequent signed `7989428d1515f8adccd5f037cf9535cc0c8f8e37` failed negative/large
synthetic wide-encoding cases in its working, full repository and race checks.
Pinned Go BSD ExitStatus returns the upper encoded bits rather than masking eight
bits. The corrected explicit low-eight-bit comparison retains every original raw
value and makes no full signed-status claim. All current results above were rerun
on corrected bytes; failed originals remain individually identified below.

| Corrected clean check log | SHA-256 |
| --- | --- |
| `signature-6d685ae1783b876433d20b73479302ae6d9202e6` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `signature-7989428d1515f8adccd5f037cf9535cc0c8f8e37` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `signature-7bd24296238693a56fef1bc0abbc215dfc6028eb` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `signature-034637acdb77cdf63e142bfa05ade909b2b10ad8` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `dco` | `32a5d5d7e367fe6e628621a410a1bcd1867d42ca9f2969a458efce73ee86cd1c` |
| `repository` | `684060e251f60ca283b490c58ff5c57e9d883b836d45d23c41a25c751c992bd9` |
| `focused` | `52ef444f1a1993f9575d2fe30f91cac2c96bee1ab7d70a87bbfb8392f6cf96ff` |
| `openbsd-test-build` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `race` | `e82e8cb4ee921d974347a7a81c209a6c79a81654564a1c593e3ff33a80a0744e` |

Working-source checks are distinct from the clean candidate: runs 1–4 passed
44/56/57/57 entries; run 5 failed the two wide-encoding leaf cases (plus suite/package
failure events); corrected run 6 passed 69 entries. They do not establish native
qualification or replace clean current-source evidence.

| Historical original log | SHA-256 |
| --- | --- |
| `caller-working-1.jsonl` | `6166f9dfd370ff6604a408719eb9032c38b447628f100add62102dde70913fc7` |
| `caller-working-2.jsonl` | `d8baca61df9923cd5ded63c7baaf260566a20680649b1c83278720e0889dc97d` |
| `caller-working-3.jsonl` | `582272004ca43ae2f36a0b36b37289133a464e7f9ecb026a445be079cca4d2d5` |
| `caller-working-4.jsonl` | `47b236c3ae4c5a09825f0f9c357c18fc8eb04a5da2fef91cd806eb2531308c0e` |
| `caller-working-5.jsonl` | `bc2953bff8a2e29ada17cdde5f5171a796b64f5aa23186c967ab58b055711786` |
| `caller-working-6.jsonl` | `0c16a59943a922768dfea552e934891495da9f83df244f748cc9afd19b1dbe0d` |
| `caller-verify-7989428d1515-repository.log` | `6724de73226f5e26274463749846c7640336f8d94169a3080be7070e41eff2a2` |
| `caller-race-7989428d1515-race.log` | `64f5219e70c4508135a9e45b2d2428f631d0eafa3d6a1ba640d9361cabe289c2` |

Canonical PR162 passed GitHub signature verification/matching author DCO and
separate known-public-key GPG verification in an isolated ignored keyring; the
unknown web-of-trust warning remains visible. The preceding policy-only preparation
stopped its freshness check when the maintainer merged PR162, then rebased and
passed fresh checks; it introduced no native result. An ignored evidence-script
syntax error during this batch was corrected before any write/API mutation; it
is not a native/test outcome. All historical failed/skipped/native EOF/SERVFAIL
receipts remain original. No compiler, artifact, native execution or broader gate
acceptance is supplied here.
