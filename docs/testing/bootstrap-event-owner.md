# Bootstrap pre-exec event ownership prerequisite

Scope: [#161](https://github.com/gonz0w/nomvium/issues/161), under #55 and broader
#22. Requirements LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01 and
M1-09 follow the merged [bootstrap Test Design](../milestones/M1/NATIVE-COMPILER-BOOTSTRAP-TDD.md)
and [authorized M1 research scope](../milestones/M1/README.md).

The [internal primitive](../../tools/unbound-build/bootstrap_event.go) separates
pre-exec stop, queue registration, one authorized resume, non-reaping event
observation and kill-before-terminal-reap cleanup. It is unwired: no compiler,
fixed native self-child CLI, artifact admission, constructor or operator route
calls it. The existing ten-second stopped-child primitive is unchanged.

## Typed evidence and authority boundary

This component introduces bounded in-memory operation evidence only, without a
wire grammar, parser, JSON exporter or `NV_STOP_OWNER` conversion. Every attempted
wait/identity/registration/event/signal/absence operation retains its Go API result,
actual returned errno where available, raw status or raw event fields; rejected
event batches retain both fixed slots and original count. Registration errors
reported in event Data are retained there, distinct from a syscall errno. Unknown
failed-call storage is not interpreted as a successful zero result. Identity
records keep the signed session result rather than casting it to raw wait bits.

The internal report retains accepted stop/registration/resume/event, kill attempt
and submission, terminal reap, sampled PID/group absence, uncertain ownership and
sticky errors. Event Data remains signed 64-bit; explicit range checks precede
conversion to raw 32-bit wait status. Event and terminal raw bits must agree.
Returned history slices are copies; repeated cleanup returns unchanged evidence
without another callback/wait/signal. Concurrent/reentrant operations return a
separate explicit busy error for the caller to retain; serial failures are sticky.

`EncodedZero` requires complete successful ordering/cleanup, raw agreement and zero
encoded terminal bits. It is provisional evidence only. A nonzero full exit value
can alias an encoded zero; the primitive never supplies full signed siginfo status,
UID or code. Valid nonzero/signal observations retain diagnostic values but cannot
set EncodedZero. Failed signal, guard, clock, raw mismatch, uncertain ownership or
late completion also forbids it. Future callers must enforce the quarantine/replay
contract, not infer compiler success from a nil observation/cleanup error alone.

## Launch, barrier and queue

The typed internal launch requires absolute executable/directory, an explicit
argument vector whose first entry matches the executable, three held files and a
required bounded guard. It fixes PATH/LC_ALL and uses os.StartProcess with Setsid;
there is no shell or operator-provided PID/group/signal. Inputs remain trusted
research code until a fixed native caller authenticates complete source/tool/
namespace/FD/profile/caller identities. A successful birth returns its owner even
if a late guard fails. The caller always invokes cleanup on that nonnil object.

The queue is opened before birth with ForkLock-protected close-on-exec setup.
The execution clock also covers the prelaunch guard: denial or late return closes
the queue and creates no child. One positive owned-PID Wait4 with WNOHANG/WUNTRACED observes the pre-exec SIGSTOP;
retain its raw narrow stop encoding rather than the pinned Go BSD Stopped helper's
known SIGSTOP distinction. Actual Getpgid/Getsid must match the owned PID and exclude
the parent. The successful fork/exec Setsid setup plus these observations establish
the initial private group/session binding for this primitive, not a complete native
process/thread/credential/confinement profile.

While still stopped, register exactly that PID with EVFILT_PROC and an owned unique
userdata token; collect one explicit successful registration receipt before allowing
resume. After required authorization, guards/deadlines and group/session checks run
again before the sole PID SIGCONT. A late identity/authorization or denied/duplicate/
reordered operation cannot authorize another resume. Successful submission does not
prove execution, a completed compiler or an unchanged executable/FD route.

The [BSD queue adapter](../../tools/unbound-build/bootstrap_queue_bsd.go) uses only
standard-library Kqueue/Kevent and finite zero-timeout sampled polling. It rejects
wrong counts/filter/token, registration errors and unexpected exact flags. The
[unwired OpenBSD/amd64 factory](../../tools/unbound-build/bootstrap_queue_openbsd.go)
uses compiled NOTE_EXIT and the reviewed source's registration/exit shapes.
Pinned Go 1.27.1 omits OpenBSD EV_RECEIPT; a private 0x0040 reference comes from
[immutable event.h](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/event.h),
SHA-256 `0bcea5f4c0e52ae2b761d6842c742dcdd8be25d4e5f330d8e8e95f4a5351eab1`.
It is not borrowed from Darwin or an adopted installed ABI constant. Independent
installed header/value/registration/return agreement is required before use. Native
source/layout/constant/return agreement must be independently qualified; a Go
cross-build does not supply that. Other platforms refuse the native factory.
Darwin uses a separate test-only profile including NOTE_EXITSTATUS; its observed
registration control flags/Fflags cannot define OpenBSD values.

The production tool main and its old resolver/compile helpers are unchanged. The
only actual self-child modes added are in the Darwin test executable: stop before
emitting a barrier marker, then exit 0/17/256/SIGKILL or remain alive for interruption.
They never Exec a compiler. A future fixed Go self-child/Exec caller needs its own
bounded implementation and installed qualification. Guards and authorization are
trusted synchronous callbacks; none may wait/reap, resume independently or create
unmanaged nested jobs. They require separate bounds; Go cannot forcibly cancel a
blocked callback/syscall, so independent VM teardown remains mandatory.

## Cleanup, limits and uncertainty

Execution is bounded by one fixed thirty-second deadline and at most 3,000 combined
stop/event polls, with monotonic checks around callbacks/operations and bounded
EINTR/pending handling. Cleanup has a separate seven-second enclosing deadline,
including at most five seconds/500 polls for terminal reap and two seconds/200
PID/group absence samples. History is capped at 4,096 rows. Later fixed callers
must reserve their enclosing forty-seven-second compiler and phase/guest/VM budgets
before birth; this primitive does not allocate the four-compile inventory or phase
budget. These are functional stop bounds, not observed native performance.

Cleanup's separate reservation guard must positively retain the owned direct child,
its original private group and sole wait authority even after an execution guard,
authorization or context failure. If the initial group has not been verified, an
actual owned identity check is required before any group signal. An unsuccessful
reservation guard/check or ECHILD/foreign wait prevents further target mutation;
retain unproven ownership and require the independent outer supervisor. The object
never adopts another PID or retargets its fixed binding from a returned report.

With retained reservation, attempt the original negative group SIGKILL before the
sole terminal wait. Preserve a failed signal as failure even if terminal wait and
absence later succeed. There is no Darwin zombie-permission exception in the
primitive. An early terminal wait during stop handling is already a reap: later
registration/auth/resume/kill callbacks are skipped, and only sampled absence is
observed. A nonterminal cleanup wait is not falsely marked reaped. No mutation
follows actual terminal reaping; only zero-signal PID/group observations occur.

Late actual terminal status and absence remain recorded, with failed deadline
admission. Final close/release also remains within the cleanup check. Release closes
a Go handle, not another wait; unproven cleanup still requires outer VM teardown.
The reservation premise excludes external waiters, SIGCHLD auto-reap policy changes,
credential/session changes, debugger adoption and escaping descendants. The source
cannot detect every unobserved hostile root action or promise continuous protection.
Full native guard/source/FD/thread/descendant containment remains separate.

## Behavioral evidence and development findings

Scripted tests exercise exact operation ordering/targets, raw diagnostic zero/
nonzero/signal/signed statuses, wrong stop/group/session/foreign/ECHILD outcomes,
missing/extra/error events, data width/token failures, guard boundaries, cancelled/
late/rollback clocks, finite pending/EINTR/reap/absence, reentrant/concurrent calls,
post-operation deadline checks and immutable final evidence. Fixed queue-profile
validation is separate from primitive PID/raw checks.

Actual Darwin tests use one disposable owned self-child with a private session,
held separate regular files and inode/size guards. They independently check no
marker before authorization, actual stop/group/session, registration-before-resume,
non-reaping events, group-kill-before-terminal-wait, raw agreement and independent
PID/group ESRCH. Denied/late/drift/timeout/early-exit cases remain failed outcomes.
The Go child has runtime threads; it is not the native confined single-thread C
profile. Host file guards are not complete installed source/tool/FD authentication.

Original working failures are retained separately:

- The first model expected identity-query failure to leave ownership known. Cleanup
  correctly refused mutation when it could not independently bind the initial group;
  the expectation now requires uncertain ownership.
- The first host fixture omitted the testing flag separator and exited before its
  self-stop. The corrected invocation adds the separator; those early statuses were
  never admitted or followed by a stale group kill.
- The next host run rejected Darwin registration flags/Fflags that differ from the
  reviewed OpenBSD source. Its test-only exact profile now retains the observed
  control flags and NOTE_EXITSTATUS; native expected shapes were not relaxed.
- The following host run rejected the retained EV_RECEIPT exit flag. Only the
  Darwin fixture's exact profile was corrected. Rejected raw events and actual
  independently cleaned children remain original failed evidence.

The fourth working suite passed 101 entries. Manual review then added post-reap/
absence/close deadline rejection and signed identity diagnostics; the fifth working
suite passed 103 entries. A sixth added denied/late prebirth and queue-close
regressions and passed 108 entries. These dirty working runs are development findings, not
clean candidate or native qualification. Clean candidate evidence below supersedes
no failed original and claims no native result. New parser fuzzing is inapplicable:
there is no parser/wire input here; relevant race and all required repository checks
remain applicable.

The first clean signed candidate `618c8178c97ac5bfb0fcd9cfa48f496ad5ffe5ad`,
tree `46291f9fc45f855571922c4a00c9421734e2f094`, passed foundation/305 Python/host
Go checks and relevant race, but make verify failed during the OpenBSD cross-build:
pinned syscall lacked EV_RECEIPT. The corrected source uses the explicit reviewed
header reference above and a separately supplied Darwin test constant. Original
failed build log and first-candidate race remain bound to that candidate; fresh
clean checks on the corrected candidate are required, not inherited.

## Remaining qualification

Independent installed OpenBSD release/patch/source/headers/libc/Go binding and
actual event/stop/signal/wait/profile/descriptor/guard agreement must precede native
bootstrap use. Fixed self-child/Exec vectors and authentication, separate compile/
ordinary C completion owners, native owner fixtures, quarantined compiler artifacts,
full signed waitid replay and byte equality, meaning/ABI admission, constructor/
collector/envelope/export/failure/eight-arm and broader #55/#22 gates remain separate.
The original EOF/25/460 SERVFAIL, security/recovery/load/soak/backend/personal-use
limitations remain unchanged. No C compilation/native guest, base/resolver patch,
dependency/Actions/service/deployment/live-system change is supplied.

## Clean corrected candidate receipt

Executed signed source `eb96e6ea11e69d0e47ef511aeb03bad8457fa25f`, tree `94a784cd59d214a184ed2bd7553277b700135494`, main base
`a21af86d144d51cf92310ef3c1487bd89bdef5f7`; actual reviewed title `feat(lab): add bootstrap pre-exec event owner`.
Host: `Darwin 27.0.0 arm64`; `go version go1.27.1 darwin/arm64`. Foundation/focused/build checks ran
from `2026-10-13T02:50:12.866347+00:00` through `2026-10-13T02:51:30.944786+00:00` UTC; race
from `2026-10-13T02:50:10.160805+00:00` through `2026-10-13T02:50:18.867280+00:00` UTC.

Full-range contributor SSH `git verify-commit` and author DCO via
`tools/check-dco.py` passed separately for both implementation/correction commits.
Clean `make verify` passed content/license/links/pins, ShellCheck/Gitleaks, 305 Python
behavioral/regression tests, Go fmt/vet/tests and configured OpenBSD/amd64 builds.
Fresh `sh tools/go.sh test -count=1 -json -run '^TestBootstrap' ./tools/unbound-build`
passed 108 test/subtest entries without failures/skips. Relevant
`sh tools/go.sh test -count=1 -race -run '^(TestBootstrap|TestStoppedChild)' ./tools/unbound-build`
passed on the same corrected clean candidate. An additional GOOS=openbsd/GOARCH=amd64/
CGO_ENABLED=0 `sh tools/go.sh test -c -o .tools/build/bootstrap-openbsd.test ./tools/unbound-build`
passed; binary SHA-256 `e65ff03dd93648a0f3135a0691bb842ba3d174609d675cae24e8bb1c63e56139`. It was not executed.

A read-only audit verified immutable later event.h SHA/value and the exact pinned
Go zerrors omission against the source comment/private constant. Audit script
SHA-256 `cef88eeb61811be1b6b4f602432285b020d45409a356c9f1f9d114ef626644ae`.
This source-integrity/build evidence is not installed header/ABI or native runtime
authentication. The receipt-only descendant is checked at its clean final head
again; implementation/test hashes stay fixed. Exact final head/tree/base/title and
final log digests accompany the review PR without self-referential receipt hashes.

| Corrected check | Private log SHA-256 |
| --- | --- |
| `signature-eb96e6ea11e69d0e47ef511aeb03bad8457fa25f` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `signature-618c8178c97ac5bfb0fcd9cfa48f496ad5ffe5ad` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `dco` | `a70e65e078c115c1c17c997b27eaab8bf7e6065b54926a05eaac0c91ccd81186` |
| `repository` | `09d655c274339be3223c4e6c2f3ff4ee56eb9c64eb68275b0b9dd5b7205aaf8d` |
| `focused` | `f839d86be1bdf0a94e383fe45ab62115266c4310fc8fb21aefb976fb839e4875` |
| `openbsd-test-build` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `race` | `2127dd9a85a54da263c547adfbdc07cdf29d89a5562cbc5ae6a5cc0719b7fa57` |
| `receipt-source-audit` | `b78d3896841d96c2511aeb9c043e1750b6bd2f72a5e085261bcbb8fe141054ec` |

Original failed/superseded-development log SHA-256 values:

| Original check | SHA-256 |
| --- | --- |
| `working-model-1.jsonl` | `03aae8a49549a7062f61186ac25c016df0314044308fca019ccdaeff54ffd9e0` |
| `working-host-1.jsonl` | `f6afec406d9bbe372bc5356fe6099f0e4f5227664647eee5500c4bee4cc973de` |
| `working-bootstrap-2.jsonl` | `3336d45e346f40d0574949c60049d51964b4dc9b169fa46625fc4d7137391162` |
| `working-bootstrap-3.jsonl` | `aa3ea677a9c4a0b0b1161ec87b40080ded399223d138c00f002798b3e83c12d8` |
| `working-bootstrap-4.jsonl` | `ebbd86cf7a3ff3bfedaee8e7d51a2a9586f1554f4cda60c1c917c0fff7fbe491` |
| `working-bootstrap-5.jsonl` | `1dc5d907faa2e37ce6ef74cac17a515a0f6fe7e5b75b1e93104cc41a5f359c4a` |
| `working-bootstrap-6.jsonl` | `0ea23a055d5ba2ad2a43789dd40eca1b96c47cf3636879a5ecda61f22795c2f2` |
| `verify-618c8178c97a-repository.log` | `76f9fc195323ec7d58fc269929972d595fb85b15fa42fdd19edf09b83aa87ec9` |
| `race-618c8178c97a-race.log` | `a241a9340a5af719b8c1ee1e94a29792ee77c73764219b53e8b9f6af3714a4c3` |

The first-candidate OpenBSD build remains failed; its passing host/race results
do not qualify corrected bytes. Working source snapshots and originals stay ignored
and separate; no failed output was reconstructed or overwritten. Candidate-specific
repository checks execute portable/synthetic fixtures only, not an OpenBSD guest.
Actual Darwin fixture teardown/independent PID-group absence and raw ordering are
asserted; a zombie-only group permission failure remains failed evidence.

Native OpenBSD execution, fixed self-child/Exec caller, complete installed binding/
source/tool/kernel/guard/FD/thread/descendant agreement, C helper/compiler/quarantine/
full-status replay/artifact admission, constructor/eight-arm and product security/
recovery/browser/performance/staticcheck/govulncheck/release/personal gates remain
unrun. No new parser fuzz result is claimed for typed in-memory evidence. No new
native VM, base/Go/resolver patch, dependency/Actions/service or live-system change.
