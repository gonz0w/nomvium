# Fixed command terminal syscall adapters prerequisite

Scope: [#157](https://github.com/gonz0w/nomvium/issues/157), under
[#55](https://github.com/gonz0w/nomvium/issues/55), broader #22.
LIMIT-02/LIMIT-04–LIMIT-05 / CONTROL-03 / PROBE-08 / M1-01 / M1-09 follow the
[constructor/owner packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md),
[command receipt](command-ownership-records.md), [terminal step](command-terminal-engine.md)
and authorized isolated M1 research. Merged PR #156 canonical
`1cd294f387b86f3a751a4b1365e2d34662144185` supplies shared sequencing only;
its first diagnostic fixture and separately corrected receipts remain historical.

The [shared typed bridge](../../tools/native/command-terminal-adapters.h) supplies
fixed argument/result mapping. The [OpenBSD/amd64-only source](../../tools/native/command-terminal-native.c)
supplies native waitid/waitpid/kill bindings and compiled constants. It has no main,
CLI, operator PID interface, launcher or connected caller. It has **not been compiled
or executed on OpenBSD**. Portable [C fixtures](../../tools/native/command-terminal-adapter-test.c)
and [Go regressions](../../tools/unbound-build/command_terminal_adapters_test.go)
exercise the exact shared bridge with synthetic raw backends; they never compile
native source using foreign headers or spoofed target defines.

## Fixed internal contract

Issue #157 fixed this component contract before coding. No record/parser schema is
changed; only the fixture emits the existing 19-field NV_STOP_OWNER grammar.
The shared bridge snapshots scalar bindings, expected facts and the raw callback table
before any trusted callback. Targets are fixed to positive signed32 child PID>=2,
owner PID>=2 and different; supplied private group/session must both equal child PID.
Reject zero, one, negative/minimum PID, self PID and alternative group/session before
any guard or backend attempt. Those constraints avoid selecting broadcast/current
process groups or negating a minimum signed value. The
[OpenBSD kill manual](https://man.openbsd.org/OpenBSD-7.9/kill.2) distinguishes
positive PID, zero/current group, negative group and -1/broadcast; signal zero is a
nonmutating check. It is a semantic reference, not installed/runtime authentication.

These are **supplied shapes**, not independently observed group/session/parent facts.
They do not prove that an actual target group excludes the supervisor, belongs to
this child or remains reserved. The future qualified guard must establish the
actual private child and supervisor sessions/groups, authorization, source/held
outputs, reservation and deadline. A copied binding is not a sealed native owner.
Trusted callbacks/context code are not a sandbox or a public authorization surface.

| Engine operation | Fixed raw adapter vector |
| --- | --- |
| Terminal observation | waitid(P_PID, owned PID, initialized siginfo, WEXITED\|WNOHANG\|WNOWAIT) |
| Group cleanup | kill(-owned group, SIGKILL) |
| Sole reap | waitpid(owned PID, initialized status, WNOHANG) |
| PID absence | kill(owned PID, 0) |
| Group absence | kill(-owned group, 0) |

The three wait options must be distinct positive single bits; P_PID is nonnegative,
SIGKILL is in 1..255 and different from SIGCHLD. Missing/null bindings, backend or
guard callbacks and unsupported expected facts fail before attempts. Abstract
constant shapes do not authenticate their meanings: native source chooses P_PID,
WNOHANG/WEXITED/WNOWAIT, SIGKILL/SIGCHLD, CLD codes, ESRCH and W_EXITCODE(0,0)
directly from native headers. No public caller selects flags, signal or raw backend.
Installed ABI admission must agree with [compiled wait facts](wait-abi-producer.md);
no host constant, JSON banner or saved receipt can replace that agreement.

The [OpenBSD waitid reference](https://man.openbsd.org/OpenBSD-7.9/waitid.2)
describes a single selected child, nonblocking terminal observation retaining its
waitable state and full signed exit value. The native source captures actual return/
errno immediately, then maps native fields without narrowing: PID/signo, unsigned32
UID and full signed32 code/status. Failed data is unobserved; no-event observes only
PID/signo, not synthetic root identity or exit zero. Positive waitpid returns carry
all unsigned32 raw bits and the actual compiled WIFEXITED/WIFSIGNALED terminal
classification, independent of the full waitid exit status. Pending/failed status
storage is unobserved and cannot repair a missing reap. The existing terminal engine
still validates witnesses, guards, cleanup and zero completion separately.

Native source checks byte/int/PID/UID/id/type/member widths and signedness before
operations, obtains its actor PID once with getpid, then supplies the fixed native
backend to the shared bridge. getpid identifies the actor only, not ownership or
caller authority. Group/session facts are passed explicitly, never fabricated by
filling them from the requested PID. Unsupported layouts/facts fail or cannot compile;
installed include closure/compiler/kernel and actual result agreement are unqualified.

Every mapping preserves immediate actual errno, including ambient errno on success,
for the engine's report; caller ambient errno is restored. Negative unsupported
returns retain diagnostic errno under the previously corrected fixture semantics.
No retry, any-child/group wait, alternate target, SIGCONT, fallback, polling or adoption
exists. The original five operations/ten guards remain the cap. Finite calls and
nonblocking flags are not a preemptive wall-clock bound. Independently qualified
reservation/authority/clock guards and whole-job failure/timeout budgets remain
prerequisites; early uncertainty aborts to independent VM teardown.

## Portable behavioral boundary

The existing entire engine suite is factored into a shared test helper and run both
directly and through the new bridge. Its C fixture gains a fixture-only function seam;
the default remains the unchanged original engine. This is not a target-header stub,
native-source emulation or replacement runtime implementation.

Synthetic raw backends independently assert the exact selector, requested PID,
combined wait options, reap target/options, negative cleanup target/SIGKILL and
separate positive/negative zero-signal probes before forwarding to the original
model. Original complete/partial/malformed fixture bytes and outcomes must remain
identical, including full negative/256 exit values, maximum raw bits, every guard
boundary, foreign/pending/error reports, cleanup loss and late guard failure whose
summary still passes the unchanged pure value checker.

Additional cases reject unsafe targets, bad owner/group/session bindings, aggregate/
zero/negative/aliased wait options, unsupported/aliased signals, missing callbacks
and null binding before any observation. A guard deliberately changes the caller's
original target/signal/table while the shared engine runs: every later raw call and
the final receipt must still refer to the initial copied binding. External context
objects and actual provenance still need native guards; this local copy does not
make concurrently mutated owner state authoritative.

Owned real host compiler/fixture processes use the existing ten-second compile and
one-second execution harness, fixed C99/O2/Wall/Wextra/Werror flags and clean environment.
Actual separate output, exit, reap and independent PID/group absence must pass.
The shared raw backends are synthetic; no actual inner child, waitid, kill or waitpid
is executed by them. The foreign-source test requires actual failed compilation,
the native-only rejection marker, no object and independently verified host cleanup;
that expected negative is not native compilation. Native hosts explicitly skip the
foreign test, retaining native qualification as separate work.

Clean signed/DCO make verify, focused/race and bounded existing command-reader fuzz
checks are recorded below after freezing the candidate. Reader fuzzing tests untrusted
syntax/provenance, not native adapters or syscall/ownership behavior. Cross-builds
establish Go build wiring only. Prior candidate receipts and failed/skipped source/
native originals stay bound to their original identities.

## Remaining native ownership gates

Implement and separately qualify registered-before-exec fixed command launch,
actual source/output/namespace/reservation/authorization/clock guards, bounded polling/
history and timeout/failure cleanup, ordinary/compile completion-stop owners and an
independent compiler bootstrap. Existing host or exec.Cmd ownership cannot qualify
these new native callers. Metadata/ABI jobs have no command child and need their own
completion evidence; they cannot borrow this command-child receipt.

Authenticated installed source/release/patch/include/tool/compiler/artifact/kernel
and actual C-Go/raw-status/metadata/resource/thread/process/FD/trace/profile agreement
precede privileged constructor use. The meaning exporter, constructor/collector/
envelope/caller/export/failure admission and fresh eight-arm sequence remain separate.
Full #55/#22/#53/#56/#57, historical EOF/25/460 SERVFAIL, security/recovery/load/soak/
browser/performance/backend/stability and explicit personal-use acceptance stay open.
No dependency, Actions, base/resolver patch, native fixture, installed service,
deployment/live-system change or runtime migration is introduced.
