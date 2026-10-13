# Command terminal cleanup engine prerequisite

Scope: [#155](https://github.com/gonz0w/nomvium/issues/155), under
[#55](https://github.com/gonz0w/nomvium/issues/55), broader #22. Requirements:
LIMIT-02/LIMIT-04–LIMIT-05 / CONTROL-03 / PROBE-08 / M1-01 / M1-09, following
[constructor/ownership design](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md),
[command receipt](command-ownership-records.md) and authorized isolated M1 research.
The [wait/signal facts](wait-abi-producer.md) remain native-uncompiled;
merged [profile meaning review](../research/native-stopped-profile-meanings.md),
PR #154 canonical `9b066fd7da0af9c34420aed534cf31956e860c8b`, adopts no installed mask.

The [private shared C engine](../../tools/native/command-terminal-engine.h)
implements one terminal observation/cleanup step with bound trusted callbacks.
The [C fixture](../../tools/native/command-terminal-test.c) supplies **synthetic**
syscall/guard/identity/ABI facts. The [Go tests](../../tools/unbound-build/command_terminal_engine_test.go)
execute that shared engine through independently owned real host compiler/fixture
processes and compare complete fixture outputs with the existing pure receipt reader.
No native syscall adapter, real inner child, owner/bootstrap, native deadline or
constructor is implemented or qualified by these tests.

## Fixed internal contract

Issue #155 fixed this scope before coding. No new native record grammar is added.
The fixture alone serializes the existing 19-field NV_STOP_OWNER version 1 contract;
existing parser/classifier/owners/callers remain unchanged. Its serializer is not a
native producer or an authority mechanism. Unsupported callback returns can produce
malformed diagnostic originals; they are retained exactly and never repaired.

Expected facts are positive signed32 PID, unsigned32 UID, three distinct positive
CLD_EXITED/KILLED/DUMPED codes, SIGCHLD in 1..255, positive ESRCH and supported raw
exit-zero bits zero. Missing/null/unsupported facts or any missing callback fail
before an operation. These admitted shapes do not authenticate installed constants.
UID zero is permitted for a compiler/helper command; it is not the capability child's
nonroot _unbound profile. Host test identity/constants are deliberately synthetic.

The callbacks receive only their bound trusted context; no operation accepts a caller
PID, signal or executable. A separately qualified future owner must bind the same
reserved direct child, private session/group and held outputs to that context. The
expected numeric PID is used for comparison, never target selection. Supplying a
context or expected vector does not establish authorization, lineage or reservation.
Trusted callback code is not a sandbox and can perform work outside this contract;
its eventual native implementation and admission require separate review/qualification.

The step permits at most five operation callbacks, each once and in this order:

1. One non-reaping terminal observation, corresponding to the future fixed
   waitid(P_PID, owned PID, WEXITED|WNOHANG|WNOWAIT) adapter. Require success,
   exact PID/SIGCHLD/UID and a terminal exited/killed/dumped code. Full signed32
   exit status remains unchanged, including negative values or 256. A terminal
   signal status must be 1..255. Failed/foreign/contradictory observations halt
   immediately, without another callback. A no-event PID/signo zero observation
   may pass its post-observation guard but never authorizes cleanup; stale other
   info fields are unobserved, not supplied root identity or zero exit.
2. One kill of the still-reserved owned group, corresponding to fixed SIGKILL.
   Any nonzero result, including ESRCH, halts; absence cannot substitute for
   successful owned cleanup. No retry or fallback PID is selected.
3. One nonblocking reap, returning exactly the owned PID and a terminal decoding
   from the actual compiled macros, separately retained from raw unsigned32 bits.
   Pending, ECHILD/EINTR, foreign PID or nonterminal/unsupported decoding halts
   without later callbacks. Raw status is observed only on a positive returned PID;
   pending/error storage is never exported as status.
4. One independent nonmutating PID-absence probe, requiring -1 with expected ESRCH.
5. One independent nonmutating group-absence probe, requiring -1 with expected ESRCH.

The required guard runs before each attempt and after each semantically safe result,
at most ten calls. Retain each stage/before-after/result/immediate errno in a fixed
array. Failed or contradictory operations halt before a subsequent guard or operation.
The future guard must check namespace, authority, deadline and reservation until reap;
after successful terminal reap it checks the held scope/deadline, not a fictitious
continuing PID reservation. Zero-signal probes afterward are read-only absence checks;
an existing/reused PID/group fails them and cannot authorize a mutation.

This engine supplies no clock, poll loop, preemptive operation deadline, reservation
creation/revalidation, output inode authentication, syscall or native ownership proof.
Finite callback counts are not a wall-clock bound. Native callback/guard ownership
and whole-job time/operation budgets stay in the constructor packet. A guard cannot
be replaced by a receipt banner. Missing authority or a late guard fails; preserve
uncertain cleanup and abort to independent VM teardown when ownership is unproven.

The report is initialized on every call and retains every attempted operation's
result and immediately captured **actual errno**, including ambient errno on success.
The complete incoming errno is restored on return. Fixture receipt serialization
normalizes successful errno to zero under the existing grammar; that is not a native
zero-ambient-errno claim. Info/raw presence flags distinguish failed/pending storage
from observations. No unattempted tuple, zero group count or successful cleanup is
fabricated. Reusing output after a failed call cannot retain old successful tuples.

Success requires all guards and cleanup checks, CLD_EXITED/full status zero and raw
exit-zero bits. Nonzero/full-negative/signal terminal witnesses permit ordered cleanup
but still return command failure, even when the low exit byte would be zero. A terminal
reap or summary alone is insufficient. This step intentionally implements no
execution-timeout cleanup route; that route needs separately reviewed records/history
and must not borrow a terminal witness. It never adopts a child or signals after
an ECHILD/foreign/pending/guard failure.

## Behavioral evidence boundary

The C fixture asserts an independent expected operation/guard event string, prefix
attempts, fault, return, all guard/operation errno values, ambient errno preservation
and surrounding storage canaries. Complete output is compared byte-for-byte in Go,
then independently parsed/checked against explicitly synthetic expected facts.

Cases cover every guard boundary; pending and failed observations; foreign PID,
wrong signo/UID, contradictory info, stop/continue/unknown codes and invalid signals;
full minimum/maximum signed status, exit 17/256, signal/core and maximum raw bits;
failed group kill; pending/error/foreign/nonterminal reaps; existing/EPERM PID/group
probes; all missing callbacks/null inputs and unsupported expected facts; maximum
PID/UID; and output reuse after success then failure. There is no global mutable
engine state, retry, dynamic allocation or inner fixture child.

In the final post-group guard failure case, the engine fails while the complete
serialized receipt still passes the existing pure value checker. That checker is
unchanged and correctly cannot attest to reservation, chronology or guard success.
Future caller integration must require the independently qualified owner's successful
guarded operation/history and original statuses as well as value checks; it cannot
flatten that failed engine result into a successful helper job.

The host harness compiles C99/O2/Wall/Wextra/Werror with a fixed clean environment
and a ten-second compile budget, then runs each fixture with a one-second budget.
It retains actual separate output/exit/reap/group cleanup and independently probes
both host PID/group absence. The fixture emits at most one fixed bounded receipt;
Go enforces the existing 4,096-byte receipt cap. Those real host processes are the
compiler and fixture **only**; their cleanup cannot qualify synthetic inner callbacks,
installed OpenBSD waitid/kill/reap/absence, helper reservation or native time guards.

Clean signed candidate make verify, focused/race and 30-second/two-worker existing
FuzzCommandOwner checks are recorded below after freezing the source. The existing
reader fuzz target tests untrusted receipt syntax/provenance only; it does not fuzz
native ownership or make these synthetic callbacks real. Prior receipts and failed/
skipped history stay bound to their original candidates.

## Remaining work

Implement/qualify the fixed native syscall adapters and original bounded guard/poll/
command launcher/history, timeout/failure cleanup, metadata/ABI no-inner-child route,
ordinary/compile completion-stop owners and independent compiler bootstrap. Retain
actual command/control/status/output/clock/history facts and uncertain outcomes;
old exec.Cmd or portable compiler receipts cannot qualify different native owners.

Authenticated installed source/release/patch/includes/tools/compiler/artifacts/kernel
and actual ABI/C-Go/raw-status/metadata/resource/thread/process/FD/trace/profile
agreement precede privileged constructor integration. Then collector/envelope/caller/
export/failure admission and a fresh eight-arm native sequence remain separate.
Full #55/#22/#53/#56/#57, historical EOF/25/460 SERVFAIL, native/browser/performance/
security/recovery/load/soak/backend/stability and explicit personal-use acceptance
remain open. No base/resolver patch, dependency, Actions, service, native fixture,
live-system change or runtime migration is introduced.
