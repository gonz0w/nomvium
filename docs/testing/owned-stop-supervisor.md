# Owned stopped-child lifecycle prerequisite

Scope: [#131](https://github.com/gonz0w/nomvium/issues/131), under
[#55](https://github.com/gonz0w/nomvium/issues/55). Requirements LIMIT-02,
LIMIT-04–LIMIT-05 / CONTROL-03 / PROBE-08 / M1-09 follow the reviewed
[resource-profile Test Design](../milestones/M1/NATIVE-RESOURCE-PROFILE-TDD.md).
This component implements an internal portable prerequisite. No native CLI,
tracing adapter, resource observer patch or resolver execution is added.

## Launch and ownership contract

[The primitive](../../tools/unbound-build/stopped_child.go) uses `os.StartProcess`
with one private session and direct held stdin/stdout/stderr files. It accepts
only internal typed absolute executable/directory/argument vectors and a required
trusted bounded guard. The environment is fixed PATH/LC_ALL; there is no shell,
operator-supplied PID, signal, host or public command interface. Existing native
startup/build supervisors and callers are unchanged.

A future fixed native constructor must authenticate the owned namespace, complete
executable/configuration/source/tool identities, descriptor route, caller authority
and reduced process/thread profile. This primitive does not provide those native
checks or permit an HTTP/template caller. Guards are trusted internal code; they
are not a substitute for native receipts. No guard/authorization/cleanup callback
may wait for or reap this child. Helpers own separate direct-child waits.

A start failure creates no owned object. After a successful spawn, a late guard
failure returns both the owned object and the original error. The caller always
calls cleanup on a nonnil object, including a failed constructor; ignoring that
object would abandon a live child. Direct held files remain the caller's property.
There are no exec.Cmd output-copy goroutines or exec.Cmd.Wait for this child.

## Stop, authorize and resume

One serialized owner polls only the positive owned PID with
`Wait4(WNOHANG | WUNTRACED)` within ten seconds of launch and the caller's context.
No WCONTINUED or any-child/group wait is requested. EINTR retries remain inside
the deadline/guard loop. A real SIGSTOP report records its original raw status;
wrong status/signal, early exit, cancellation, timeout and drift stay failures.
A stop is not a terminal reap or proof of reduced native identity.

Real Darwin tests exposed a distinction in the pinned Go BSD syscall helpers:
raw SIGSTOP status `0x117f` (4479) was classified as Continued by `Stopped()`.
The primitive reads the narrow stop encoding from its fixed wait options instead
of borrowing that helper. It retains the entire raw status, rejects unknown high
bits and requires the actual SIGSTOP byte. The
[OpenBSD wait header](https://github.com/openbsd/src/blob/master/sys/sys/wait.h)
and [wait manual](https://man.openbsd.org/wait4.2) describe stop status/options.
They are reference sources; the installed native header and real OpenBSD outcomes
must be independently qualified. No Go toolchain or OpenBSD patch is adopted.

Resume is permitted once, only after a real accepted stop and a required successful
authorization callback. That callback must observe the currently stopped owned
reduced PID/TID, executable and held FD route, attach the file-scoped collector and
verify its postconditions before authorizing SIGCONT. Parent guards and deadlines
are checked again after it returns. A denied, nil, late, reordered or duplicate
callback cannot resume the child. A successful signal return means SIGCONT was
sent; it does not prove continuation, a successful write or a resource snapshot.

Operations reject concurrent or reentrant calls rather than queueing another wait
owner. The rejected call returns its own explicit error; the outer caller must
retain it. Serial failures are sticky and cannot be repaired by later success.
No public constructor adopts an existing PID and no process is handed to a second
waiter. External reaping violates this ownership contract: observed ECHILD marks
ownership lost, forbidding subsequent signals and callbacks.

## Cleanup and honest terminal evidence

Cleanup attempts the bounded trusted guard and optional terminal/collection
callbacks while the leader remains reserved. The optional terminal witness must
independently observe a zombie without consuming its wait status; a successful
callback or a log line alone is not a terminal witness. Collection clearing uses
the caller's own held-file ownership guards, never a global tracing clear.

Signal the owned session group with fixed SIGKILL before the terminal Wait4, then
poll the same child for at most five seconds. Preserve actual zero/nonzero exit or
signal identity and raw terminal status. Release the os.Process handle only;
Release is not another wait. Independently observe PID/group ESRCH for up to two
seconds. Startup cancellation does not cancel these cleanup bounds.

Darwin can return EPERM for a zombie-only group signal. Preserve that errno and
admit cleanup only if an independent terminal witness preceded the signal, the
actual terminal status was reaped and PID/group absence was independently proven.
Every other permission failure or uncertain reap/absence remains failed. This
host observation does not specify native OpenBSD signal behavior.

A terminal Wait4 during stop polling can reap an early-exiting leader. Record its
actual status and original failure; skip collection callbacks and all signals
after that reap. Only observe absence. Unexpected surviving descendants cannot
be cleaned safely by signaling a released/reusable PID, so the result remains
unqualified and future native callers require the independent outer VM teardown.
No early exit, including zero, is promoted to a stop/control pass. Future native
capability work must review the installed wait interfaces and this limitation.

Cleanup attempts are bounded and final: repeat calls return the identical receipt
and retained errors without callbacks or signals. Rejected wait/resume calls after
final cleanup do not modify that receipt. Reap timeout/ownership loss leaves honest
unproven cleanup for the outer supervisor; retrying a released PID is forbidden.
Trusted callbacks must have their own bounded operations. They run synchronously;
a callback cannot be forcibly cancelled by a Go context. The startup deadline is
rechecked afterward; native metadata/trace helpers need their separate deadlines.

## Behavioral evidence and remaining work

[Regression tests](../../tools/unbound-build/stopped_child_test.go) re-exec the
trusted Go test executable as real disposable host children with actual self-stop,
signal, exit and process-state observations. They independently verify no output
before authorization, actual resumed output, preserved terminal status and absent
PID/groups. They cover denied/late/cancelled/nil authorization, reordered/duplicate
wait or resume, context/guard failures, held-inode replacement, external resumption,
external wait ownership loss, callback failure, reentrant/concurrent calls and
immutable repeated cleanup. Host Go children have Go runtime threads; these are
not the native one-thread reduced C/resolver profile.

The first dirty working test rejected actual raw status 4479 because of the pinned
BSD helper distinction. A second working test retained EPERM on a self-killed
zombie; the implementation then required an explicit independent terminal witness
for its narrow cleanup exception. Both working failures are retained as development
findings, not native attempts, and no original native artifact was rewritten.
Candidate-specific clean checks/signature/author-DCO and relevant race evidence are
recorded below; the review PR records its final documentation descendant separately.
No untrusted parser or record schema is introduced; new parser fuzz is inapplicable
to this component. Existing repository parser tests remain required by make verify.

The [native capability Test Design](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md)
scopes [#133](https://github.com/gonz0w/nomvium/issues/133) after merged PR #132.
That packet supplies no implementation or native result. Synthetic native
stop/attach/read capability, actual installed header/signal/wait semantics, fixed native constructor, collector/caller/export/admission, observer
source manifests and resolver resource-profile qualification remain separate
reviewed outcomes. The current primitive is unwired and cannot qualify LIMIT-01
or the complete resource profile. Existing #127 failures and the clean repeat remain
unchanged. Full CONTROL-03/#55, packet/capability #56/#57, budgets #53, historical
EOF/25/460 SERVFAIL, production confinement, backend adoption, pressure/load/soak,
M1 #22 and explicit personal-use acceptance stay open. No runtime dependency,
resolver patch, Actions workflow, installed service or live network change.

## Clean portable candidate receipt

- Implementation source: `d56e2f335440feb847eb3114811e24d12d3485b8`.
- Implementation tree: `a503f0042cbdcd830f0bf2d652f35921137653be`.
- Resolved main base: `64f586d7b25b4c5d840e10b1fa43e6d8474f3bd1` (merged design PR #130).
- Actual PR title: `feat(lab): add single-owner stopped-child supervisor`.
- Host: `Darwin 27.0.0 arm64`; `go version go1.27.1 darwin/arm64`.
- Native OpenBSD execution: **not run**. OpenBSD/amd64 cross-builds only.

On this clean signed implementation candidate, `make verify` passed repository
content/license/link checks, ShellCheck, 305 Python behavioral/regression tests,
Gitleaks, Go vet/tests and the configured OpenBSD/amd64 cross-builds. Contributor
SSH signature and matching author DCO were verified separately. Focused
`sh tools/go.sh test -count=1 -json -run '^TestStoppedChild' ./tools/unbound-build`
passed 28 test/subtest entries, including the fixture helper, from
`2026-10-12T11:42:32.319543-06:00` to `2026-10-12T11:42:33.305195-06:00`.
Relevant existing startup and stopped-child tests also passed with
`sh tools/go.sh test -count=1 -race -run '^(TestStoppedChild|TestStartup)' ./tools/unbound-build`
from `2026-10-12T17:41:49.965017+00:00` to `2026-10-12T17:42:02.620777+00:00`.

The initial ignored receipt assembler incorrectly expected at least 30 entries
and rejected the count after all four commands passed. Corrected assembly checks
the actual 28 passing entries and the package pass, with no failed events. Original
logs remain unchanged; this was a receipt-script failure, not a test pass inferred
from a failed test command. Private retained log SHA-256 values:

| Log | SHA-256 |
| --- | --- |
| `preflight-signature.log` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `preflight-dco.log` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `preflight-verify.log` | `c28a65a84fa0742c9e047ed2153dc5a43c9850ab581642ea7d42164818b5b256` |
| `preflight-lifecycle.log` | `eaf593a4ab84f61bd6d973128d390082b6c4567a22b72013cfe09e179671b9da` |
| `race.log` | `ebf7470a5a3d22902fa23e0c2913221d0c61e31107cbf837fe5917d59227f6fa` |

These are portable development evidence, not native admission or resource-profile
measurements. Real fixture cleanup/absence and rejection behavior are asserted by
the focused tests. A subsequent documentation-only receipt commit changes no tool,
test, dependency or execution input; final clean-head verification and identities
are recorded in the PR. No staticcheck/govulncheck product gate is claimed for this
unwired internal research primitive; product/native qualification remains separate.
