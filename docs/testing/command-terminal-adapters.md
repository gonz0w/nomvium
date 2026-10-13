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


## Candidate-specific portable receipt

Executed clean signed source `cddb714f0c96f6fde548bc23b0db13d718e18aa6`, tree `0a70f3ef4a80108cd9a27319074fa3d8d80a3120`, resolved main base
`1cd294f387b86f3a751a4b1365e2d34662144185`. Actual Conventional Commit title:
`feat(lab): bind fixed command terminal syscall adapters`. Host `Darwin 27.0.0 arm64`; `go version go1.27.1 darwin/arm64`.
Contributor SSH signature and matching author DCO passed independently before execution.
A later signed receipt-only descendant is checked separately at its clean final head.
This receipt binds portable source/checks, not installed/native ownership or ABI.

- Clean `make verify` passed content/configuration/license/links/pins, ShellCheck/
  Gitleaks, 305 Python behavioral/regression tests, Go fmt/vet/tests and configured
  OpenBSD/amd64 Go cross-builds, UTC `2026-10-13T01:25:11.478273+00:00` through `2026-10-13T01:26:40.554678+00:00`.
- `sh tools/go.sh test -count=1 -json -run '^TestCommandTerminalAdapter' ./tools/unbound-build`
  passed 91 entries. The entire original sequencing suite executes
  through the shared bridge with exact raw-vector assertions and original-byte
  comparisons; additional binding/target/constant/mutation cases and expected
  foreign-source rejection pass. Actual bounded host C99/O2/Wall/Wextra/Werror
  compiler/fixture output/exits/reap and independent PID/group absence are retained.
  Raw syscall/guard/identity/ABI data remains **synthetic**, with no actual inner child.
- `sh tools/go.sh test -count=1 -race -run '^(TestCommandTerminalAdapter|TestCommandTerminalEngine|TestCommandOwner|TestStopRecords)' ./tools/unbound-build`
  passed, UTC `2026-10-13T01:25:09.296294+00:00` through `2026-10-13T01:25:25.000510+00:00`.
- `sh tools/go.sh test -run '^$' -fuzz '^FuzzCommandOwner$' -fuzztime=30s -parallel=2 ./tools/unbound-build`
  passed 1,329,735 executions, UTC `2026-10-13T01:25:12.505087+00:00` through
  `2026-10-13T01:25:53.636635+00:00`. Existing parser input fixture <=65,536 bytes; admitted
  receipts <=4,096 bytes. This unchanged reader target supplies no syscall/owner fuzz proof.

The initial working-file focused check passed and is not substituted for this frozen
candidate evidence. The actual foreign compilation failure/no object is an expected
negative; native source has not been compiled or executed on OpenBSD. No fake target
defines or foreign native headers supplied a positive native compilation. Canonical
prerequisite passed GitHub signature verification/matching author DCO and separate
local GPG verification with the previously inspected official GitHub public key in
an isolated ignored keyring, fingerprint `968479A1AFF927E37D1A566BB5690EEEBB952194`.
The unknown web-of-trust warning remains; crypto and signer identity policy are distinct.

Prior first/corrected terminal-engine diagnostics and their original receipts remain
unchanged in Git. No new unexpected test/native failure occurred or original was
rewritten. Historical failed/skipped source/native/EOF/SERVFAIL findings retain their
scope. Existing engine semantics/receipt reader/owners/callers are unchanged; only the
fixture execution seam and shared suite factorization exercise this new mapping.
No actual private reservation/group/session, authorization/clock/deadline guard,
launcher/poller/history/timeout cleanup, completion-stop owner or bootstrap is qualified.
Native installed source/include/compiler/artifact/kernel/actual C-Go/status/metadata/
resource/process/FD/thread/trace/profile, constructor and eight-arm qualification remain
unrun/unsupplied. Full #55/#22, security/recovery/load/soak/browser/performance/backend/
stability/personal acceptance remain open. Product staticcheck/govulncheck is not claimed
for this unwired research source. No dependency/Actions/base or resolver patch/native
fixture/service/deployment/live-system change or runtime migration is introduced.

Bound execution/review input SHA-256 (native C source only for foreign rejection;
no successful native compilation or execution):

| Input | SHA-256 |
| --- | --- |
| `tools/native/command-terminal-adapters.h` | `68d83ffd4f39bde90516a544eac52070f2035e62f4f6b2e6933a035df99bb751` |
| `tools/native/command-terminal-native.c` | `ac6f114259cc27be8382d535281a4b0e8b8af3ef44f91bf59ebd38caa7196b26` |
| `tools/native/command-terminal-adapter-test.c` | `6c1927c8637189e7180925ed136b714e0ff82a04396ae78f76dbcec04bea032a` |
| `tools/native/command-terminal-engine.h` | `d564cce6b577ad7d4bdecc51c7adcb8f8618da2b64ead7e50f2a8d8e45f4838f` |
| `tools/native/command-terminal-test.c` | `2cc47dae0190e8cfdc1f835ffc9d33674d5b22db5da1ea6614f2f286b79138d9` |
| `tools/unbound-build/command_terminal_adapters_test.go` | `bc13e7ba8ff9255111fe11d5aee7182c5cfb716c9924e12304efae12bf056474` |
| `tools/unbound-build/command_terminal_engine_test.go` | `2cd9b868ec4a5f73a2c49205216719c7f1b674db74668799eca423d2aee7ed0c` |
| `tools/unbound-build/command_owner_records.go` | `7f73c14352f5d27fc625dd148b4a61e3cb83b6591c0f0b7ffe1d4663d74cbacb` |
| `tools/unbound-build/command_owner_records_test.go` | `f89f00da48a886e3fcb4849bd750d1ef443adbf4b9f7a9d17f074b13f738c64f` |
| `tools/unbound-build/startup_trace.go` | `7f484711f3040639eed4c7c53be320f988eded6f6b61a590fe66a341d7f9a910` |
| `tools/unbound-build/metadata_abi_producer_test.go` | `a5f5ca37664b73b546f4c23ae6f463c6b739f43afb2a76e7b8480c5fffc02771` |

Private original check-log SHA-256:

| Check | SHA-256 |
| --- | --- |
| `verify/signature` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `verify/dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify/repository` | `c14b31499f925bfdb22dd85a15adf0a7bb849748dab1a9e7ffaad1330e9d1acf` |
| `verify/records` | `3386bde447fa184608248dfa315bb52776d9999b93e919bc5821aa1bb6e12dbb` |
| `race/tests` | `fe3cc0d10bd64a862ad0ca3774a4c53e023b59bb070bf8ab43e2e84f2a6ef9e9` |
| `fuzz/target` | `ae7f1ea89b95d3baec486628506499254a6b02ca8394cc72162c76b940adf460` |
| `canonical-merge-verify` | `98c4f02784fbeb0d1447ddb58c9f2e229c6a682a154ff0c69ae1480d1269ec74` |
| `checks.py` wrapper | `c772593c5152680c36a4c4583419e6963220764f0243b63fd12da59eefd5f666` |
