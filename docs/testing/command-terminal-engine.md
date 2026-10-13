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


## Candidate-specific portable receipt

Executed clean signed source `c9617fbb26f6e0b971d74bf7539e52ecdb7f18ab`, tree `8e5750015d6fb3dafaeeb48401f74743cf646048`, resolved main base
`9b066fd7da0af9c34420aed534cf31956e860c8b`. Actual Conventional Commit title:
`feat(lab): guard command terminal cleanup sequencing`. Host `Darwin 27.0.0 arm64`; `go version go1.27.1 darwin/arm64`.
Contributor SSH signature and matching author DCO passed separately before execution.
A later signed receipt-only descendant is separately checked at its clean final head;
this receipt never rebinds native installed/kernel/owner evidence.

- Clean `make verify` passed content/configuration/license/links/pins, ShellCheck/
  Gitleaks, 305 Python behavioral/regression tests, Go fmt/vet/tests and configured
  OpenBSD/amd64 Go cross-builds, UTC `2026-10-13T00:46:57.270951+00:00` through `2026-10-13T00:48:11.112959+00:00`.
- `sh tools/go.sh test -count=1 -json -run '^TestCommandTerminalEngine' ./tools/unbound-build`
  passed 64 entries. Exact shared-engine/fixture C99/O2/Wall/Wextra/Werror
  compilation and bounded real host fixture processes retain actual exit/output/reap
  and independent PID/group absence. Inner syscall/guard/identity/ABI observations
  remain **synthetic**. No native adapter/owner or actual inner-child event is supplied.
- `sh tools/go.sh test -count=1 -race -run '^(TestCommandTerminalEngine|TestCommandOwner|TestStopRecords)' ./tools/unbound-build`
  passed, UTC `2026-10-13T00:46:57.139952+00:00` through `2026-10-13T00:47:08.549319+00:00`.
- `sh tools/go.sh test -run '^$' -fuzz '^FuzzCommandOwner$' -fuzztime=30s -parallel=2 ./tools/unbound-build`
  passed 1,451,892 executions, UTC `2026-10-13T00:46:57.703211+00:00` through
  `2026-10-13T00:47:36.891405+00:00`. Existing reader fuzz inputs <=65,536 bytes, admitted
  receipts <=4,096 bytes. This unchanged parser target does not fuzz native authority.

The initial focused working-file run passed; it is not substituted for this frozen
candidate evidence. Canonical prerequisite merge passed GitHub verification and
matching author DCO; independent local GPG verification passed with the previously
inspected official GitHub public key in an isolated ignored keyring, fingerprint
`968479A1AFF927E37D1A566BB5690EEEBB952194`. Its unknown web-of-trust warning is
retained; crypto checks and signer identity policy are distinct. No new failed native
original exists or was rewritten. Earlier source-audit/sandbox-key-import failures,
portable/native/skipped receipts and historical EOF/SERVFAIL limitations retain their
original scope and identities. No native result is promoted from this host run.

All guard boundaries, complete/damaged/pending/foreign witnesses, lossless signed
exit/unsigned raw values, callback/input failures, cleanup/reap/absence prefixes,
actual errno/ambient preservation, report reuse and final guard failure are exercised.
That last failure retains a complete value-checkable summary while the shared engine
fails; no native completion is inferred from it. Existing receipt reader and actual
owners/callers are unchanged. Complete native callback/guard/reservation/deadline/
supervisor/bootstrap/installed-input/constructor/FD/process/trace/resource/profile
qualification and eight-arm admission remain unrun/unsupplied, as do broader security/
recovery/load/soak/browser/performance/release/personal acceptance. Product staticcheck/
govulncheck is not claimed for this unwired research component. No base/resolver patch,
dependency, Actions, native fixture, service, deployment or live-system change.

Execution input SHA-256:

| Input | SHA-256 |
| --- | --- |
| `tools/native/command-terminal-engine.h` | `d564cce6b577ad7d4bdecc51c7adcb8f8618da2b64ead7e50f2a8d8e45f4838f` |
| `tools/native/command-terminal-test.c` | `4fd01b2e9073fc5418f683a31571a39e5ce73d21ee327f71c76a01ba9ceeafe6` |
| `tools/unbound-build/command_terminal_engine_test.go` | `3cdd09047866c5b44ad329f659e52e80ad46c025f40171ef281fe71723006286` |
| `tools/unbound-build/command_owner_records.go` | `7f73c14352f5d27fc625dd148b4a61e3cb83b6591c0f0b7ffe1d4663d74cbacb` |
| `tools/unbound-build/command_owner_records_test.go` | `f89f00da48a886e3fcb4849bd750d1ef443adbf4b9f7a9d17f074b13f738c64f` |
| `tools/unbound-build/stop_records.go` | `40787d1cc9ce0a4633128fbe52fd8fc85297847b585faccc5c10c5069be4d066` |
| `tools/unbound-build/startup_trace.go` | `7f484711f3040639eed4c7c53be320f988eded6f6b61a590fe66a341d7f9a910` |
| `tools/unbound-build/metadata_abi_producer_test.go` | `a5f5ca37664b73b546f4c23ae6f463c6b739f43afb2a76e7b8480c5fffc02771` |

Private original check-log SHA-256:

| Check | SHA-256 |
| --- | --- |
| `verify/signature` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `verify/dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify/repository` | `13c57414ff452c96da5c38825a2540668b52f42183da3a47e46569c55b62b031` |
| `verify/records` | `74216f607761c8e5b9e9250a624ea8e5e3cf0f202126f7ebca57adccda1d1e0e` |
| `race/tests` | `758906d3080a8d8b59c333145069daf324525119084bc6363cab2abe3086d9aa` |
| `fuzz/target` | `92cceef770542091d79eed55b24a09130423fe3a0b56fc6af636bf3fd5b7c009` |
| `canonical-merge-verify` | `50414ba710940b31d50738fabd68f67809f44b757e499aca965f23210551f43b` |
| `checks.py` wrapper | `7d8d734b3b1eefc9c263d59b63195437569a0e2f3a7fba99791769d686a45bf4` |

## Separate diagnostic correction

Final manual review found that the first fixture serializer mapped an unsupported
negative callback return (-2) to normalized errno zero. The engine itself retained
its actual errno and stopped immediately; the malformed fixture summary could not
pass the reader. Its first test expectation matched that lossy fixture mapping.
The corrected fixture preserves actual errno for every negative return, including
unsupported diagnostics; the Go expectation now independently requires -2/10.
The engine, owners, existing receipt reader and native scope are unchanged.

The first executed/final receipts and ignored original logs remain historical at
their exact source identities above. They do not qualify the corrected input bytes.
This was a manual diagnostic finding, not a failed original native run or an observed
test failure. Fresh signed source-bound focused/race/fuzz/make verify and final-head
checks are required below before this corrected component is reviewed. No old result
is relabelled or original rewritten.


## Corrected candidate-specific portable receipt

Executed clean signed source `eadf1e5363d987948dfc810710b19b4597920505`, tree `5b23f55145806bd726e54881975bb2fa38d23dfe`, resolved main base
`9b066fd7da0af9c34420aed534cf31956e860c8b`. Actual Conventional Commit title:
`feat(lab): guard command terminal cleanup sequencing`. Host `Darwin 27.0.0 arm64`; `go version go1.27.1 darwin/arm64`.
Contributor SSH signature and matching author DCO passed separately before execution.
A later signed receipt-only descendant is separately checked at its clean final head;
this receipt never rebinds native installed/kernel/owner evidence.

- Clean `make verify` passed content/configuration/license/links/pins, ShellCheck/
  Gitleaks, 305 Python behavioral/regression tests, Go fmt/vet/tests and configured
  OpenBSD/amd64 Go cross-builds, UTC `2026-10-13T00:53:50.925052+00:00` through `2026-10-13T00:54:47.617124+00:00`.
- `sh tools/go.sh test -count=1 -json -run '^TestCommandTerminalEngine' ./tools/unbound-build`
  passed 64 entries. Exact shared-engine/fixture C99/O2/Wall/Wextra/Werror
  compilation and bounded real host fixture processes retain actual exit/output/reap
  and independent PID/group absence. Inner syscall/guard/identity/ABI observations
  remain **synthetic**. No native adapter/owner or actual inner-child event is supplied.
- `sh tools/go.sh test -count=1 -race -run '^(TestCommandTerminalEngine|TestCommandOwner|TestStopRecords)' ./tools/unbound-build`
  passed, UTC `2026-10-13T00:53:50.463629+00:00` through `2026-10-13T00:53:53.961999+00:00`.
- `sh tools/go.sh test -run '^$' -fuzz '^FuzzCommandOwner$' -fuzztime=30s -parallel=2 ./tools/unbound-build`
  passed 1,484,535 executions, UTC `2026-10-13T00:53:51.321637+00:00` through
  `2026-10-13T00:54:23.374009+00:00`. Existing reader fuzz inputs <=65,536 bytes, admitted
  receipts <=4,096 bytes. This unchanged parser target does not fuzz native authority.

The initial focused working-file run passed; it is not substituted for this frozen
candidate evidence. Canonical prerequisite merge passed GitHub verification and
matching author DCO; independent local GPG verification passed with the previously
inspected official GitHub public key in an isolated ignored keyring, fingerprint
`968479A1AFF927E37D1A566BB5690EEEBB952194`. Its unknown web-of-trust warning is
retained; crypto checks and signer identity policy are distinct. No new failed native
original exists or was rewritten. Earlier source-audit/sandbox-key-import failures,
portable/native/skipped receipts and historical EOF/SERVFAIL limitations retain their
original scope and identities. No native result is promoted from this host run.

All guard boundaries, complete/damaged/pending/foreign witnesses, lossless signed
exit/unsigned raw values, callback/input failures, cleanup/reap/absence prefixes,
actual errno/ambient preservation, report reuse and final guard failure are exercised.
That last failure retains a complete value-checkable summary while the shared engine
fails; no native completion is inferred from it. Existing receipt reader and actual
owners/callers are unchanged. Complete native callback/guard/reservation/deadline/
supervisor/bootstrap/installed-input/constructor/FD/process/trace/resource/profile
qualification and eight-arm admission remain unrun/unsupplied, as do broader security/
recovery/load/soak/browser/performance/release/personal acceptance. Product staticcheck/
govulncheck is not claimed for this unwired research component. No base/resolver patch,
dependency, Actions, native fixture, service, deployment or live-system change.

Execution input SHA-256:

| Input | SHA-256 |
| --- | --- |
| `tools/native/command-terminal-engine.h` | `d564cce6b577ad7d4bdecc51c7adcb8f8618da2b64ead7e50f2a8d8e45f4838f` |
| `tools/native/command-terminal-test.c` | `161ea1cc09e86f9faf36208847a540089964d3b060f518a8320f0315c9d12e7d` |
| `tools/unbound-build/command_terminal_engine_test.go` | `e483179dc76e723501c05c3a2046b8b12dce4c9130e6f52fa35e0fba2c6fb534` |
| `tools/unbound-build/command_owner_records.go` | `7f73c14352f5d27fc625dd148b4a61e3cb83b6591c0f0b7ffe1d4663d74cbacb` |
| `tools/unbound-build/command_owner_records_test.go` | `f89f00da48a886e3fcb4849bd750d1ef443adbf4b9f7a9d17f074b13f738c64f` |
| `tools/unbound-build/stop_records.go` | `40787d1cc9ce0a4633128fbe52fd8fc85297847b585faccc5c10c5069be4d066` |
| `tools/unbound-build/startup_trace.go` | `7f484711f3040639eed4c7c53be320f988eded6f6b61a590fe66a341d7f9a910` |
| `tools/unbound-build/metadata_abi_producer_test.go` | `a5f5ca37664b73b546f4c23ae6f463c6b739f43afb2a76e7b8480c5fffc02771` |

Private original check-log SHA-256:

| Check | SHA-256 |
| --- | --- |
| `verify/signature` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `verify/dco` | `e70439a19d6945a0e222a268622e0b65806bcff7f706e7fe797dc3724ec76695` |
| `verify/repository` | `3a1e23900a0b5d664d448023c88361d992a392ed9d81b04583448324d349fd1c` |
| `verify/records` | `4cf1b33ac82ed0200d0ef836a9c036526e9c46c3d6851ccd51d898f53bb91e50` |
| `race/tests` | `2d19824b732bbec9a2003d02d578c8ef969dd011fd69fce82080c73ab684c081` |
| `fuzz/target` | `046e6abee6dc763c8a970e4cda60d087e428afbeaf5cce6c17e44f501426ab73` |
| `canonical-merge-verify` | `50414ba710940b31d50738fabd68f67809f44b757e499aca965f23210551f43b` |
| `checks.py` wrapper | `7d8d734b3b1eefc9c263d59b63195437569a0e2f3a7fba99791769d686a45bf4` |
