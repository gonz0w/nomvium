# Command-child ownership receipt prerequisite

Scope: [#145](https://github.com/gonz0w/nomvium/issues/145), under
[#55](https://github.com/gonz0w/nomvium/issues/55). LIMIT-02/LIMIT-04–LIMIT-05 /
CONTROL-03 / PROBE-08 / M1-01 / M1-09 follow the reviewed
[constructor packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md),
[capability Test Design](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md) and authorized
isolated M1 research. Metadata source PR #144 merged as
`20285a22f19a4e1aa468b86eb282b6c29325202a`; its native source remains uncompiled
and unexecuted.

The [pure internal Go reader](../../tools/unbound-build/command_owner_records.go)
and [regressions/fuzz](../../tools/unbound-build/command_owner_records_test.go)
preserve reported observations and separately check completed-command values.
There is no native owner, wait/signal/probe call, producer, ABI collector, bootstrap,
constructor, runtime caller or CLI. A receipt cannot establish a reserved child,
sole waiter, chronology, deadline, actual syscall, authenticated output route,
native ABI or independent absence. It grants no signal, reap or adoption authority.

## Exact private grammar

Issue #145 fixed this grammar before coding. One ASCII TSV line with final LF,
exactly 19 fields in this order, including LF at most 4,096 bytes:

```text
NV_STOP_OWNER<TAB>1<TAB>REQUESTED_PID<TAB>WAITID_RETURN<TAB>WAITID_ERRNO<TAB>INFO_PID<TAB>INFO_SIGNO<TAB>INFO_UID<TAB>INFO_CODE<TAB>INFO_STATUS<TAB>KILL_RETURN<TAB>KILL_ERRNO<TAB>WAITPID_RETURN<TAB>WAITPID_ERRNO<TAB>RAW_WAIT_STATUS<TAB>PID_PROBE_RETURN<TAB>PID_PROBE_ERRNO<TAB>GROUP_PROBE_RETURN<TAB>GROUP_PROBE_ERRNO<LF>
```

TAB/LF tokens denote single bytes. Reject empty, partial, duplicate/blank/extra
records, unknown tag/version, missing/extra fields, CR/NUL/other control/non-ASCII
bytes and oversize input before parsing. No pointers, padding, comments, source
hash banners or public management protocol. All decimals are canonical with no
leading zero except `0`, whitespace, plus sign, hex, exponent or fractional syntax.
INFO_CODE/INFO_STATUS additionally accept signed32 negative decimals, including
`-2147483648`; reject negative zero and padded negatives. The full signed status
must survive: a full exit value of 256 is not repaired to waitpid's zero exit byte.
Other negative tokens are only syscall return `-1`; absence is literal `-`.

REQUESTED_PID matches an independently supplied positive signed32 owned identity.
This is a request binding, never proof of ownership. WAITID is mandatory:

- Return `-1` requires positive signed32 errno and all five info fields absent.
  The info pointer is nil; no fabricated root UID, exit status or PID exists.
- Return `0` requires errno `0`. INFO_PID `0` requires INFO_SIGNO `0` and absent
  UID/code/status. The parsed info has a nil Values pointer, not observed zeros.
- Return `0` with positive signed32 INFO_PID requires positive signed32 signo,
  unsigned32 UID and signed32 code/status. Wrong PID, unexpected code, stopped,
  continued, nonzero exit, negative full exit and signal reports remain diagnostic.

The [OpenBSD 7.9 waitid manual](https://man.openbsd.org/OpenBSD-7.9/waitid.2)
describes P_PID, WEXITED/WNOHANG/WNOWAIT, complete signed exit status and no-event
zero signo/PID. Those semantics inform this contract; the manual authenticates
no installed include closure or actual call. Only the documented no-event
identity fields are observed; remaining values stay explicitly absent.

KILL, WAITPID, PID_PROBE and GROUP_PROBE each have optional complete tuples in
that order. Unattempted tuples contain only `-`. Attempted tuples form a prefix;
a later attempt after an unattempted operation fails syntax. An error followed by
later attempts may parse as an original diagnostic, but cannot pass completion.
Such a report must never authorize those attempts or repair lost reservation.

KILL and both probes allow only `0`/errno `0` or `-1`/positive signed32 errno.
WAITPID permits `-1`/positive errno/absent status, `0`/errno `0`/absent status,
or positive signed32 observed PID/errno `0`/unsigned32 complete raw status.
Preserve foreign PID and all raw bits diagnostically. Do not flatten pending,
ECHILD, EINTR, EPERM, ESRCH cleanup failure or a missing probe into success.
Successful errno normalization makes no claim about ambient native errno.
Future producers must capture actual failure errno immediately.

## Independent facts and separate value agreement

`commandOwnerABI` contains trusted PIDBits=32, WaitStatusBits=32, positive signed32
CLDExited/SIGCHLD/ESRCH and supported ExitZeroStatus=0. Tests use explicitly
synthetic constants, including CLDExited=1, SIGCHLD=20 and ESRCH=3. No constants
come from the receipt or host syscall package. Installed widths, constants,
signedness, siginfo offsets, wait options and kernel/libc agreement need the
separate authenticated compiled ABI gate. Unsupported/missing facts fail.
The [wait manual](https://man.openbsd.org/OpenBSD-7.9/wait.2) describes the separate
PID return and raw wait status; reading it establishes no native observation.

`parseCommandOwner` retains the original bytes and private initial PID/ABI binding.
Invalid syntax returns an error and a zero result; callers must retain malformed
or partial original input separately. Strings and nested pointers do not alias
input, another parse or global mutable state. No I/O, clock, environment or command
is consulted. Prefix position records the claimed operation order only.

`checkCommandOwner` reparses the private original, compares every decoded optional
tuple and public Record, and rejects unparsed values or coordinated record/value/
ABI substitution. Changing supplied ABI after parsing fails. Separate expected
command UID may be root for these research helpers; it is never filled from a
receipt or confused with the reduced capability child's _unbound profile.
Completed-command value agreement requires all observations:

- Waitid return/errno `0`/`0`, exact requested PID, expected SIGCHLD/UID/CLD_EXITED
  and full signed status zero.
- Reported group kill return/errno `0`/`0`, then sole waitpid return equal to the
  owned PID, errno zero and raw supported exit-zero status.
- Separate PID and group probes each return `-1` with the independently supplied
  ESRCH. A missing group probe, EPERM or existing PID/group cannot prove absence.

The future fixed C owner must independently authenticate the child/group/session,
source/tool/vector, held output inodes and reservation; qualify actual non-reaping
waitid and kill-before-sole-reap chronology; retain bounded poll/deadline/failure
histories; and independently execute both absence checks. This summary cannot
replace that evidence. The final supervisor completion stop and expected outer
SIGKILL belong to the separate Go owner, never a fictitious successful inner exit.
No metadata/ABI job with no inner child or execution-timeout cleanup route is
specified by this record. Those owners/records require separately reviewed scope.

## Verification and remaining work

Regressions cover exact complete values, all diagnostic prefix lengths, foreign/
pending/failed/negative-full/nonzero/signal/stopped/continued terminal reports,
complete signed/unsigned widths, raw-bit preservation, unobserved placeholders,
prefix gaps, invalid framing/numbers/ABI, expected PID/UID/constants, decoded and
coordinated substitution, input/storage isolation and concurrency. The parser fuzz
fixture limits input to 65,536 bytes, while the parser always enforces 4,096 bytes.
These tests perform no process/native operation and need no fixture teardown.

Candidate receipts below establish portable checks only. Native ownership and ABI
grammar/producer, bounded command owners, compilation bootstrap and completion-stop
owners, then separate native installed-input/ABI/process/FD/helper qualification
precede constructor integration. Collector/envelope/admission/export/failure and
fresh eight-arm capability remain separate outcomes. Product staticcheck/
govulncheck, native/browser/performance/security/recovery/load/soak and personal-use
acceptance are unrun or unsupplied. Full #55/#22 remain open; initial source-audit
and historical EOF/SERVFAIL failures remain original. No dependency, Actions,
resolver/base patch, installed service or live-system change is introduced.


## Candidate-specific portable receipt

Executed clean signed source `e562c2cca0764a32a2f20792e76e797260ff1f48`, tree `898acd37e176659e6710e33f73323103be42ab8a`, resolved main base
`20285a22f19a4e1aa468b86eb282b6c29325202a`. Actual Conventional Commit title:
`feat(lab): validate command-child ownership receipts`. Host `Darwin 27.0.0 arm64`, `go version go1.27.1 darwin/arm64`.
Independent SSH signature and matching author DCO checks passed before execution.
A subsequent signed receipt-only descendant must pass final clean-head verification;
this receipt binds the executed source and cannot rebind native evidence.

- `make verify` passed repository content/license/links, ShellCheck/Gitleaks,
  305 Python behavioral/regression tests, Go fmt/vet/tests and configured
  OpenBSD/amd64 Go cross-builds. Source-bound verification UTC `2026-10-12T22:41:47.713239+00:00`
  through `2026-10-12T22:42:55.374286+00:00`.
- `sh tools/go.sh test -count=1 -json -run '^TestCommandOwner' ./tools/unbound-build`
  passed 93 test/subtest entries. This reader invokes no native or host
  process operation; the full unchanged repository suite separately exercises
  disposable host fixtures and its existing ownership/teardown checks.
- `sh tools/go.sh test -count=1 -race -run '^(TestCommandOwner|TestStopRecords)' ./tools/unbound-build`
  passed UTC `2026-10-12T22:40:33.355896+00:00` through `2026-10-12T22:40:43.167580+00:00`.
- `sh tools/go.sh test -run '^$' -fuzz '^FuzzCommandOwner$' -fuzztime=30s -parallel=2 ./tools/unbound-build`
  passed 1,585,386 executions, UTC `2026-10-12T22:40:33.355966+00:00` through
  `2026-10-12T22:41:12.438784+00:00`. Fuzz fixture input <=65,536 bytes; parser <=4,096.

The first source-bound `make verify` returned exit 2 under the restricted sandbox:
existing fixtures could not bind loopback/Unix sockets or execute /bin/ps. Its
complete original log remains failed, SHA-256 `f6c1a77c2cf67d4574bb5929a76dfd58ea75086574c6247f60354b3955c98ded`. No original
was rewritten. The separate unchanged-source host-fixture repeat above passed with
access to those disposable facilities. The earlier focused working check passed;
it is not substituted for the clean signed candidate receipt.

All command/ABI/PID/UID/signal/wait/probe observations in the new tests are explicitly
synthetic. No actual ownership, waitid/WNOWAIT ABI, errno, chronology, deadline,
source/compiler/held-route authentication or native absence is established.
Native C compilation/execution, helper owners/bootstrap, constructor/FD/process/
trace/eight-arm and broad native acceptance remain unrun/unsupplied. Product
staticcheck/govulncheck, browser/performance/security/recovery/load/soak and
personal-use acceptance are not claimed. No service/base/resolver/live change.

Execution input SHA-256:

| Input | SHA-256 |
| --- | --- |
| `tools/unbound-build/command_owner_records.go` | `7f73c14352f5d27fc625dd148b4a61e3cb83b6591c0f0b7ffe1d4663d74cbacb` |
| `tools/unbound-build/command_owner_records_test.go` | `f89f00da48a886e3fcb4849bd750d1ef443adbf4b9f7a9d17f074b13f738c64f` |
| `tools/unbound-build/stop_records.go` | `40787d1cc9ce0a4633128fbe52fd8fc85297847b585faccc5c10c5069be4d066` |

Private original check-log SHA-256 (ignored paths, exact source above):

| Check | SHA-256 |
| --- | --- |
| `verify/signature` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `verify/dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify/repository` | `f1f743dfe5dea43ffe0438eb93c12fb23b128f5d42d7ba32b2d6a2cf4965b28f` |
| `verify/records` | `59be79c8ce158811cf1ee1dd2faba9efeab3e82c733d5b1626aea2a59d71339e` |
| `race/tests` | `e061c6f06ff14a0b11adc4893ef6d955a01563963b4c7e23e370a0c8836a3894` |
| `fuzz/target` | `682de1a9b85f37c62ba19e94353ced46b9677ae8878c6954f74775f0a65fcf29` |
| `checks.py` wrapper | `f7b17bc8abf99eb8777cc3649b8637fdb7607fd2f8c60b9e339f52c7e2243a96` |
| `host-checks.py` wrapper | `10101b5dab9b67cbe98a0dc94103e2e7279f1ab4cf9ff0b08f6a3d699ab435a6` |
