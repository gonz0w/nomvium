# Fixed C supervisor research capability

Bounded outcome [#171](https://github.com/gonz0w/nomvium/issues/171), under #55/#22.
LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01/M1-09 follow the
[reviewed lifecycle/Test Design](../milestones/M1/C-SUPERVISOR-TDD.md),
[compiler bootstrap](../milestones/M1/NATIVE-COMPILER-BOOTSTRAP-TDD.md) and
[constructor](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md). Maintainer merge
of PR170 and continuation authorize this one research implementation batch.

## Scope and ownership

The [shared C owner](../../tools/native/c-supervisor-owner.h),
[native adapter](../../tools/native/c-supervisor-native.c),
[fixed qualification image](../../tools/native/c-supervisor-fixture.c),
[Go history reader](../../tools/unbound-build/c_owner_history.go) and
[Go handoff](../../tools/unbound-build/c_owner_completion.go) ship together with
model/parser/actual-host-outer tests. No helper, codec or fixture has its own issue.
The native adapter is unwired and native-uncompiled. This supplies an internal
research capability, not a qualified standalone native image, installed caller,
bootstrap/artifact admission, production helper or DNS service.

Go owns its actual direct supervisor PID; C retains only its own positive fork
return; the independent VM owner contains uncertainty. Receipt/header parsing
never grants signal/wait/adoption authority. Go authenticates the qualified
producer and fixed job/held inode bindings before parsing the inner report. That
is a trusted producer assertion, not a Go kernel read after the inner child reap.
Neither callbacks returning zero nor consistent records establish installed
source/release/patch/tool/include/kernel/ABI/credential/profile qualification.

The shared owner copies input scalars/digests and the callback table before the
first operation. It has no retarget, any-child wait, recursive observer or supplied
argv/duration/signal surface. Native targets come from actual fork only. C image
ordinary completion occurs only after clean inner cleanup, full history and a
terminal summary. The subsequent [fixed qualification comparison](native-bootstrap-runtime.md#fixed-c-qualification-comparison-and-handoff)
keeps expected failures failed and checks pending histories without inventing a
terminal summary. The later [guarded completion policy](native-bootstrap-runtime.md#guarded-c-completion-and-diagnostic-publication-policy)
adds shared ordinary/diagnostic policy and native adapter hooks; real completion
profile/transport producers and the complete native caller remain unwired. Go's outer SIGKILL never supplies
inner full-status zero. Unexpected C resume is failed, without another job.

## Fixed native registry and guards

The table/v1 scope below records the original PR172 component. Subsequent
[connected bootstrap work](native-bootstrap-runtime.md), under reviewed PR176,
extends the current source to twelve fixed entries, dependency-emitting compiler
recipes, distinct child EUID and v2 deadlines. The original receipt below remains
bound to its candidate; the native adapter is still unwired/unqualified.

Only these internal vectors exist, with PATH=/bin:/usr/bin:/sbin:/usr/sbin and
LC_ALL=C; no shell, additional flags or environment entries:

| Job | Profile | Exact argv |
| --- | --- | --- |
| 1 | Ordinary | ./fixture zero |
| 2 | Ordinary | ./fixture nonzero |
| 3 | Ordinary | ./fixture alias |
| 4 | Compile | /usr/bin/cc -std=c99 -O2 -Wall -Wextra -Werror supervisor.c -o supervisor-replay |

The vector digest is SHA-256 of argv followed by those two complete environment
strings, each terminated by NUL. The caller supplies independently authenticated
supervisor artifact, inner executable and source/input-binding digests. Native
source/compiler/root identity, symlink/link safety and executable source provenance
still require the positive qualified capability; fstat consistency is insufficient.
The fixed compile vector does not itself authenticate the complete replay image,
source/include tree or compiler. No native compile is run by this component.

Go holds a canonical 0700 root and six distinct held files: command-input,
command-output, command-error, history, fixed executable and supervisor.c. Input
is empty/read-only; outputs/history are fresh 0600 read-write files. Executable and
source are read-only, independently hashed, with bounded 64 MiB reads. All inner
files differ from outer input/output/error. Private fixture executable is root/
fixture; compiler role is exactly /usr/bin/cc. The host cannot substitute a private
compiler fixture to claim that native compiler role. Caller evidence FDs stay open.

The copied seven-file bundle is inherited as FD4–10, with FD3 unused, in the same
serialized operation as outer completion. The C entry accepts exactly those
positions and sets close-on-exec for parent routes after preflight authorization.
It checks actual outer/inner regular files, ownership, permissions, access, link/
inode identity and caps, actual parent/private group/session/effective UID and
source/namespace authorization before/after operations. Root path/source/hash/
installed FD/thread/profile qualification remains the independent callback duty.
The child maps only command FD0/1/2 and private nonblocking close-on-exec error FD3,
closes other descriptors, creates a private session, self-stops, then executes
only the fixed vector after the single parent SIGCONT. Child setup failures make
one bounded positive-errno write and exit127; EOF alone never proves exec.

The parent registers NOTE_EXEC/NOTE_EXIT while the child is stopped, with one
successful EV_RECEIPT and actual token/identifier. Compiled native receipt/output
flags are a qualification policy, not an installed behavior result. Exact native
flags/coalescing/NOTE_EXEC data, stop raw status, signed widths and all ABI values
must agree independently before connection. No constants are borrowed from host
syscalls to admit C records. A missing exec witness fails immediately at exit;
later events cannot repair chronology. Partial exec-error bytes are retained as
fixed failure-only hex diagnostics; only a complete native int has a raw payload
column, never a fabricated full errno from a partial read.

## Bounds and failure

Native entry captures actual monotonic job start before FD/queue/channel preparation;
C execution includes that setup. No separate setup window exists. Ordinary is one
second/100 total stop/registration/event/channel/waitid poll slots; compile is thirty
seconds/3,000. EINTR consumes inventory. Cleanup has at most 500 terminal attempts/
five seconds and 200 combined PID/group absence probes/two seconds. Failed/backward/
zero clocks revoke mutation authority. Time expiry preserves the original failure;
only a separately positive reservation can authorize bounded cleanup.

Kill the reserved private group before the one terminal reap. Failed kill remains
failed even after reap/absence. Foreign/ECHILD/early terminal reap or denied/lost
reservation forbids further mutation and requires VM teardown. Signal-zero PID and
group absence remain distinct. No target is signalled after reap. Independent
remaining job/phase/VM bounds and authorization are required for synchronous guard/
filesystem/syscall work; local guards cannot preempt a blocked call or contain an
escaped compiler descendant. Native local descriptor failures forbid completion
and retain failure diagnostics rather than rewriting a previously emitted END.

Go rejects missing/failed/uncertain history, source/route drift, output changes,
unqualified producers, unexpected command output/stderr, malformed summary and
full signed256/raw-zero aliases. It verifies separate actual outer cleanup and
never adopts the reported inner PID. First-read originals remain in the receipt on
later mutation failure; caller-held files retain later failed bytes separately.
Failure collection uses held inodes with section reads, not replaced paths.

## Private history implementation

The approved research format has canonical ASCII/tab columns and LF endings:

- BEGIN: tag, version1, actual outer PID, ordinal1–32, job1–4, profile1/2,
  expected effective UID, artifact/vector/input digests, actual start-ns and exact
  execution deadline-ns. The two clock observations clarify the reviewed framing
  so preparation cannot reset or escape the recorded execution window.
- STEP: tag, version1, sequence, operation, attempted, before-ns, before-guard
  return/errno, raw return/errno, after-ns, after-guard return/errno, target,
  raw status/payload, terminal classification, siginfo PID/signo/UID/code/status,
  event index/ident/filter/flags/fflags/data/token-match: 28 columns total.
- END: tag, version1, actual outer PID, ordinal, final sequence, actual call count,
  row count, actual child PID or absent `-`, summary-present, failed, VM-required,
  clean: twelve columns. No child means no summary/cleanup claim.

Operations1–13 are preflight, fork, stop, identity, registration, resume, event,
channel, waitid, group kill, terminal reap, PID absence and group absence. Composite
preflight/identity and guard results are typed return facts, not fabricated native
syscall observations; complete raw input/guard authentication is separate.
A channel's raw column is only the complete native errno payload, not a wait status.
No pointer/token address, credential database, environment dump or public API.

Exact signed/unsigned widths and absent values are checked. Unsupported returns
stay raw; success ambient errno stays in history. Only the unchanged nineteen-field
NV_STOP_OWNER summary normalizes successful errno to zero. No-event waitid has only
PID/signo zero; failed waitid has no info. One operation sequence covers at most two
queue rows with consecutive event indices; calls are counted once, rows separately.
Unknown operations, partial tuples, invented values, duplicates/gaps, count changes,
changed job/binding, overflow, oversized rows/files or missing END reject admission.
The success checker reparses immutable originals, checks all earlier observations,
exact exec/exit/stop profiles, poll/time ceilings and sole lifecycle order, and
requires summary agreement. A later zero cannot erase an earlier lost waiter.

Global ceilings remain 16,000 rows of <=512 bytes and two <=4 KiB headers:
8,200,192 bytes, strictly <8 MiB. The bounded owner cannot use that whole row count:
even doubling every 3,000 execution poll and 700 cleanup attempts plus seven fixed
operations is <7,500 rows. The wire cap is unchanged; no retry, sampling, wrapping
or silent truncation is permitted. A partial history write fails immediately.

Go reserves the whole history cap plus four unchanged 64 KiB output maxima before
launch, inside the caller's unchanged <128 MiB aggregate. The reservation callback
must track other artifacts, retained jobs and phase/helper counts; this component
does not implement those aggregate/phase admissions or guarantee all 32 maximum
exports fit. Preparation120, four compiles188, eight arms720, final52, guest1,080,
VM1,800 seconds and 32-primary/64-process ceilings remain unchanged. Compiler
quarantine/C qualification/full-status byte-identical replay precede artifact
admission; none is supplied by this implementation.

## Observable coverage and limitations

COWN-01–12 retain the reviewed distinction between model/host and native evidence.
The host C model checks fixed ownership/fork failure/self/PID1, before/after guards,
reservation denial, early/foreign/ECHILD/UID loss, exec/exit/queue/token/coalescing,
full signed256/INT_MIN and raw-zero failure, ordinary/compile poll caps, backward
clock, EINTR, late reap, PID pending, failed kill/group absence and original errno.
Its inner calls, clocks, process IDs and ABI values are entirely synthetic.
The fixture's host compiler/test process has separately verified actual cleanup.

Go parser regressions mutate framing, widths, timing, scalar copies, raw values,
foreign job/PID, gapped/duplicate/missing event rows and plausible later repairs.
Bounded grammar fuzzing is separate from those examples. Actual disposable Darwin
outer fixtures exercise FD4–10, complete handoff and separate SIGKILL cleanup,
proof/budget denial before launch, alias/dirty/source drift, missing/foreign history,
full256, command stderr, same-size/history path swaps, and reentrant exclusion before
proof callbacks. Their inner C/credential/terminal history is explicitly synthetic.
The full compile wall-clock and actual C/OpenBSD hierarchy are not measured there.

No installed OpenBSD compile/syscall/credential/FD/thread/descendant/source/profile,
bootstrap/artifact/constructor/eight-arm, native trace/packet/DNSSEC/serving,
security/recovery/load/soak/browser/performance or broad #55/#22/#53 acceptance is
established. Historical failed/skipped EOF/25/460 SERVFAIL and earlier host/native
receipts remain unchanged. No base/resolver patch, dependency, Actions, product
CLI, service, deployment, public hosting or live-system mutation.

## Candidate implementation receipt

Clean signed implementation `4005770b190bbd5954f54ea4cf1a17ed3e81239c`, tree `0d6d46a84c74c39282a1d87426f0f9f33508d9c7`, main base
`8a77310a8fed5f9e7301a040d0091c3128af8558`; Conventional Commit/PR title `feat(lab): implement fixed C supervisor capability`.
Checks ran 2026-10-14T02:06:42.850384+00:00 through 2026-10-14T02:08:05.980368+00:00 on
`Darwin 27.0.0 arm64` with `go version go1.27.1 darwin/arm64`. Subsequent receipt-only
signed documentation is checked again in the PR; it does not rebind native receipts.

Fresh make verify passed repository/license/links/pins, ShellCheck/Gitleaks,
305 Python tests, Go fmt/vet/tests and configured OpenBSD builds. Contributor SSH
signatures and author DCO were separately verified. All 390 focused C-owner/
completion/bootstrap/stopped-child entries passed without failure or skip; related
race passed. FuzzCOwnerHistory ran fifteen seconds with two workers, 10,225
executions and no failure (16.153 seconds total including setup/finish). No claim
of exhaustive fuzzing, native grammar provenance or performance follows.

CGO-disabled OpenBSD/amd64 test cross-build passed, SHA-256
`39161825d8afecdfb73e9026de2da1235cb0eac2292ae3b0da665e0e12645591`. This builds Go wiring only;
native C source was not compiled or executed. Host C compilation executes the
portable synthetic owner/model, not substituted OpenBSD headers/macros. Actual
Darwin outer handoff and host compiler/model cleanup are separate from synthetic
inner ownership/UID/full status/clock/guards. The original C/native gaps and
COWN-01–12 native/installed/VM/bootstrap/constructor requirements stay open.

| Ignored original command log | SHA-256 |
| --- | --- |
| .tools/cowner-candidate-4005770b190b-signature-4005770b190bbd5954f54ea4cf1a17ed3e81239c.log | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| .tools/cowner-candidate-4005770b190b-dco.log | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| .tools/cowner-candidate-4005770b190b-verify.log | `93086d03056bdc4e08b9adc2026f6382ccba83ac35c692a71ff148f562e60bc0` |
| .tools/cowner-candidate-4005770b190b-focused.log | `ec9db067e2c6d6d421cb198961d8f5fff0b02d337f7aa19deeacaca220bce3c0` |
| .tools/cowner-candidate-4005770b190b-race.log | `3d1107ea25b35723833cd79d87b2c8ddf76ccbbf39892b444db9b31a2bda5964` |
| .tools/cowner-candidate-4005770b190b-fuzz.log | `e139d48b9deb54be2130737a8d0d6d60219b75a7281839c6a367d74f48b3f363` |
| .tools/cowner-candidate-4005770b190b-openbsd-test-build.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |

| Frozen implementation/test input | SHA-256 |
| --- | --- |
| tools/native/c-supervisor-fixture.c | `931fc9d2602494dc9cdd3afd9b834ba2258bd94038ae679627375d6df5619c19` |
| tools/native/c-supervisor-native.c | `b9149f5ef3cd8612eb9183715082c33412949f16df0e2533af5c5f8e2b64ed55` |
| tools/native/c-supervisor-owner-test.c | `a8138998c0e5ad0f923bec9a8ffecd2e09ebf201eab2a00ca5b21cbd3bf017b9` |
| tools/native/c-supervisor-owner.h | `50ee3de14801579196afe40e74d53fb83c88a55e3f99a009e6f4648cb5a8f239` |
| tools/unbound-build/c_owner_completion.go | `a98621aebeb584e3c78e8910ffafbfd5ff7a35f6cc352e31cf8ac0f9110a25e9` |
| tools/unbound-build/c_owner_completion_test.go | `b121faad0cde24e00c7935a0f3ad72b2032b18cfac90b66ded718c453ab8b2d4` |
| tools/unbound-build/c_owner_history.go | `7eb931ff5316c616283d142d4ca9bb787af5cfd0b8954571e0c631203925ecfb` |
| tools/unbound-build/c_owner_history_test.go | `28189af81ce2b5ec77dd48a7c79b234943008ea33921d5bfc8a7c5b7b10eaefb` |
| tools/unbound-build/supervisor_completion.go | `228a856fa0baa8a7786d8204c0b27f9fda7d2d68d5b0816ff5781507ec96bcf0` |

Working checks are distinct from clean signed-candidate evidence. Initial Go
format/compile diagnosed misplaced else lines; those original diagnostics remain
in the tool transcript, without claiming an original ignored log. Working1
failed the owned compiler under sandbox process observation (ps operation denied)
and one raw-value rejection regression. Corrected parser and approved host
process observation passed working2. Working3/4 failed three synthetic handoff
leaves because the fixture correction overwrote the artifact digest argument
rather than the mode (original outer exit92); changing the correct fixed slot
passed working5. Working6–12 passed after added regressions for coalesced events,
clocks, serialization, complete poll inventories, exact histories and deadlines.
Original failed logs remain; none is rewritten as a native result.

| Original working log | SHA-256 |
| --- | --- |
| .tools/cowner-working-1.log | `22e20c448a6e34b6bef03f0fecc51ff294e9d68609e6a0f3bdfe65111636b4d7` |
| .tools/cowner-working-2.log | `1013e55c3a61220af49d49e95eaad29bd23deeac90deead593841acb65094cdd` |
| .tools/cowner-working-3.log | `7df3b903ac1e45edcabde8ceba4f5ba00fa557bc4935690d581062bd319dfbaf` |
| .tools/cowner-working-4.log | `d23181305da4eb6542915d64dc9553367ee899697d829f1540cb92bb69b8e4a0` |
| .tools/cowner-working-5.log | `4222a67038914dfd7cf2947e7e7e8e3b6aaf6794df09e5014ec710f0c1062a1f` |
| .tools/cowner-working-6.log | `f130f2c857cdce36889cca1a721353ced382664c2961c73e43abc9c0c7fc6942` |
| .tools/cowner-working-7.log | `1c3ff3749f951e803640f800d7f96bbe41bef92c9587f1805430b89972d5339e` |
| .tools/cowner-working-8.log | `6fb5caddd39ea478831b0b7569ccfd88eeb30acb79f97ce352f68180ba53a387` |
| .tools/cowner-working-9.log | `b4817018a102034b6a421c173336f51cfe8bc8e1b94e06a5daadf8c1aad2c502` |
| .tools/cowner-working-10.log | `1dc03ccdbbbab6977518cba9940002e9c310ca14166f9a8fb3a3960100243e63` |
| .tools/cowner-working-11.log | `c055a10087dc4b7e9fd9ccb926ccfd0201951c55d120cb9f7c8c612013efe37e` |
| .tools/cowner-working-12.log | `09e9f121b89c6b200917ee7cee6541ca27c44033a5f76191c9c376310263ae5b` |

Canonical PR170 `8a77310a8fed5f9e7301a040d0091c3128af8558` matches the reviewed tree
`2c03836a1e2fb204d098c4049409e070a225d283`; GitHub valid signature, known-key local GPG
and author DCO verified separately. GPG key-trust warning retained. Original
verification log SHA-256 `b131c337cf86c31ade9e67a772db7ee77761be6d345e2d63a486e53edd2c5259`.
That reconciles #169's design review only. Header clock columns and explicit
fixed registry/FD/cleanup inventories are implementation clarifications of that
reviewed packet, not wider runtime budgets or native artifact acceptance.

Full native compilation, installed source/ABI/credential/queue/FD/thread/descendant
authentication, full-duration native timers, C image/caller/source bindings,
quarantine/qualification/replay/artifact admission, constructor/eight-arm and
broader stability remain unfinished. Primary user edits and all earlier
failed/skipped EOF/SERVFAIL/host/native evidence are untouched.

## V2 command transport integration

The [connected bootstrap handoff](native-bootstrap-runtime.md#sealed-v2-c-owner-command-handoff)
adds required private FD11 capsule and FD12 held-image checks to the v2 Go caller,
with independently copied expectations, source-file/complete-closure separation,
actual host descriptor transport, retained failed originals and independent outer
cleanup. Historical v1 fixtures retain their original descriptor map. This does
not supply the native C main/guards, installed input authentication, compiled
profile/clock qualification or a native command execution result.

The [C-side command controls](native-bootstrap-runtime.md#c-side-command-control-integration)
now connect bounded FD11/12/source checks and base-libc held hashing to ordinary
native source guards, with a pointer-free typed failure report and v2 EUID parity.
Real host C descriptor/self-Exec tests retain synthetic authentication/digests.
The OpenBSD wrapper remains native-uncompiled/unexecuted and still requires
complete entry, authentication, profile/clock qualification and image composition.
