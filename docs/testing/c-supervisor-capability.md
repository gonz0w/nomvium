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
completion occurs only after clean inner cleanup, full history and summary;
failed diagnostic completion remains failed. Go's outer SIGKILL never supplies
inner full-status zero. Unexpected C resume is failed, without another job.

## Fixed native registry and guards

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
