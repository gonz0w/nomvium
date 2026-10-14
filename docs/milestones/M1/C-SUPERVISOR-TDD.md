# Fixed C supervisor lifecycle and evidence contract

Review outcome [#169](https://github.com/gonz0w/nomvium/issues/169), under #55/#22;
LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01 and M1-09. This authorized
isolated research packet follows the [constructor design](NATIVE-STOP-CONSTRUCTOR-TDD.md),
[bootstrap design](NATIVE-COMPILER-BOOTSTRAP-TDD.md), merged
[Go completion owner](../../testing/supervisor-completion.md) and
[C terminal adapters](../../testing/command-terminal-adapters.md).

Status: maintainer review merged in PR170; adopted as input to the scoped
[research implementation #171](../../testing/c-supervisor-capability.md). The
original review packet below supplied no C owner, codec, native command registry,
compiler execution or installed qualification is implemented by this packet.
It keeps launch, polling, guards, history and completion as one implementation
bundle after review, rather than separate helper PRs. New private history capacity
and framing below were proposals at that reviewed source; #171 implements them
within its research boundary. No broader runtime/profile acceptance is implied.

The [integration review #175](NATIVE-BOOTSTRAP-INTEGRATION-TDD.md) proposes the
required later fixed entries, root/child UID separation, installed-tool alias
checks, absolute deadline/v2 history and native qualification. Those extensions
remain unimplemented pending review; the original first registry remains bounded.

## Three owners and the source finding

Go owns only its direct C supervisor. C owns only the positive PID returned by its
own fork. The independent VM owner contains uncertain/escaped inner processes.
No Go adoption of an inner PID, any-child wait, per-descendant adoption, background
reaper or recursive observer is allowed. Inert metadata/ABI operations run inside
C without a command child; their completion cannot borrow a command-child record.

The official [OpenBSD 7.9 waitid manual](https://man.openbsd.org/OpenBSD-7.9/waitid.2)
defines selected-child nonblocking observation, WNOWAIT retention, full int exit
status and the matched child's effective UID. The immutable later official
[kern_exit.c reference](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_exit.c)
assigns si_uid from ps_ucred->cr_uid; the kernel ucred definition labels that field
effective UID. Do not substitute getuid, a parsed receipt UID or an observed zero
for independently expected child credentials. Root real/effective IDs coinciding
do not test this distinction. Native qualification needs a controlled fixture
with different real/effective IDs and an authenticated expected effective UID.
This is reference agreement, not installed kernel authentication.

| Immutable reference at 21612d574e55a35b18163a15163dd95c2f2db152 | SHA-256 |
| --- | --- |
| sys/kern/kern_exit.c | `77159e412a9a679b4cb9d2d718e2178e9202416a464372f6487f1d63397c9a6c` |
| [sys/sys/ucred.h](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/ucred.h) | `5919e6a6afe5f50fd414e7d3830ef8986e098454c90fc61dc5e7ec85858afa5b` |

The current C engine makes one observation and stops on pending state. Its
callbacks/shape checks do not establish actual fork lineage, reservation, private
group/session, input authority or deadlines. The new owner must supply these
facts; replaying a complete-looking existing NV_STOP_OWNER line is insufficient.

## Fixed launch and registration before execution

Admit only authenticated restricted OpenBSD 7.9/amd64/root fixtures, signed
patch/reboot/source/include/tool/kernel/Go/C identities, exclusive namespace and
independent VM bounds from the parent packets. Compiler artifacts remain
quarantined until the reviewed bootstrap stages qualify/replay them.

The first implementation registry is limited to fixed qualification-fixture modes
and the identical supervisor replay compile. It must enumerate exact authenticated
executable/source/output routes, argv and clean PATH/LC_ALL vectors in Git before
connection to a caller. No supplied executable, shell, arbitrary arguments, flags,
PID, signal or environment extension is accepted. Later ps/fstat/trace/decoder or
capability jobs require their separately reviewed fixed entries. This packet
defines no product API or free-form job CLI.

| Transition | Required postcondition and failure boundary |
| --- | --- |
| Preflight | Positive caller/source/namespace/FD authority, complete job/cleanup/export reservations and fixed selector; no fork if any is missing. |
| Fork | C retains the actual return/errno immediately. Positive direct-child PID is locally immutable. Failure has no child: never fabricate PID1 or an NV_STOP_OWNER record for it. |
| Child setup | Child creates its private session, maps only fixed held stdin/command stdout/stderr, prepares the bounded exec-error channel and closes all parent-only descriptors. Parent C retains separate receipt/history routes. |
| Pre-exec stop | Only the owned child self-stops with SIGSTOP. C observes only that PID with native nonblocking stop options. Wrong stop, early terminal status or unexpected waiter is failed evidence; a terminal reap forbids later mutation. |
| Identity | Actual private group/session equal child PID and exclude C/Go owners; expected credential/profile and held routes remain valid. Requested IDs are not observations. |
| Registration | While still stopped, C registers that PID with native EVFILT_PROC and NOTE_EXEC/NOTE_EXIT, successful EV_RECEIPT and a local token. Reject wrong/foreign/extra/error receipts; do not register an already released/exiting child. |
| Release | Recheck authority, outputs, remaining execution/cleanup and reservation, then send one SIGCONT. A sent signal is not an executed image witness. No second resume or replacement target exists. |
| Execution | Native NOTE_EXEC evidence, the qualified fixed child control flow, exec-error channel and terminal observations must agree. Missing/foreign/contradictory evidence fails; queue data never grants wait ownership. |

The NOTE_EXEC requirement is a proposed C-owner qualification rule; it changes no
existing Go queue profile. The [kqueue reference](https://man.openbsd.org/OpenBSD-7.9/kqueue.2)
describes process exec/exit notifications and wait-format exit data. Qualify exact
installed flags, signed data, coalesced fast exec/exit, token/identifier and bounded
batch behavior before accepting this new C profile. No NOTE_TRACK recursive
adoption or flags borrowed from Darwin/Go/native source-only tables are allowed.

[setsid](https://man.openbsd.org/OpenBSD-7.9/setsid.2) defines a private session/group;
[execve](https://man.openbsd.org/OpenBSD-7.9/execve.2) preserves descriptors without
close-on-exec and retains signal-mask state. Validate the transient setup profile,
then qualify compiler/descendant descriptors separately. Require SIGCHLD default
disposition with SA_NOCLDWAIT clear, and an authenticated signal mask before fork.
Ignoring SIGCHLD/auto-reaping can lose wait status and must fail, as described by
[sigaction](https://man.openbsd.org/OpenBSD-7.9/sigaction.2).

A private child-to-C exec-error channel may use nonblocking close-on-exec
[pipe2](https://man.openbsd.org/OpenBSD-7.9/pipe.2). Reserve a fixed transient slot;
close all unrelated child descriptors. Its framing is one native positive errno
int of the qualified same-binary width, bounded exact read/write, then close; failed
setup/exec exits with a fixed nonzero failure. Partial/extra/error bytes fail.
EOF alone does not prove exec: external death can close the channel too. Require
the executed-image and terminal witnesses above; never turn exit127 or empty
channel into a fabricated exec return/errno. No channel leaks into the compiler.

## Polling, failure and sole cleanup

Use initialized waitid(P_PID, owned PID, WEXITED|WNOHANG|WNOWAIT). Capture actual
return/errno before other calls and retain only genuinely returned siginfo fields.
No-event has PID/signo zero and absent UID/code/status; failed reads have absent
info. Keep full signed status, compiled code/signo/UID and raw event data without
narrowing or normalization of originals. Require independently expected effective
UID and native ABI agreement. Missing/error/pending information never becomes zero.

Execution begins with the job, including setup/stop/registration/release/channel
and terminal polling. Every attempted nonblocking wait/event/channel poll,
including EINTR, consumes the shared 100/3,000 execution inventory. There is no
separate setup allowance, infinite retry or success inherited from an earlier job.
Guard before/after each transition for monotonic deadline, authorization, immutable
source/tool bindings, actual parent/group/session and held output routes/caps.

| Situation | Local cleanup and retained result |
| --- | --- |
| Completed terminal witness | Validate PID/code/signo/effective UID; kill the original group while its direct child remains unreaped, then sole terminal waitpid and independent PID/group absence. Full status/raw agreement and all guards decide success separately. |
| Timeout, EINTR exhaustion or ordinary route/authority failure | Keep the original failure. Cleanup may proceed only with separately retained positive sole-wait/private-group/clock reservation, not the failed ordinary guard or event presence. |
| ECHILD, foreign status, early terminal reap or uncertain reservation | Forbid all later target mutation and ownership adoption; retain partial facts and require independent VM teardown. |
| Signal failure, late reap/absence or output/descendant leak | Never repair success after a later zero/absence. Preserve raw results, fail the job, and tear down the VM when containment is unproven. |

Kill precedes the one terminal waitpid; use only the owned PID with nonblocking
options. No group-wide wait or post-reap signal exists. PID/group signal-zero
absence probes remain distinct from mutation and never repair failed ownership.
Compiler-internal forks are not intercepted; qualify their containment, output
closure and absence under the fixed group. Escaping descendants are not adopted.

After safely completed inner cleanup, C emits complete success or failed diagnostic
records and self-stops for Go; it never waits for Go to resume it. Missing/uncertain
inner cleanup cannot claim a completion stop: retain whatever bounded originals
exist, fail, and require VM teardown. Go cleans only its own C supervisor. An early
C exit/partial output/outer cleanup failure rejects admission regardless of inner
summary. Outer expected SIGKILL is never inner exit-zero.

## Proposed evidence and handoff

Keep NV_STOP_OWNER version1's existing nineteen fields unchanged, including partial
tuples and full signed status. It is a value/diagnostic summary, not the full job
history or authority. It is absent when no child was born. Never parse its own PID
column as independently expected ownership, manufacture missing fields, or rewrite
a bootstrap raw status as a C full-status result.

For review, add one fixed parent-C-owned history file separate from receipt stdout,
stderr and inner command outputs. Proposed cap is strictly <8 MiB, within the
unchanged <128 MiB aggregate export. This is a new explicit artifact allowance,
not permission to increase metadata/helper stdout/stderr's 64 KiB caps or borrow
collector capacity. Admission reserves its maximum plus existing job outputs
before launch. If actual complete inventory cannot fit, stop and retain failure;
do not enlarge, wrap, sample away or silently truncate history.

Proposed canonical ASCII/LF framing has one BEGIN, ordered STEP rows and one END.
BEGIN binds version1, actual outer PID, job ordinal, fixed registry key, profile,
expected credential role and authenticated artifact/vector/input-binding digests.
END binds that same job/PID, final sequence/call counts, actual child PID or absent,
existing summary presence, failed outcome and cleanup/teardown requirement. Headers
are <=4 KiB each; no pointer, credential database, environment dump or public schema.

Each NV_C_OWNER_STEP version1 row has these ordered fields after tag/version:
sequence, operation, attempted, time-before-ns, guard-before-return/errno,
return/errno, time-after-ns, guard-after-return/errno, target, raw-status,
terminal-classification, siginfo-PID/signo/UID/code/status, event-index,
event-ident/filter/flags/fflags/data/token-match. Fields are canonical exact-width
signed/unsigned decimal or explicit absent `-`, never fabricated zero. Each
slash-separated name denotes separate columns. Runtime token addresses are
never exported. Unsupported returns remain original; they
cannot be coerced into the existing summary grammar.

Before-denied operations are unattempted; after-denied rows retain their actual
call results. Raw errno is immediately captured even when ambient on success;
only existing summary tuples keep their previously reviewed normalization.
No-event waitid exposes only PID/signo, and failed calls contain no invented info.
Extra event rows share the operation sequence with distinct consecutive event
indices; sequences advance once per operation, including denied/unattempted ones.
END counts actual calls separately using the attempted field. Reject duplicate
sequence/event-index pairs or nonconsecutive operation/event inventories.
Unknown operations/fields, gaps, invalid signs, overflow, partial rows,
changed job/PID/profile, count mismatch or missing END fail admission; originals
are retained. No parser or producer for this proposal is added here.

Proposed STEP ceiling is 16,000 rows of <=512 bytes. With two <=4 KiB headers,
worst permitted bytes are 8,200,192, below 8 MiB. Implementation must demonstrate
that complete 3,000 execution attempts, bounded two-event batches and cleanup fit
that row inventory; otherwise fail before native use rather than widen it. Bound
guard/syscall history without recursive helper jobs. Full guard/input findings
retain their separately authenticated bindings; a zero guard return is not proof.

Go first authenticates the qualified C artifact/namespace/FD provenance and binds
the stream to its actual owned supervisor PID and expected fixed job. Only then
can C's actual fork report seal inner identity for the existing summary checker.
That is a trusted qualified producer assertion, not an independent Go kernel read
after the inner PID was reaped. Pure header parsing cannot seal authority. Bind
history/summary/command bytes to held inodes; reject swapping or post-check writes.
The native driver must hold/check this extra history route and its export budget;
the current Go completion primitive checks only its three fixed routes and cannot
authenticate it through a filename/banner. Failure export uses still-owned bounded
files and records missing/unproven bytes; it cannot borrow successful completion.

## Fixed ceilings and observable Test Design

| Scope | Existing bound retained |
| --- | --- |
| Ordinary C execution / Go completion / whole job | 1 second and 100 shared execution polls / 10 seconds / <=17 seconds with outer cleanup. |
| Compile C execution / Go completion / whole job | 30 seconds and 3,000 shared execution polls / 40 seconds / <=47 seconds. |
| Inner cleanup | Five-second terminal reap and two-second absence; finite poll inventories fixed in the implementation contract, never unbounded EINTR loops. |
| Bootstrap / guest / VM | At most four compiles totaling 188 seconds; preparation 120; eight complete arms 720; final analysis/export 52; guest 1,080; independent VM 1,800 seconds. |
| Jobs and export | At most 32 primary helpers /64 helper processes per arm; aggregate <128 MiB. New history proposal must be included, not added outside accounting. |

These are ceilings, not successful-runtime predictions. Check whole remaining
phase/job/cleanup/export before each stage and measure actual counts/bytes/time.
Synchronous calls/guards are not preemptible; VM bounds remain independently
required. No retry, phase borrowing, extra compiler or pressure-budget enlargement.

| Test ID | Observable regression and evidence level |
| --- | --- |
| COWN-01 | Model unsafe/foreign/fork-failed PID/group/session and mutated caller bindings; no adoption or retarget. Native actual fork lineage/private sessions later. |
| COWN-02 | Model denied/wrong/late stop, registration or release; no exec before valid receipt and one authorized resume. Native blocked fixed child plus actual registration later. |
| COWN-03 | Model malformed/foreign/duplicate/missing exec/exit events and fast coalescing; no fabricated status. Native exact installed queue flags/data/token/batches later. |
| COWN-04 | Model exec error/partial channel/EOF from early death; no fake exec success. Native descriptor closure/image/failed-exec observations later. |
| COWN-05 | Model pending/failed siginfo, full signed0/17/256/negative/large values and raw aliases; only complete full zero succeeds. Native real waitid/raw agreement later. |
| COWN-06 | Model wrong UID/signo/code and auto-reap/ECHILD; forbid subsequent mutation. Native differing real/effective UID and signal disposition witness later. |
| COWN-07 | Model EINTR/poll caps, zero/backward/overflow/expired clocks and every before/after guard; original failure stays failed. Native elapsed/phase inventory later. |
| COWN-08 | Model timed-out reserved child versus denied/lost reservation, kill failure, foreign/double/early reap and late absence; no stale repair. Native signal-before-reap and separate absence later. |
| COWN-09 | Model changed root/executable/source/vector/FD/mode/link/cap and descriptor leak; reject complete-looking reports. Native compiler/descendant/output containment later. |
| COWN-10 | Parser/model unknown/truncated/gapped/swapped history and summaries, absent child and fake-zero info; no invented authority. Bounded grammar fuzz after implementation; native provenance later. |
| COWN-11 | Model inner failure with clean outer SIGKILL, early C exit and missing failure export; Go never adopts inner PID. Actual host outer plus separately qualified native two levels later. |
| COWN-12 | Model history/aggregate/job/phase exhaustion and replay byte/full-status mismatch; no artifact/constructor admission. Native staged quarantine/C qualification/replay and VM teardown later. |

Implement the owned state/launch/poll/guard/cleanup, reviewed history codec and Go
handoff as one coherent research capability bundle, with the fixed registry in the
same review. Portable callback/model/reader evidence and foreign-source rejection
remain explicit. Never spoof target macros/headers to claim native C compilation.
Native execution requires approved installed input/binding/profile/VM prerequisites,
and stops at the earliest failed gate with originals and skipped stages intact.

Closure of #169 requires only reviewed packet/source findings and clean signed/DCO
repository evidence. Proposed history/registration policies become reviewed inputs
only through maintainer adoption; no runtime allowance or native acceptance is
supplied here. C/helper/bootstrap/ABI/constructor/eight-arm, broad #55/#22/#53,
historical EOF/25/460 SERVFAIL, security/recovery/load/soak/backend and explicit
personal-use gates stay open. No dependency, Actions, base/resolver patch, service,
deployment, public hosting or live-system change.

## Candidate documentation receipt

Clean signed documentation source `53e5f64a775c32e29f4c2a64fe4a297b9d5269e3`, tree `2b8ab0eadd64ee29efbcc6aab3defe234a3936fd`, main base
`b97c94e71339455cb0410f6ab6baf55164cdca1f`; Conventional Commit/PR title `docs(lab): define fixed C supervisor ownership contract`.
Checks ran 2026-10-14T00:29:13.767265+00:00 through 2026-10-14T00:29:58.900459+00:00 on
`Darwin 27.0.0 arm64` using `go version go1.27.1 darwin/arm64`. A subsequent receipt-only
signed descendant changes this document; the PR records its own fresh final
make verify/signature/DCO/audit result rather than rebinding native evidence.

Commands: contributor `git verify-commit` with the configured trusted SSH signer,
`tools/check-dco.py BASE HEAD`, the bounded read-only source audit and
`make verify`. All passed. Foundation/content/license/link/action-pin,
ShellCheck/Gitleaks, 305 Python tests, Go fmt/vet/tests and configured OpenBSD
builds passed. Source audit checked the immutable reference hashes, four kernel
effective-UID assignments, native adapter copying, one-observation engine, fixed
Go ten/forty-second profiles, all twelve Test Design IDs and capacity arithmetic.

| Ignored original command log | SHA-256 |
| --- | --- |
| .tools/cdesign-candidate-53e5f64a775c-signature-53e5f64a775c32e29f4c2a64fe4a297b9d5269e3.log | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| .tools/cdesign-candidate-53e5f64a775c-dco.log | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| .tools/cdesign-candidate-53e5f64a775c-source-audit.log | `b59f0c3a5db6eadb6cc62d496b8b150b604bfe3a54023e4b09b6fd9a8507d8b8` |
| .tools/cdesign-candidate-53e5f64a775c-verify.log | `96bf7c0be2bf88713bcf6d0e5d37082ac3b6c2e0e55a34efeb2697bbe2e283a6` |

| Audited input at the signed documentation source | SHA-256 |
| --- | --- |
| .tools/cowner-reference-kern-exit.c | `77159e412a9a679b4cb9d2d718e2178e9202416a464372f6487f1d63397c9a6c` |
| .tools/cowner-reference-ucred.h | `5919e6a6afe5f50fd414e7d3830ef8986e098454c90fc61dc5e7ec85858afa5b` |
| tools/native/command-terminal-engine.h | `d564cce6b577ad7d4bdecc51c7adcb8f8618da2b64ead7e50f2a8d8e45f4838f` |
| tools/native/command-terminal-native.c | `ac6f114259cc27be8382d535281a4b0e8b8af3ef44f91bf59ebd38caa7196b26` |
| tools/unbound-build/supervisor_completion.go | `f9d41b917f10b680b4a9b92c9402cc0f31f3abe8fcaededfdd22e2158bba166c` |
| docs/milestones/M1/C-SUPERVISOR-TDD.md | `09e5aea2de2bc8694695b80253e308181f36d4086df386bb0a931f8d894dc3a7` |

Canonical PR168 merge `b97c94e71339455cb0410f6ab6baf55164cdca1f` matches reviewed tree
`ca1bb5344914258e464badb21cbcc6617dfa4afc`. GitHub valid signature, local known-key
GPG signature and author-matching DCO were separately checked; the GPG key-trust
warning is retained. Original verification log SHA-256
`8d4ce8d9a5ac7fea564d792a7f3f9b838e3d9398ebe054980b118691c0b99c05`. That reconciles #167's scoped merged
component only; no earlier host/native receipt is rebound to this document.

The working read-only audit is separate from this clean candidate audit. Manual
web lookup cache misses were resolved using official primary URLs and bounded
immutable HTTPS source with exact hashes; they are no native failure/result.
No new behavior tests, focused race/fuzz claim, native C compilation, installed
credential/ABI/exec witness, new history implementation/runtime capacity or native
execution occurred. COWN-01–12 are test requirements, not executed results. All
prior failed/skipped/partial evidence, candidate-specific host receipts and broader
acceptance limitations remain authoritative and unchanged.
