# Native stopped-child constructor and guard implementation packet

Status: Scoped research review packet; implementation and native admission pending.
Owner: Cam. Date: 2026-10-12. Tracking:
[#139](https://github.com/gonz0w/nomvium/issues/139), under
[#55](https://github.com/gonz0w/nomvium/issues/55).
Parents: [capability Test Design](NATIVE-STOP-CAPABILITY-TDD.md),
[resource-profile design](NATIVE-RESOURCE-PROFILE-TDD.md),
[M1 requirements](PRD.md) and [authorized research](README.md).

Merged [PR #138](https://github.com/gonz0w/nomvium/pull/138), canonical
`94f8610cb023541ad0e40dc7687f4dab5df0be8f`, supplies the
[fixed C producer source/shared engine](../../testing/native-stop-producer.md).
Its native C source has not been compiled or executed. The
[owned lifecycle](../../testing/owned-stop-supervisor.md) and
[record reader](../../testing/native-stop-records.md) remain portable prerequisites.
This packet fixes the next implementation boundaries for LIMIT-02/LIMIT-04–LIMIT-05 /
CONTROL-03 / PROBE-08 / M1-01 / M1-09; it supplies no constructor or native result.

## Source finding: empty supplementary groups

A read-only digest review of the pinned OpenBSD 7.9 userland archive found that
`bin/ps/print.c`'s supgid and supgrp formatters allocate an uninitialized character
buffer. Their loop writes that buffer only when p_ngroups is positive; both pass
it to string formatting after the loop. The zero-group branch therefore cannot
supply a dependable empty-group observation. This is a source finding, not an
observed installed failure or a newly authenticated kernel/base-binary result.
An empty display or a substituted effective GID cannot prove zero groups.

The existing resolver profile expects a supplementary GID, while this synthetic
producer explicitly clears all supplementary groups. Keep that distinction.
Do not weaken the resolver validator, request supgid/supgrp for this fixture,
patch base ps, broaden the producer's groups or use its own banner as independent
proof. Introduce a fixed read-only kernel metadata helper for this research scope.

The pinned ps keyword/formatting sources also establish that sess is the numeric
session-leader PID, procflags and ktrace are hexadecimal displays, and state has
additional suffixes. ps -H discards its process row and prints thread rows. A
literal T-only state check would reject the normal session/pledge/chroot suffixes;
ignoring arbitrary suffixes could conceal an unexpected profile. Parse the reviewed
suffix set and cross-check the compiled kernel state/flags instead of guessing.

The pinned libkvm implementation obtains KERN_PROC data using a six-element MIB,
including element size and capacity. Its ordinary adapter grows/retries on ENOMEM;
this fixture must use a fixed single-process capacity and fail on incomplete or
oversized results. The release sysctl manual describes that shape. Moving
[sysctl header source](https://github.com/openbsd/src/blob/master/sys/sys/sysctl.h)
shows group count and values in kinfo_proc; it is a reference, not an authenticated
installed layout. Userland src.tar.gz does not contain the requested kernel headers
or kern_exit source. The initial audit failed on that wrong archive assumption;
its partial output remains separate. The corrected audit admits userland files only.

## Reproducible source-review identity

The corrected host audit checked the original 204,451,355-byte userland archive
against SHA-256 `fb305c553059b48e8ee64539f392b783cb38a67865823f6f6a94f3b220a1268b`, streamed only the twelve files below
(each <=262,144 bytes) and checked the archive metadata unchanged. This is digest
review, not installed-key authentication. Audit-script SHA-256:
`5be0cea50fd0018d34249d95c4c6aef86327bdd7b815d2bd5da12c1d0b3f8970`. No source archive or base file was changed.

| Pinned userland file | SHA-256 |
| --- | --- |
| `bin/ps/keyword.c` | `b5cdacb06f5797fe87b00e63f82055da1bf9fe2c2860ac3e2f0dcf76c53230d0` |
| `bin/ps/print.c` | `1ca17e9d92fb04ff7185af1a7827535fcb5f236ea0c19c68283e4f50f40fc770` |
| `bin/ps/ps.1` | `00f5b8308e4bfd71caafcd8ef3f714d4862085e5f1524f9d94b973318239e6f8` |
| `bin/ps/ps.c` | `a0ce2d596650572f2343814304dd6399c054e470fbcdd31a6e2eca25b1fd10a2` |
| `lib/libc/sys/getgroups.2` | `5472d1ac3bdd24c81042e299ab77ebe6290f7e0a51645e22fc673b1cc8a5d460` |
| `lib/libc/sys/setgroups.2` | `58fbdf2e49f16c031d7b3169ea2749ef39710d547bc832714740603a39bf84b5` |
| `lib/libc/sys/sysctl.2` | `19dd0fcd0821822ce67804d13196e479f4db58f3b7b2eaf310360703cd3b1045` |
| `lib/libkvm/kvm_proc.c` | `a8cdafe5c0841b1e716bdb9e25a228cf682a5c67cb98cfd8308df234b1d6b72e` |
| `lib/libkvm/kvm_proc2.c` | `2fffc0379c7716609ba0b451efaeec12dd55e12398370dac617c066c726005a3` |
| `usr.bin/fstat/fstat.1` | `e4b5a5a3ff72d5aa591ec7876ffe997f29debada51de2b6da28c054e3d4551df` |
| `usr.bin/fstat/fstat.c` | `23ba8520610172f85bc7ad7b753c2f754b4ace75787aea119c03ae49f022869a` |
| `usr.bin/ktrace/ktrace.c` | `8cbf83c48f2976161b261e0508e551bf7d5fa753e711eceadfe359e8fe176529` |

Inspected host Go 1.27.1 source, not native runtime evidence:

| File | SHA-256 |
| --- | --- |
| `src/syscall/syscall_bsd.go` | `b772fe50da97a5a4c76e480bf4240d3fdc85a6ee87513eb8f8a785812159d263` |
| `src/syscall/syscall_openbsd.go` | `bfda3227b30cb7dd748582006812a3384c7f12d9285cb53ad869b8b405d2e407` |

## Installed inputs and bootstrap boundary

Admit only the restricted fresh OpenBSD 7.9/amd64/root fixture from the parent
packet, with signed patch/reboot receipts, revoked bootstrap access and independent
VM ownership. No native capability runs during source/tool preparation.
Reauthenticate the pinned source archive with the installed release verification
key. Retain per-file hashes, installed include closure and actual compiler/linker/
loader/libc/Go/ps/fstat/ktrace/kdump identities. Hash account-input identities privately;
export only the existing _unbound UID/GID facts needed for this synthetic fixture,
never account databases, password material or generated credentials.

Compile the producer and the fixed metadata/helper supervisor using the guest's
base compiler, C99/O2/Wall/Wextra/Werror, fixed source vectors and private output
paths. No fake target defines, foreign headers, preloaded libraries or arbitrary
compiler flags. Compiler invocations have their own owned groups, capped logs,
30-second execution and separate five-second reap/two-second absence budgets.
The bootstrap compiler owner must satisfy those checks before its artifact can
supervise further helpers. Existing compiler receipts do not qualify a new caller;
include its actual command/ownership/cleanup results in the new candidate receipt.
Unproven bootstrap ownership fails preparation before any capability child starts.

A fixed inert ABI arm of the helper exports compiled constants, sizes, widths and
field offsets for the exact installed include closure: process/group/state/pledge/
trace fields, KI_NGROUPS, KERN_PROC/PID, waitid/siginfo and wait status, SIGSTOP/
SIGCONT/SIGKILL, Wait4 options, unsigned64 rlim_t, RLIMIT_NOFILE and all sentinels.
It reads no process resource values. Interpret flags as their complete unsigned bit
patterns, not negative signed displays. Require native compiled agreement with the
Go primitive's actual raw stop/terminal statuses; never adopt WNOWAIT through Go
Wait4. ABI facts are sealed to source/header/compiler/artifact identity and cannot
be rebound through a JSON banner or copied receipt. Missing/unknown facts fail.

The inspected pinned Go source's Sysctl facade performs a size query, allocates
that reported size and strips a trailing NUL; OpenBSD name lookup accepts a fixed
name table. It does not expose the required bounded six-element binary query.
A syscall-number constant does not qualify a raw Go syscall/libc ABI. Use base C
for this research helper; do not add an unreviewed dependency or unsafe trampoline.

## Fixed read-only metadata and helper ownership

The metadata operation uses exactly CTL_KERN/KERN_PROC/KERN_PROC_PID, the parent's
owned positive PID, sizeof the installed kinfo_proc and capacity one. Zero-initialize
storage, make one read-only sysctl call and require exactly one complete returned
structure with the requested PID. No ALL/group/foreign-PID fallback, dynamic growth,
ptrace, kernel-memory access, signaling, waiting for the capability child or limit
read is permitted. Reject negative group count or a count exceeding the installed
array capacity; do not silently truncate. Retain the count and only its initialized
values. Count zero gets an explicit absent-list value, independent of whitespace.

Review the exact private metadata/ABI/ownership record grammar in its implementation
issue before coding. The fixed field set comprises version, actual return/errno, PID/parent/group/session,
all real/effective/saved UID/GID values, explicit group count/list, complete process/
trace/pledge bits and numeric kernel state. Records are canonical ASCII, LF-terminated,
<=4 KiB each, with no pointers, padding, unknown fields or borrowed caller values.
Failed reads retain actual errno and absent metadata, never a fabricated zero count.
Successful reads normalize exported errno to zero; capture failure errno immediately.
Native helper output must fit the separate metadata cap; the producer's traced
FD-2 records retain their stricter 128-byte cap. This is a private research receipt,
not a product management or resolver protocol.

Helpers cannot recursively spawn unmanaged ps jobs to observe their own completion.
Use a narrowly fixed native C helper supervisor: one direct command child per job,
a private session, held capped stdout/stderr files, an absolute deadline and one
wait owner. For command jobs, C waitid(P_PID, owned PID, WEXITED|WNOHANG|WNOWAIT)
observes terminal state without releasing the PID. Retain siginfo PID/code/status;
clear/kill the owned group before the sole terminal waitpid and prove independent
PID/group absence. ECHILD/foreign status/uncertain reservation forbids later signals.
No any-child wait, recursive job, arbitrary executable/vector or operator PID exists.
Native waitid ABI and this different owner need separate implementation/qualification;
the capability child's merged Go Wait4 contract remains unchanged.

For metadata/ABI jobs the supervisor performs the fixed read/format operation itself,
without a command child. After complete output and its ownership receipt it raises
one SIGSTOP. For command jobs it stops only after its direct child is reaped and its
group absent. Go owns ordinary supervisors through the merged stopped-child primitive,
requires its actual completion stop, reads complete held outputs and cleans its
reserved group before its own terminal reap. Go never resumes a completed helper. Compile jobs require a separate fixed
forty-second completion owner with the same sole-wait/reservation/cleanup invariants;
they cannot run through or widen the capability primitive's ten-second deadline.
Expected supervisor SIGKILL is distinct from the command child's actual zero exit;
never flatten the two into a fictitious successful helper exit. Early helper exit,
partial completion, wrong stop, timeout or lost inner ownership fails the job.

Authenticate the supervisor's fixed source/tool/command vector, every PID and each
held output inode. Register every harness-controlled nested child before its command execution.
The [compiler bootstrap packet](NATIVE-COMPILER-BOOTSTRAP-TDD.md) proposes a
separate Go pre-exec owner, quarantined builds and full-status replay before
artifact admission. Compiler-internal descendants require qualified private-group
containment; the harness does not claim to intercept each compiler fork. Keep failed inner/
outer statuses and any unproven descendant separately; if a supervisor dies with
uncertain inner ownership, Go does not adopt/signal that inner PID. Stop the sequence
and require independent VM teardown. Complete helper ownership qualification is a
prerequisite for wiring the privileged capability constructor, not evidence supplied
by this design or by old exec.Cmd-based resolver helpers.

## Constructor and namespace contract

The constructor accepts sealed admitted research inputs and fixed internal arm
selectors only. It creates each exclusive /var/dns-lab-stop.XXXXXXXX namespace
through a held authenticated /var directory; retain descriptors and independently
check path/descriptor identity, root owner, exact 0700 mode and no symlink traversal.
Each arm has a new empty root, held empty single-link 0600 stdin/stdout/stderr,
exclusive trace and separate helper logs. Stdin is held read-only; child stdout/
stderr are write-only, with separate held read-only capture descriptors for the
parent. Do not accidentally duplicate an O_RDWR capture into a purported w route. Copy only the admitted compiled probe
into its exclusive 0700 executable file and verify the copied digest. Hold its
identity and hash as well as the empty root's inode/device. No adopted namespace,
caller path/PID/command/signal, reused child or publicly exposed mutation API.

Launch os.StartProcess with the fixed binary/root/selector vector, exact clean
PATH/LC_ALL environment, held FD0/1/2 and Setsid. The returned owned object survives
a late constructor error and must be cleaned. The sole Go Wait4 owner retains
actual raw SIGSTOP, early exit/signal, actual resume submission and terminal status.
Hash/permission/owner/link/namespace guards run before launch, after stop and around
every helper/control operation. Path checks alone do not establish an atomic
executable launch: independently bind the stopped child's text vnode to the held
probe before attachment. Unknown drift fails; no continuous root-actor protection
or cross-process atomicity is claimed for this controlled disposable guest.

## Independent stopped snapshots

Take seven complete, separately owned helper jobs before attachment, then the
same seven after attachment while the child remains stopped:

| Job | Fixed vector or operation |
| --- | --- |
| Kernel metadata | Read-only single-owned-PID operation above. |
| Identity/state | /bin/ps -ww -p PID -o pid=,ppid=,pgid=,sess=,ruid=,uid=,svuid=,rgid=,gid=,svgid=,procflags=,ktrace=,state= |
| Full command | /bin/ps -ww -p PID -o command= |
| Pledge names | /bin/ps -p PID -o pledge= |
| Thread | /bin/ps -H -p PID -o pid=,ppid=,tid= |
| Child files | /usr/bin/fstat -n -o -p PID |
| Parent files | /usr/bin/fstat -n -o -p PARENT |

The supervisor builds those vectors from its parent's owned object, never untrusted
text. Each result has exact argv, original separate stdout/stderr, actual command
terminal status and both levels of cleanup. Require complete successful output,
no stderr, exact PID/parent/group/session, one matching positive TID, all six nonroot
IDs, explicit zero group count, exact full command, stdio alone, compiled SSTOP and
required chroot/pledge flags with no tracing/debug/exit/zombie/system profile. Validate
state suffixes against the installed formatter's defined order/profile. Do not use
ps lim as a NOFILE or complete resource read.

Before attachment trace flags must be zero. Attach exactly once with the fixed
/usr/bin/ktrace -a -t cui -f RAW -p PID vector. No -g/-d/-i, recursive or inherited
trace. The post-attach snapshot must retain unchanged identity/thread/command/root/
held files and the exact authenticated compiled cui/root-set trace bits. Although
cui enables USER collection, this producer emits none; a USER record fails admission.
Do not substitute the resolver's exec.Cmd/listener/profile validator.

Bind FD0/1/2 individually to the parent's held regular inodes, numeric device tuples,
mode and access route; require the fstat size:offset observation and initial size/offset zero,
stdout still empty, no extra
numeric descriptors and no sockets/pipes/listeners. Parent close-on-exec routes differ
from the child's duplicated descriptors. Require child's text vnode to match the held
binary and root/wd vnodes to match the held empty root. fstat's root/wd rows have empty
access fields, while text/file rows carry access; parse the actual row shapes rather
than collapsing optional fields or accepting substring matches. Before attachment reject a tr row; afterward require exactly one matching held raw
trace vnode. Duplicate/deleted/unknown/contradictory child or selected route rows fail.
Unrelated bounded parent rows do not become child descriptors or replacement routes. Inode/device/mode checks do not prove byte content
by themselves; retain independent probe digest and filesystem guards.

Only after both snapshots and authorization succeed may the primitive submit its
sole SIGCONT. Recheck the same deadline/namespace immediately afterward. Normal
admission still requires the independent marker/GIO/write/getrlimit envelope and
actual zero exit. Constructor/snapshot success never substitutes for that envelope.

## Deadlines, finite work and cleanup

These are proposed functional experiment stop bounds for review, not observed
runtimes, product performance budgets or delivery dates. Never silently increase a
cap after a failure; preserve the original and review a corrected fresh candidate.

| Scope | Fixed bound |
| --- | --- |
| Go capability launch/stop/authorize/resume | Existing shared ten-second deadline; every nested job checks its remaining budget before and after execution. |
| Ordinary helper command | One-second execution, 100 non-reaping polls maximum; inner five-second reap/two-second absence, completion stop within ten seconds and outer five-second reap/two-second absence: <=17 seconds total. |
| Native compile command | Thirty-second execution, 3,000 non-reaping polls maximum; inner cleanup, completion stop within forty seconds and outer cleanup: <=47 seconds total. |
| Complete arm including collection/cleanup/decode | Ninety seconds, no new work after thirty seconds; reserve the final sixty for clear/trace-zero check, child cleanup, decoder and capture. |
| Helpers per arm | At most 32 primary jobs, including 14 snapshots, one attach, at most 10 terminal polls, one clear, one trace-zero check, one decoder and four failure/terminal/status jobs; no recursive secondary jobs. |
| Collector | Less than thirty seconds/300 sampled polls, raw <8 MiB, full decoder <16 MiB, stderr <2 MiB; each metadata/helper stream <64 KiB. |
| Guest capability command | 1,080 seconds including input admission, at most four native compile jobs, eight arms, analysis and export; phase admission checks prevent starting work without cleanup budget. |
| Host independent VM supervisor | 1,800 seconds from fixture creation through input/patch/reboot/transfer/execution/export and independent QEMU PID/group teardown; reserve 720 seconds outside the guest command for bounded preparation and teardown. |
| Aggregate export | <128 MiB including failures, originals, raw/full decode, source/input lineage and all helper/teardown receipts. |

The job count covers supervisor operations too: each primary job permits at most one
command child and one owned supervisor; at most 64 helper processes per arm, never
an uncounted ps watcher. Include ABI/compilation/preparation jobs in the guest-wide
inventory and the enclosing deadline. Measure actual counts/durations in receipts. Admission allocates at most 120 seconds
for authenticated preparation, 188 for four complete compile jobs, 720 for eight
complete arms and 52 for final analysis/export: 1,080 total. A failed preparation
job aborts before child launch; these ceilings do not predict successful runtimes.
The Go primitive's time-bounded polling is unchanged; its Wait4/absence probes are
not counted as external helper jobs or represented as a hard polling cadence.

A one-second command plus cleanup can exceed the remaining ten-second launch
budget. Check the shared deadline between every job and before SIGCONT; cleanup
still runs in its separate reserved budget. Do not convert a late successful helper
into an authorization pass. Before starting a job reserve its complete inner/outer cleanup allowance within
the active phase and enclosing deadline. The normal terminal witness is the last
counted authenticated terminal poll, sealed to the still-reserved object; its cleanup
callback verifies that reservation without launching another uncounted job.
The independent VM supervisor remains necessary if a
callback, compiler, syscall or descendant cannot be bounded locally.

Clear only the originally held trace file with the fixed file-scoped vector from
the parent collector contract. Verify zero trace flags while the target remains
reserved; retain the actual terminal witness before the sole terminal reap, group
signal errno, raw WaitStatus and independent absence. A changed raw namespace
prevents clearing its replacement. Preserve failure and stop the sequence if clear/
ownership is uncertain; do not use broad PID/group clearing as a repair.
Early terminal Wait4 or ECHILD skips every later target callback/attachment/resume/
signal; observe absence only and retain failure. Never adopt a replacement PID.
Decode immutable held artifacts only through the fixed full kdump vector; keep the
incomplete self-stop prefix separate from subsequent complete resource pairs.

## Implementation and qualification pickup

The [metadata record prerequisite](../../testing/native-stop-metadata.md), tracked
in [#141](https://github.com/gonz0w/nomvium/issues/141), fixes private grammar and
supplies portable syntax/separate value checks only. It retains thread p_flag,
process p_psflags and extra p_eflag independently; native layout/read/helper
ownership and constructor qualification remain pending.

Review/implement bounded helper ownership and authenticated metadata/ABI records
first; qualify those owners in an isolated native prerequisite before allowing a
privileged constructor to use them. Then implement constructor/namespace/snapshot
checks with portable behavioral tests. Collector/envelope/caller/export/failure
admission and the fresh parent packet's eight-arm native sequence remain separate
bounded issues. This packet closes only for its merged source review/design and
clean signed/DCO repository evidence.

Observable regressions must reject wrong/foreign/double wait/stop, lost inner/outer
ownership, helper descendant/output leak, early exit/timeout, synthetic/modified ABI,
missing/extra/truncated groups, signed trace-bit loss, wrong IDs/session/TID/state/
pledge, reused resolver profile, changed argv/executable/root/FD routes, duplicate/
deleted/extra file rows, capped jobs/bytes and late/denied resume. Use actual disposable
host lifecycle and explicitly synthetic native layouts only where portable; run
relevant race and bounded parser fuzz when implementation changes those paths.

Native admission requires fresh installed authentication, actual compiled ABI and
wait agreement, native helper owner/metadata/descriptor qualification, actual stops/
attachment/read/write/terminal outcomes, failure originals and independent inner/
outer/VM cleanup. Source review, a merged constructor or a portable test cannot
supply it. Full LIMIT-01/CONTROL-03/#55/#22/#56/#57/#53, historical EOF/25/460
SERVFAIL, backend/confinement/pressure/recovery/load/soak and explicit personal-use
acceptance remain open. No base/resolver patch, new dependency/Actions/service,
public hosting, deployment, upstream message or live-system change is supplied.

## Source-bound repository receipt

The clean signed design candidate was `83adb970f1d3acf803f6473baea2c93ca759517c`, tree
`7dc2b2656ed84cf23aeac9ea5759f7e65405027c`, resolved main base
`94f8610cb023541ad0e40dc7687f4dab5df0be8f`. Reviewed Conventional Commit title:
`docs(lab): define native stopped-child constructor guards`. Host checks ran from
`2026-10-12T21:00:46.390838+00:00` through `2026-10-12T21:02:01.757801+00:00` UTC.

Executed commands were contributor `git verify-commit` with the trusted SSH signer
list, `tools/check-dco.py` over the complete base..head range, the bounded read-only
source audit and `make verify`. Verification passed repository content/license/links,
ShellCheck/Gitleaks, 305 Python behavioral/regression tests, Go vet/tests and the
configured OpenBSD/amd64 Go cross-builds. Every contributor signature and matching
author DCO was checked separately. The later receipt-only descendant is checked
again at its clean final head; exact final head/tree/base/title and log digests are
retained in the review PR, avoiding a self-referential receipt hash.

Private check-log SHA-256 values:

| Check | SHA-256 |
| --- | --- |
| `signature-83adb970f1d3acf803f6473baea2c93ca759517c` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `source-audit` | `19b14a54d406f167f69c2e03280a77054d6fff55662038f1f242b8e3e241ab2d` |
| `verify` | `631e615913e73d6c3c6ff7145831e62657fb7efaed2533b030fe1a17b53bf681` |

The corrected source audit reproduced all twelve pinned userland file digests and
checked the original archive metadata unchanged. The earlier wrong-archive audit
failed when four kernel members were absent; it remains failed. Its partial selected
userland output is separate from the corrected passing receipt. The retained failure
summary is not reconstructed original stderr or a successful audit. No kernel/header
layout, installed source/tool or native result is inferred from those host digests.

Executed tool/build inputs are unchanged from the checked producer candidate
`95d853289fa1f58d3a5090477d42c2e667d30de9`; this is five documentation files only.
No new runtime parser, helper, ownership implementation or constructor was executed.
Previously merged portable producer/reader/race/fuzz receipts remain evidence for
their original candidates, not this packet's proposed native implementation. Native C
compilation, helper ownership/ABI/process/descriptor qualification, the constructor,
eight-arm native run, browser/performance/product security and full release/personal
acceptance are not run or supplied. Product staticcheck/govulncheck is not claimed
for a documentation-only research slice. No native fixture was launched, base file
patched, service installed or live-system setting changed.

The [command-child receipt prerequisite](../../testing/command-ownership-records.md)
in [#145](https://github.com/gonz0w/nomvium/issues/145) fixes the terminal-witness/
cleanup summary grammar and portable value checks. It supplies no wait/signal/
probe operation, actual chronology/reservation or native ABI/owner qualification.

The [inert metadata ABI prerequisite](../../testing/metadata-abi-producer.md)
in [#147](https://github.com/gonz0w/nomvium/issues/147) supplies unwired compiled
metadata layout/typedef/selector source and shared portable codecs only. Native
compilation/full ABI/installed inputs/helper ownership/constructor remain pending.

The [inert wait/signal ABI prerequisite](../../testing/wait-abi-producer.md)
in [#149](https://github.com/gonz0w/nomvium/issues/149) supplies unwired typedef/
siginfo layout/constants and four local raw/decoded macro samples. Shared C/Go
checks use synthetic facts. Installed/native actual Go status agreement, resource
ABI/sentinels, state/profile meanings, owners/bootstrap and constructor remain open.

The [inert resource ABI prerequisite](../../testing/resource-abi-producer.md)
in [#151](https://github.com/gonz0w/nomvium/issues/151) supplies unwired compiled
rlim_t/NOFILE/struct/sentinel source and lossless shared C/Go codec checks only.
Portable facts are synthetic; native compile/installed/kernel/read agreement,
state/profile meanings, owners/bootstrap and constructor remain open.

The [stopped-profile meaning review](../../research/native-stopped-profile-meanings.md)
in [#153](https://github.com/gonz0w/nomvium/issues/153) qualifies the next design
boundary: separate flag families, consumed-stop bookkeeping, pledge/unveil lock,
credential history and exact ps/trace presentation. Its immutable reference-source
findings do not select installed masks or a state string; native source/read
agreement and independently bounded owners remain prerequisites.

The [terminal cleanup step](../../testing/command-terminal-engine.md) in
[#155](https://github.com/gonz0w/nomvium/issues/155) implements fixed callback
sequencing only. Synthetic observation/guard/cleanup tests supply no native adapter,
reservation, deadlines, complete supervisor/bootstrap or constructor qualification.

The [fixed terminal syscall adapters](../../testing/command-terminal-adapters.md)
in [#157](https://github.com/gonz0w/nomvium/issues/157) supply unwired native source
and shared synthetic argument/mapping checks. Actual installed compilation/syscalls,
private reservation/guards, helper/bootstrap and constructor qualification remain open.

The [compiler bootstrap ownership packet](NATIVE-COMPILER-BOOTSTRAP-TDD.md),
tracked in [#159](https://github.com/gonz0w/nomvium/issues/159), resolves the proposed
preparation sequence for review. Its separate provisional event owner cannot
supply full signed C command receipts; native implementation/qualification and
artifact admission remain unrun.
