# Native stopped-child capability Test Design

Status: Reviewed scoped research packet, merged in
[PR #134](https://github.com/gonz0w/nomvium/pull/134) on 2026-10-12; this packet
supplies no native result.
Owner: Cam. Date: 2026-10-12. Tracking:
[#133](https://github.com/gonz0w/nomvium/issues/133), under
[#55](https://github.com/gonz0w/nomvium/issues/55).
Parents: [resource-profile Test Design](NATIVE-RESOURCE-PROFILE-TDD.md),
[M1 requirements](PRD.md), [research authorization](README.md) and the merged
[owned stopped-child contract](../../testing/owned-stop-supervisor.md).
The [portable record prerequisite](../../testing/native-stop-records.md), tracked
in [#135](https://github.com/gonz0w/nomvium/issues/135), fixes bounded syntax and
lossless values only. The [fixed C producer prerequisite](../../testing/native-stop-producer.md),
tracked in [#137](https://github.com/gonz0w/nomvium/issues/137), supplies native-only
source/shared engine with portable evidence. Native compilation, constructor/guards/
envelope implementation and fresh execution remain separate. The
[constructor/guard implementation packet](NATIVE-STOP-CONSTRUCTOR-TDD.md), tracked
in [#139](https://github.com/gonz0w/nomvium/issues/139), resolves the pinned ps zero-
group source problem with a fixed read-only kernel metadata helper and separately
reviewed native helper ownership; ps supgid/supgrp cannot qualify that profile.

## Question and acceptance boundary

Can the merged single-wait-owner primitive observe and retain a real stopped
OpenBSD child, authorize PID-only collection on that reduced child, resume it once,
authenticate an in-process resource read/write and clear before terminal reaping?
This is a synthetic capability prerequisite for LIMIT-02/LIMIT-04–LIMIT-05 /
CONTROL-03 / PROBE-08 / M1-01 / M1-09. It does not execute Unbound, measure its
limits, place an observer, establish production confinement or qualify LIMIT-01.

[#131](https://github.com/gonz0w/nomvium/issues/131) merged in
[PR #132](https://github.com/gonz0w/nomvium/pull/132), canonical
`083a9749d910a36c7fad5cad57ccab0b6e3a993e`. Its actual host-child tests and relevant
race checks are portable evidence. Darwin raw SIGSTOP classification and
zombie-group EPERM findings are retained; neither defines installed OpenBSD
behavior. Existing usertrace and resolver-startup receipts use different
launch/ownership/envelope contracts and cannot supply this new capability.

## Source findings and required native inputs

A read-only host review checked the pinned 204,451,355-byte OpenBSD 7.9 source
archive against SHA-256
`fb305c553059b48e8ee64539f392b783cb38a67865823f6f6a94f3b220a1268b`, streamed only the
six bounded files below into ignored review artifacts and confirmed the original
archive metadata unchanged. This is digest-based source review, not a fresh
installed-key authentication or native execution. The audit script SHA-256 is
`69f306d8f08208b6c94d0feb29a6062401e32f9089de5da75459eba0ae79796d`.

| File in release source | SHA-256 |
| --- | --- |
| `lib/libc/gen/raise.c` | `8e258c38336c8eb8dbabe37f9596c46f6a1b270d594f6638070c6f13e8fc530a` |
| `lib/libc/sys/wait.2` | `38d0862467bbf19b65a5441f168b2ab9b9315992c2359a051a9c526b6d185481` |
| `lib/libc/sys/waitid.2` | `2c0a881cf9094f365d7d821a930fa9b33fc4d41a28a52813bc52b82de17d40aa` |
| `lib/libc/sys/pledge.2` | `dd296e065c83d1db407f4dcd1be7f088c316c64edd4ac2887d447f68d8cc73db` |
| `lib/libc/sys/kill.2` | `e88ec99c38a7aafd24fe2da0f1be3d6ec9636664635d154847bc0215114dd480` |
| `lib/libc/sys/thrkill.2` | `fb3df177380608fdbef2d1a13840bb07d25bb0036db55d67fbcc86697890a019` |

The release `raise` implementation delegates to `thrkill` for the calling thread.
Use `raise(SIGSTOP)` in the synthetic single-thread C child after its final
confinement, with actual native stop/resume/return evidence required. The
[release pledge manual](https://man.openbsd.org/OpenBSD-7.9/pledge.2) documents
in-process reads including getrlimit under `stdio`. Moving
[kernel pledge source](https://github.com/openbsd/src/blob/master/sys/kern/kern_pledge.c)
distinguishes self-signaling from signaling another process. This supports a test
hypothesis; it does not authenticate the installed kernel/libc or establish that
this fixture works. Do not broaden promises if the experiment fails.

The release wait manual describes WNOHANG/WUNTRACED stopped observations; its
waitid manual describes WNOWAIT retaining a waitable child. A shared header or
moving [wait reference](https://man.openbsd.org/wait.2) is insufficient to adopt
WNOWAIT through Go Wait4. Keep the merged primitive's fixed Wait4 options and
its early-terminal reaping limitation. A future waitid/non-reaping change requires
separate ABI, ownership, cleanup and native review; no such change is in this packet.

Fresh native admission must bind the reviewed restricted image and signed patch/
reboot receipts, installed base verification key, release/architecture, compiler,
linker, libc/loader and Go toolchain. Reauthenticate the pinned source archive and
retain installed `sys/wait.h`, `sys/signal.h`, `sys/resource.h` and required include
closure digests. Compare compiled signal/options/status macros, `rlim_t` width,
RLIMIT_NOFILE and sentinel definitions against those installed inputs. A tiny
compiled native macro decoder can interpret the retained raw WaitStatus as data;
it must never wait for or signal the owned child. No host numeric constant,
manual excerpt or helper limit value replaces the native observation.

## Fixed fixture and ownership

Use one fresh disposable OpenBSD 7.9 AMD64 snapshot, 2 TCG CPUs / 2 GiB, revoked
bootstrap access and reviewed signed patches/reboot. No Internet DNS or live LAN,
DHCP, gateway or NAS access. This standalone capability opens no DNS listener,
installs no service, changes no account and patches no resolver/base software.

Separately review a fixed Go capability constructor around the merged primitive
and a small base-C probe. The constructor admits only OpenBSD/amd64/root, its
exclusive root-owned 0700 namespace, authenticated compiler/probe/native tool
identities and fixed internal arm selectors. Hold empty regular 0600 output files
with one link, bind FD 2 independently to the parent's held inode/device/access
route and provide fixed stdin/stdout handles. No shell, external PID/host/signal,
operator-selected executable/configuration or public mutation API is exposed.

The C probe looks up the existing `_unbound` identity before confinement, closes
extra descriptors, enters its empty owned chroot, clears supplementary groups,
sets real/effective/saved GID and UID to the nonroot identity and pledges `stdio`.
It creates no thread, process or listener. Its empty supplementary-group/stdio
profile is a synthetic profile, distinct from the existing resolver startup
profile; do not relax or reuse that profile's validator to accept it.

The Go constructor launches the direct child in its private session through
os.StartProcess and alone owns every positive-PID Wait4. No exec.Cmd.Wait,
background waiter, any-child wait or externally adopted process may consume its
status. Trusted bounded callbacks never wait/reap this child; metadata/trace
helpers have their own direct-child ownership and cleanup. A late constructor
error still returns the owned object and requires cleanup.

## Stop, attachment and resource envelope

The normal probe writes no capability marker or resource receipt before the one
self-stop. The parent requires actual unreaped SIGSTOP status and retains its
raw bits. Before authorizing resume, independent complete bounded ps/ps -H/fstat
samples must agree on PID/parent/session, single TID, exact executable/command,
all three UID/GID values, no supplementary groups, chroot/pledge profile, actual
stopped state, zero initial trace flags and the held regular writable FD-2 route.
Reject a log-only stop, early/root/helper snapshot or mixed sampling identity.

Attach only the owned PID using append mode on a new exclusive empty 0600 raw
trace, points `cui`, without group/descendant/inheritance tracing. Preserve the
fixed file-scoped clearing and full kdump command vectors from the
[collector contract](../../testing/startup-trace-collector.md); this fixture needs
its own typed guards/envelope. The existing adapter requires an exec.Cmd, resolver
command and four listeners: do not manufacture those observations or hand it this
child. Shared pure routing/header helpers may be reviewed separately without
weakening normal validators.

Recheck the same stopped identities, FD route and exact installed trace flags
before the authorization callback permits the sole SIGCONT. Retain successful
signal submission separately from actual continuation. Do not broaden pledge,
change limits or resume after an expired deadline, denied attach or drift.

The resumed probe reasserts unchanged confinement and writes a complete bounded
entry-begin marker on FD 2, then reads its own RLIMIT_NOFILE exactly once, records
actual return/errno and lossless soft/hard values, and writes the complete bounded
receipt before exiting zero. An error/short write stays failed; never substitute
parent/helper values, zeros or lossy numbers. Finite unsigned values and installed
native sentinel classifications must remain distinct. Review the exact ASCII
marker/receipt grammar and lossless value conversion in the implementation issue;
these are private capability records, not a new resolver/product wire protocol.

Admission begins at the first complete authenticated marker write with matching
GIO bytes, write CALL/RET count, PID/TID and held FD 2. Attachment can start while
the self-stop syscall is pending: retain that boundary prefix as incomplete and
never borrow it as a complete resource CALL/RET pair. Require the subsequent
complete successful getrlimit CALL/RET for native RLIMIT_NOFILE and the exact full
receipt write, matching stderr and raw/full decoder lineage. Pointer addresses do
not establish returned limit values. Reject later FD replacement, exec/fork/thread
creation, USER records, unknown syntax or a borrowed normal control envelope.

This one synthetic pair proves a read/authentication capability only; it is not
all nine resources, two worker checkpoints, matched resolver variants or peak use.
It adopts no limit values or production budget and changes none during the probe.

## Reviewed arm sequence and failure admission

Use fresh per-arm owned processes/files in the same fresh capability guest.
Implementation review fixes these eight arms, in order:

| Arm | Observable outcome |
| --- | --- |
| Normal first | Actual stop/attachment/resume, one complete child-owned read/write, actual zero exit and independent cleanup. |
| Early zero | Reduced child exits zero before stop; original failure retains zero status, no authorization/attachment/resume or post-reap signal. |
| Early nonzero | Same fixed pre-stop path exits 17; original failure retains 17 and no later mutation. |
| Early signal | Fixed pre-stop child raises SIGKILL; original failure retains actual signal, no core or later mutation. |
| Denied authorization | Actual stopped reduced child is deliberately denied before attachment; no SIGCONT/marker/read; cleanup retains original denial and actual terminal signal. |
| Post-attach guard rejection | Same stopped identity is attached, then a fixed trusted authorization failure denies resume; clear while reserved, no resource envelope and retain original guard failure. |
| Resumed interruption | A fixed probe variant writes only the begin marker, then a bounded five-second pause without getrlimit; parent interrupts its reserved group with SIGKILL, retaining actual signal and incomplete resource evidence. A late/missing interruption or extra receipt fails the arm. |
| Normal repeat | Fresh unchanged normal probe/inputs pass every normal criterion after the failure arms; this does not repair their originals. |

Arm selectors are fixed trusted research choices, not arbitrary failure knobs.
A successful failure-postcondition analysis is separate from the original nonzero
capability result. Check each exact trigger/stage/status, denied resume/read,
retained partial raw/decoder/stderr and independently proven cleanup. Do not apply
the existing resolver startup-failure validator, discard an unexpected error,
relax normal resource admission or rewrite the original result as success.
No postcondition analysis establishes a complete normal envelope for a failure.

Observe normal terminal state independently without waiting; clear the owned
trace file while the PID is reserved, send the primitive's fixed group cleanup
signal before its only terminal reap, and preserve the actual terminal status.
Record signal errno and actual native behavior; do not assume Darwin EPERM.
Independent PID/group absence is mandatory. Early startup terminal Wait4 can
already have reaped the leader: skip every later callback/signal, observe absence
only and retain failure. ECHILD/uncertain ownership never permits PID mutation.
The independent outer VM supervisor remains mandatory even if descendants are
unproven. Metadata samples and a final PID absence do not provide continuous proof.

## Bounds, tests and receipts

Keep the primitive's ten-second launch/stop/authorize/resume deadline and separate
five-second reap/two-second absence bounds. Trusted callbacks need bounded native
helpers; context cancellation cannot forcibly stop a callback. Helpers use fixed
vectors, one-second command deadlines, capped stdout/stderr, private sessions and
independent pre-reap group cleanup. The collector window remains less than
30 seconds/300 sampled polls, with raw <8 MiB, decoder <16 MiB, stderr <2 MiB and
metadata <64 KiB per sample. No sampled loop establishes a hard polling cadence.
Each synthetic marker/receipt write is <=128 bytes so the fixed kdump `-m 128`
display can retain every byte; larger/omitted GIO output fails exact matching.
This is stricter than the parent 2-KiB receipt ceiling. Future larger resolver
receipts require a separate reviewed decoder/byte-authentication choice before
observer implementation; do not claim truncated display authenticates them.
Complete aggregate export remains <128 MiB.

Implementation review must fix the enclosing capability command/outer watchdog
bounds and measured operation count before execution, including helper cleanup,
all eight arms, compilation and export. Do not reuse a resolver build's 10,800-second
deadline for this small fixture or silently increase caps when it fails. Retain
partial originals at a tripped cap and require reviewed correction/fresh execution.

Portable behavior tests cover real stop/resume/termination and existing supervisor
regressions, plus explicitly synthetic native identity/thread/confinement/trace/FD
routing. Reject wrong/missing/double stop, early exit/ECHILD, cancelled/late/denied
attach, native guard/namespace drift and repeated/reentrant cleanup. Parser tests
reject duplicate/unknown/oversized marker/receipt, negative/overflow/float values,
sentinel/header mismatch, wrong identity/stage and missing/failed/reordered syscall
or partial writes. Run focused race and bounded parser fuzz (<=65,536 input bytes,
30 seconds/two workers). No portable result supplies native admission.

Freeze a clean signed/DCO implementation with make verify and relevant checks.
Record exact source/tree/base/actual PR title, every transferred source/native
executable/header/compiler/tool/library identity, runtime/patch receipts, raw
WaitStatus and native C macro agreement, pre/post/terminal metadata, helper command
results, original raw/full decoder/stderr hashes and export/path cleanup. Separate
analysis rechecks original failures and unchanged normal repeats without rewriting
any bytes. Finally verify independent child/helper groups, owned paths and actual
QEMU PID/group absence. Reused/inaccessible/unknown VM identity fails admission.

## Pickup and remaining acceptance

This issue closes only for the merged review packet, authoritative Git links and
clean signed/DCO repository checks. It supplies no native capability result.
After review, scope the fixed constructor/C probe, native guards and distinct
parser/receipts as an implementation issue; then a separate fresh eight-arm native
qualification issue. Review exact header/record/helper/watchdog choices before
coding or native pickup. Resolver observer manifests/call sites, collector/caller/
export/admission, matched unchanged/diagnostic controls and full resource-profile
qualification follow only after admitted synthetic capability evidence.

LIMIT-01, full CONTROL-03/#55, packet #56, capability #57, budgets #53, historical
EOF/25/460 SERVFAIL, production confinement/backend adoption, pressure/recovery,
load/soak, M1 #22 and explicit personal-use acceptance remain open. No installed
resolver patch, new dependency, Actions workflow, service installation, public
hosting or live network change is authorized by this packet.
