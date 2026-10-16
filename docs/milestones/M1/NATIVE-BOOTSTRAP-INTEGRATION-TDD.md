# Complete cold native-bootstrap integration packet

Status: Reviewed for scoped disposable implementation by maintainer merge of
[PR176](https://github.com/gonz0w/nomvium/pull/176) at
`89a4e3ad92c68bd9ca3b6a511dd50fdb40f2d2fe` on 2026-10-14.
Design/source-review outcome [#175](https://github.com/gonz0w/nomvium/issues/175)
is complete. Connected implementation/native qualification remains
[#177](https://github.com/gonz0w/nomvium/issues/177), under #55/#22. Owner: Cam.
Date: 2026-10-14. Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08,
M1-01 and M1-09. Inputs: [bootstrap design](NATIVE-COMPILER-BOOTSTRAP-TDD.md),
[C supervisor contract](C-SUPERVISOR-TDD.md),
[constructor packet](NATIVE-STOP-CONSTRUCTOR-TDD.md) and
[authorized isolated research](README.md). Broader profile review #53 is unchanged.

This packet specifies the complete native integration boundary in one
review batch. Source review, fixed image/job/credential/authority contracts,
qualification/clock/inventory semantics, supporting portable accounting correction
and Test Design belong together. Implement the connected native
capability in one batch; helpers, codecs, fixtures and receipts are checklist steps.
No constructor, DNS daemon, public hosting, base patch or personal-use decision is
adopted. Approval of this packet permits only the scoped disposable bootstrap
implementation/research, not live service installation or network cutover.

## Concrete gaps at merged PR174

Canonical `0f2d6bc0aea945ab60c85adf1d45084ebca62999`, tree
`0b3f8361729481c79465aac7e8178550719c747d`, matches the reviewed coordinator tree.
It supplies a portable policy, not trusted native Check/Run/Validate/Hold producers.
The existing native C source has no main or transport for its trusted callbacks.

| Finding | Required integration change |
| --- | --- |
| C registry permits only three fixtures and supervisor replay; the reviewed packet requires separately reviewed later entries. | Review the complete fixed registry below before adding a caller or probe compiler. |
| C entry requires binding UID 0 and uses the same UID for parent files, parent authorization and child metadata/waitid. | Keep root parent/file authority separate from the independently expected child's effective UID. |
| Base compiler path uses generic single-link/private-file checks. Release installation recipes declare compiler/linker hard links. | Add a distinct authenticated installed-tool alias route, preserving strict single-link private artifacts. |
| Go diagnostic inventory deliberately ends with a failed pending case. | Require a typed native qualification result with exact expected cause/cleanup, preserving the original failure; do not accept inventory.Error=nil as qualification. |
| C event consumers reject negative event Data before full waitid observation. | Review the native signed/unsigned 32-bit representation window and preserve original 64-bit data before checked conversion. |
| Current history BEGIN requires deadline=start+exact 1/30 s; current native source sets a new deadline on entry. | Seal a shared absolute execution deadline and add the restricted v2 header contract below; never fabricate start or renew a late caller's budget. |
| Coordinator used minimum process counts as minimum primary-job counts. | Correct the portable ledger: one supervisor/command job is one primary job and two processes. Native process inventories remain independent. |
| Coordinator starts a new guest window at run(), whereas a native entry may already have spent preparation time. | Inherit the immutable entry epoch/guest deadline; never renew it at coordinator pickup. |
| Initial Go qualification precedes the first C metadata/ABI image. | Explicitly review the narrow pre-C source-attested bootstrap profile below, then require compiled/kernel agreement before C command qualification. |

The job/process correction is implemented with regression checks under the already
reviewed 32-job/64-process semantics. Other rows are the reviewed native changes. The [implementation receipt](../../testing/native-bootstrap-runtime.md)
identifies current work and missing wiring; native admission remains unfinished.

## Release-source review and installed authentication

The reviewed root [OpenBSD 7.9 release manifest](https://cdn.openbsd.org/pub/OpenBSD/7.9/SHA256.sig)
contains `src.tar.gz` and `sys.tar.gz`; the kernel archive is named `sys.tar.gz`.
The existing userland source pin alone does not contain the required kernel files.
The host-only [source review tool](../../../tools/review-bootstrap-sources.py)
checks whole archive digests/lengths before and after a streaming fixed-member
review. It extracts or executes nothing and never follows selected archive links.

Host review limits are 512 MiB compressed/archive,2 GiB expanded/archive,200,000
members,256 KiB/selected file,4 MiB selected total,32 selected names and 30 seconds per
archive. Selected duplicate/canonical aliases, nonregular/sparse/empty/oversized
members, missing files, changed content/routes/metadata and clock rollback fail.
CLI pins and selected paths are fixed; there is no caller-selected CLI digest.
These development review bounds do not alter guest/runtime/VM budgets. Results
explicitly mark installed_native_authenticated=false and native_executed=false.

Reviewed release sources establish these limited findings:

- `kern_event.c` accumulates subscribed process events into fflags, adds EOF/one-shot
  at exit, and stores wait-format exit data. A registration receipt reports its
  own error/data separately. Fast exec+exit may share an event; retain its original
  combined bits/data rather than manufacture two observations.
- `kern_exit.c` exports the original signed exit value and effective UID through
  waitid and releases the process only when WNOWAIT is absent. Signed raw event
  representation needs qualification independently from full signed si_status.
- Clang/lld installation recipes use LINKS for compiler/linker aliases. Source
  recipes do not prove the installed alias set, link count, bytes or current inode.
- The libc hash build recipe includes sha 2.c and its SHA256 interface. Prefer the
  existing base libc implementation for native held-input hashing; do not add a
  crypto library or implement a new cryptographic primitive.

These are digest-reviewed release sources, not installed-key authentication,
patched running-kernel agreement, compiled ABI or native behavior observations.
The original host audit and selected hashes are recorded in the source receipt.

Subsequent installed-file measurements exposed a generated-input trust boundary.
The [accepted provenance amendment](NATIVE-GENERATED-INPUTS-TDD.md) was adopted
for scoped disposable research in PR179. Its subsequent official construction and
patch/reboot observations remain input-artifact evidence; they do not weaken any
other native admission prerequisite. The [installed-input construction audit](../../testing/bootstrap-installed-inputs.md)
keeps generated candidates explicitly unqualified while checking direct inputs.
The moving/later sources in earlier packets remain historical reference evidence.

Before native execution the fresh restricted 7.9/amd64/root fixture must supply:

| Input family | Independently admitted facts |
| --- | --- |
| VM/base/entry | Existing reviewed base-image identity; actual independent VM owner/creation deadline; authenticated installed release key; signed base binary manifests/assets for used files; restricted guest network; fixed one-shot caller authorization and general bootstrap access revoked. |
| Patches/kernel | Full reviewed signed syspatch set, installed receipts and reboot; selected signed source-patch closure for affected kernel/headers/libc/tools; authenticated running/relinked kernel and installed objects. A relinked /bsd hash identifies this candidate, not a fabricated direct upstream signature. |
| Source/includes | Installed-key verification of signed userland/kernel archive manifests and source patches; per-file project/generated-source identities; complete admitted installed include/resource-header inventories and dependencies, with no foreign/fake target headers. |
| Tools/runtime | Actual held base compiler/linker/loader/libc/signify and pinned Go executable/toolchain/source closure, rooted in admitted signed installation/patch provenance; independently captured approved alias graph and exact installed hash/mode/owner/link facts. |
| Credentials/namespace | Private account-input digests with only _unbound UID/GID facts exported; root parent, fixed bootstrap profile and immutable expected child credentials; exclusive namespace/inodes, held routes/access/flags/links/caps and all fixed command environments. |
| Authority/bounds | Authenticated fixed entry, once-only phase/compile/job/process/export ledger and retained independent VM control; immutable actual fork/StartProcess lineage, sole wait owner and positive separate cleanup reservation. |

Observed hashes or JSON banners cannot authenticate these families. A signed
release source archive is insufficient for a patched running kernel. Missing
source-patch/include/installed-tool agreement aborts before any compiler. No base
software is patched by this project to satisfy admission.

Installed tools may have approved root-owned aliases. Authenticate every allowed
alias and any symlink route through the admitted installation graph, hold the
resolved regular inode, and detect changed targets, unexpected aliases/link counts,
modes/owners/access/bytes. No copying/chmodding base tools or global weakening of
bootstrapRoute's private-file rule. Private inputs/artifacts still require one link.

Authenticate the complete relevant `/usr/include` and installed clang resource
header trees before compilation. The fixed compiler recipes below additionally
emit dependency files during those same four compiler invocations. Validate their
bounded paths/bytes against the already admitted closure before using an artifact.
Dependency output is corroboration, not permission to learn untrusted inputs after
compilation. Include source+all project headers in the supervisor closure digest.

## Explicit pre-C qualification trust boundary

Reviewed narrow research premise: before a C image exists,
the fixed Go bootstrap uses the authenticated Go/base/kernel/header source and
standard-library bindings, parent-held root/FD mapping, child pre-stop validation,
actual parent's selected Wait 4 stop, Getpgid/Getsid and raw bounded queue observations.
This admits only fixed self-child tests and the two quarantined compiler vectors.
The source-attested Go runtime/CLOEXEC profile is not an independently observed
single-threaded C profile or a future reduced DNS-process profile.

Do not claim third-party FD/thread/group metadata that has not been read. Before
compiler Exec, the authenticated Go self-child validates exactly inherited 0/1/2,
private root, clean environment, root real/effective credentials and its known
Go-runtime descriptor rules. It invokes syscall.Exec on its fixed compiler vector;
Go runtime descriptors must be CLOEXEC from authenticated source and qualified
native behavior. No arbitrary Close loop through live runtime descriptors, raw
Go sysctl/libc trampoline, unsafe/linkname trick or precompiled unqualified C helper.

Native Go ownership/queue qualification is independent of a successful compiler.
Authenticate source/header layout/constants, compare safe Go reflection of actual
compiled types where applicable, and observe exact owned stop/receipt/event/raw
encoding/kill-before-reap/absence. First C inert qualification must later agree with
those facts; mismatch invalidates both quarantine artifacts and stops the sequence.
This exception supplies no constructor authority or generic native profile claim.

The fixture starts with root parent/profile authority. A standalone forced one-shot
SSH entry may remain after the general bootstrap shell key is replaced/revoked.
Its immutable root-owned forced command, restricted options, consumed run permit
and candidate namespace/source bind the sole research entry. No original client
command, supplied executable/environment, operator PID or arbitrary shell is used.
This is the reviewed distinction between revoked general bootstrap access and one
explicit authenticated run capability; setup/runtime policy must be reviewed and
tested before use. No key, authorized_keys or live SSH configuration is changed here.

## Complete images, fixed compiler recipes and entries

Exactly four base-compiler invocations: supervisor quarantine, fixture quarantine,
identical supervisor replay, capability-probe build. Combine inert metadata/wait/
resource/queue/clock/profile operations and native owner/main/guards in the complete
supervisor image; do not compile separate helper executables. Build the qualification
fixture as the second image. Generate the complete supervisor/probe translation
units deterministically from pinned project files; retain the exact composition
map, generated bytes and includes. A generator is preparation, not another compiler.

All compiler argv begin `/usr/bin/cc -std=c99 -O2 -Wall -Wextra -Werror` and use only
`PATH=/bin:/usr/bin:/sbin:/usr/sbin`, `LC_ALL=C`. Proposed exact suffixes:

| Compiler purpose | Fixed suffix |
| --- | --- |
| Supervisor quarantine and replay | `-MD -MF supervisor.d supervisor.c -o supervisor-replay` |
| Qualification fixture | `-MD -MF fixture.d fixture.c -o fixture` |
| Capability probe | `-MD -MF probe.d probe.c -o probe` |

The MD/MF options and their output routes are reviewed additions, not current code.
No preprocessing/dependency-only fifth invocation, supplied flags, fake defines,
foreign headers, preloads or normalization. After quarantine, exclusively relocate
supervisor-replay and supervisor.d to their held quarantine routes before replay
creates fresh outputs at the same compiler paths. Hold/open normal linker-created
inodes only after owned compiler completion and output closure; compare replay bytes
exactly through held descriptors. Missing/oversized/changed dependencies fail.

Proposed C image command registry preserves existing keys 1–4:

| Key | Fixed inner argv | Profile and expected qualification result |
| --- | --- | --- |
|1|`./fixture zero`|Ordinary; full 0/raw-zero. |
|2|`./fixture nonzero`|Ordinary; full 17 and corresponding raw value remain failed command evidence. |
|3|`./fixture alias`|Ordinary; full 256/raw-zero remains failed command evidence. |
|4|Supervisor replay compiler recipe above|Compile; full 0 plus both cleanups, then exact artifact comparison. |
|5|`./fixture negative`|Ordinary; full-1 and original native raw representation. |
|6|`./fixture minimum`|Ordinary; full INT_MIN and original raw representation. |
|7|`./fixture maximum`|Ordinary; full INT_MAX and original raw representation. |
|8|`./fixture effective-uid`|Ordinary; root real/saved UID with independently expected _unbound effective UID and full 0. |
|9|`./fixture signal`|Ordinary; intentional SIGKILL/code/raw evidence, never successful exit. |
|10|`./fixture pending`|Ordinary; expected bounded failure with no fabricated terminal observation/summary. |
|11|`./fixture pending`|Compile completion profile for full 30-second/3000-poll deadline qualification; no compiler invocation. |
|12|Capability-probe compiler recipe above|Compile; admitted supervisor prerequisite and full 0/both cleanups. |

Image-local inert ABI/clock and read-only profile selectors have no command child
and emit no NV_STOP_OWNER. They run within the existing ordinary completion owner,
perform their own fixed bounded kernel/local reads and produce existing reviewed
ABI/metadata records plus the clock record below. They cannot spawn ps/fstat watchers,
query unrelated processes, mutate limits or take over a capability target's wait.
Only actual self/parent or a separately still-owned sibling Go qualification PID
may be read through the sealed caller contract; the read does not grant ownership.

Parent C identity/file authority always expects root UID/GID/profile, independently
of child UID. Key 8's fixture uses the admitted _unbound account identity, requires
root real/saved UID and expected nonzero effective UID, changes only its own
credentials with checked base calls and exits. Its source-controlled transition
permits only initial root and that expected child effective UID during metadata
checks; terminal waitid must match the expected effective UID. No Root 0 fallback
at terminal observation. Other fixtures/compilers retain their reviewed root profile.
This is a synthetic credential test, not the reduced service-user security profile.

## Private caller capsule and native guards

Proposed C entry receives a parent-produced immutable read-only capsule on FD11.
FD3 remains closed in the supervisor parent; FD4–10 retain the existing root,
command-input/output/error, history, executable and source routes. FD11 is verified,
CLOEXEC in C and never inherited by its command. FD12 additionally holds the
actual supervisor image read-only for source/route/kernel-text-inode agreement;
it is also CLOEXEC and never inherited by the command. Command FD3 is solely the transient
CLOEXEC exec-error channel. Locally allocated queue/pipe slots are retained exactly.
The caller owns held artifacts/control files; no caller data is a source of signal
or wait authority. Verify all routes/flags/caps and actual parent identity before fork.
The entry sets and then observes its own prescribed empty signal
mask and default SIGCHLD/no-SA_NOCLDWAIT state before any fork; it changes no
parent or unrelated process state. Capsule/image descriptors and locally allocated
queue/pipe descriptors are included in the actual inherited FD inventory.

Capsule max 4 KiB, ASCII/tab/LF only, exact ordered fields, no duplicate/unknown/
optional trailing field, canonical bounded decimal and lowercase 64-hex digests:

```
NV_BOOT_CAPSULE\t1
role\tABI|PROFILE|COMMAND
job\t0..12
ordinal\t1..32
parent\tactual Go parent PID
target\tactual still-owned profile PID or -
child-euid\texpected uint32 or - for inert roles
phase\tQUALIFICATION|REPLAY|ADMITTED
exec-end-ns\tauthenticated absolute guest monotonic deadline or - for ABI
stage-end-ns\tabsolute guest monotonic deadline or - only for initial ABI
image\tSHA256
source\tcomplete source/include closure SHA256
vector\tfixed registry vector/environment SHA256 or - for inert
inputs\tinstalled input authority SHA256
namespace\theld namespace/route binding SHA256
abi\tqualified ABI SHA256 or - only for initial ABI
vm\tfresh independent VM instance/permit identity SHA256
```

This is the reviewed exact internal field order/type set; the codec alone
does not authorize native use or create a product API. Literal arrows/ranges/enum alternatives above describe
values; actual records contain one value per field and real tab/LF bytes. Parent
PID is checked against getppid; the C outer PID is always actual getpid, never a
predicted/capsule-supplied process ID. Source/route/ABI/VM digests bind independently
admitted facts and permissions, not self-issued proof. Initial ABI permits only
inert local reads of the held quarantined image and no child. COMMAND requires a
qualified ABI/clock, exact registry key, phase/source/vector and child profile.

Seal capsule facts to the same actual Go owner/root/tool/artifact/run-permit instance
before launch, then bind returned history to its actual StartProcess PID. Profile
targets come from the still-reserved owning Go object or C's actual fork return;
parent/group/session/source/profile agreement is checked through compiled bounded
kernel reads. No requested PID, banner or checksum creates a reservation.

Manifest identities use SHA256 over sorted unique ASCII rows
`relative-name\tdecimal-bytes\tlowercase-file-SHA256\n`, with no absolute/private
account names, unknown file or tab/newline ambiguity. The source closure additionally
binds the deterministic composition/dependency maps. Namespace/route identity uses
fixed registered role names and canonical observed device/inode/mode/owner/link/
access/descriptor-flag tuples; do not hash mutable output length into immutable
route identity. VM/permit/clock/phase bindings are instance-specific and retained
by the owning controller; they are not reconstructed from child output.

Actual read-only profile operations remain internal to this one qualified image;
there is no new free-form observer CLI or raw-structure/pointer export. Keep the
existing capacity-one PID metadata read unchanged. A separate fixed thread read
uses the authenticated PID|SHOW_THREADS selector and a fixed 33-entry overflow
buffer, accepts at most 32 unique positive TIDs for the same still-owned PID, and
requires exactly one for the C supervisor. A fixed BYPID file read uses a 129-entry
overflow buffer, accepts at most 128 qualified file rows and authenticates selected
fields/pseudo-descriptors through compiled kinfo_file/header agreement. Unknown
selectors/layouts/flags, incomplete results, duplicates, overflow or unrelated PID
fail; there is no dynamic growth, ALL scan or borrowed reservation. C's own local
FD checks additionally verify its actual 0/1/2, held routes/control/image and exact
queue/pipe descriptors, including CLOEXEC; command inheritance permits only the
fixed stdio and transient error channel, which must close at Exec. Record bounded
initial/final or failed profile originals and actual per-operation guard outcomes
under unchanged metadata/history/export caps. Missing independently qualified
thread/file/profile layout facts block native wiring; source-only placeholders are
not an acceptable implementation of these selectors.

Native guards must actually implement root/source/tool/header/credential/thread/
FD/signal-mask/namespace/phase/export checks before/after each operation. Use base
libc hashing and fixed read-only kernel selectors with independently compiled ABI,
fixed capacity and no growth/ALL fallback. Preserve the existing capacity-one
metadata operation; separately qualify bounded thread/FD/profile reads and their
complete inventory before any authorization. Never substitute zero-return stubs,
source-only masks or ps text for missing observations. Go and C profiles differ;
compiler descendants require their separately measured descriptor/group closure.
Unknown profile facts stop native admission, even if the packet or portable tests pass.

Positive reservation is separate from ordinary input/authorization guards. Only an
actual unreaped direct child, sole wait owner and original private group/session can
permit cleanup. ECHILD/foreign/early reap/lost reservation forbids further mutation;
Go does not signal/adopt a reported inner PID. Independent VM teardown handles escape.

## Completion transport amendment awaiting review

The [proposed complete completion publication contract](NATIVE-COMPLETION-TRANSPORT-TDD.md)
addresses the remaining typed C snapshot encoding, fixed held stdout transport,
Go reader/comparison, failure originals and native test gates as one connected
change. It is not adopted by this packet or supplied by the shared model publisher.
Explicit maintainer review precedes its new wire implementation. Existing caller
capsule/history/clock contracts and all native authority/acceptance gates remain.

## Shared clocks and evidence version

Go and C job deadlines must share the original reservation. Initial C inert clock
sampling emits one bounded canonical record within metadata 64 KiB:

```
NV_BOOT_CLOCK\t1\tactual-C-PID\tcompiled-CLOCK_MONOTONIC\treturn\terrno\tsec\tnsec\tns
```

Success means actual return 0/normalized errno 0, sec>=0, 0<=nsec<1e9 and checked
uint64 ns=sec*1e9+nsec. Failure retains actual return/errno with all time fields absent
(`-`), not fake 0. The source/image/ABI/held output and actual outer completion stop
must be authenticated before interpreting a sample. It launches no observer child.

Bracket the sample with Go monotonic before-launch/after-complete-read times. After
qualifying that both clocks use the same guest monotonic domain/rate, choose the
conservative projection `C_sample_ns + (Go_job_deadline - Go_after_read)` with checked
positive duration/overflow. Sampling delay shortens the allowance. Do not use
Go_before_launch, time-of-day, a fresh 30-second C window or an unqualified sample.
Expired mappings/rollback/unknown clock agreement fail before fork. Initial ABI has no bridge yet: only fixed inert reads run with a local one-second
C entry limit, the original ten-second Go completion envelope and unchanged phase
reservation; no command or target mutation. Later roles require the qualified
absolute bridge. Native C main
captures its actual start before capsule parsing/preparation; its exec deadline is
the separately sealed end, not start+renewed allowance. All setup/auth/polls consume
that same absolute execution budget and unchanged 100/3000 poll inventory.

Reviewed history BEGIN v2 retains v1 columns and actual start/deadline but requires
`0 < deadline-start <= fixed profile maximum`, exact capsule deadline and parent/
job/source/ABI/image/route agreement. STEP/END layouts, row/byte caps and unchanged
nineteen-column command summary remain. Existing v1 model receipts retain their
original exact-span rule and cannot qualify the new caller. Both C/Go readers and
models must agree on v2 before native use; do not fabricate an earlier start.

An exit event accepts only independently qualified 32-bit representations within
INT32_MIN..UINT32_MAX, retaining original signed 64-bit Data before checked raw
conversion. Values outside this range fail; never truncate wider values. Combined
exec/exit notes require both genuine witnesses in that one original event and exit
flags/data; never split or normalize them. Full signed waitid and later raw waitpid
must independently agree. Source findings are not permission to guess native flags.

## Qualification, counters, budgets and failures

The Go inventory remains diagnostic and keeps its intentionally failed pending
receipt. A typed native qualifier seals only original fixed mode/owner/queue/clock/
input results produced by this invocation. Pending qualifies the rejection path
only if the exact expected execution deadline/poll exhaustion, no earlier terminal
witness, positive reservation, group-kill-before-reap and independent absence are
observed. Original Error/raw/history remain failed. Unexpected early exit/cause,
foreign/lost ownership, bad guard or uncertain cleanup cannot be relabelled expected.

C negative/signal qualifications similarly preserve failed command/END/status
facts while proving only their specified behavior. A dedicated diagnostic completion
may stop after complete failed history and proven cleanup even when no summary
exists (pending). It never invents NV_STOP_OWNER or authorizes a successful command.
A qualifier validates every earlier operation/guard/witness/cause, not just END or
a known terminal value. Unexpected/partial failure aborts the sequence.

Primary jobs and processes are distinct. A provisional Go compiler job is 1/1;
a full C command job is 1/2. Inert C operations are 1/1. Existing seven Go modes are
7/7. The ten-command C qualification inventory above is 10/20. With two provisional
compiles, one inert ABI/clock job and replay/probe, the minimum main sequence is
22 primary jobs and 34 controlled helper processes, before any additional counted
profile jobs, controller/preparation activity or actual descendants. Include all
of them honestly and refuse to start without full remaining allowances. Do not
infer compiler-descendant counts from one direct child or silently change the scope
of the 32/64 counters. Controlled descendant tests record their additional processes.

Capture the immutable guest entry epoch before input parsing/authentication; pass
its guest deadline into the coordinator rather than capture a fresh 1080-second
window in run(). All preflight/setup/read time belongs to that same epoch.

Keep preparation 120 s, four complete compiles 188 s, eight-arm reserve 720 s, final 52 s,
guest 1080 s and independently owned host VM 1800 s. Qualification's compile-profile
pending test is preparation, not a fifth compiler or a borrowed compile allocation.
Every ordinary/compile-profile qualifier reserves its full 17/47-second cleanup
allowance before starting within the remaining preparation allocation. The stage
controller must reserve the whole declared native inventory and actual deadlines;
the portable minimum alone cannot qualify its larger real work. Measure full native
1 s/30 s failure duration and actual polls; no time scaling or nil-delay fake pass.

Host and guest clocks have separate domains. Host VM expiry remains enforced by
the independent host owner from VM creation. Transport one consumed bounded run
permit with actual remaining host allowance; subtract the complete bounded transfer/
entry and host teardown allowance before projecting a guest-local deadline. Require
at least 1080 s plus those external allowances at permit issuance. Projection is a
conservative guest guard, never an absolute host timestamp or substitute for actual
host teardown. Guest pauses cannot extend the host 1800-second bound. No rolling or
reissued permit, new VM deadline, artifact replay or helper allowance after failure.

Native input/source/header hashing, inert/profile reads, qualification and all
between-job time fit the same preparation 120 s. Dependency files and all failed/
original/teardown output fit the unchanged<128 MiB export ceiling and existing
history/metadata bounds. If this complete sequence cannot fit, preserve the failed
candidate/skipped stages and review a fresh corrected design; do not enlarge caps.

Escape/early-reap/uncertain status, malformed admission, guard/FD/source drift,
exec-error channel failures and containment regressions use separately bounded
fresh negative-case VMs with independent teardown. An expected failed regression
is campaign evidence, not permission to continue that failed VM into admission.
The main candidate still needs fresh positive/native qualification and exact replay.
No old kernel/artifact/clock/PID/profile receipt is rebound to a new instance.

## One implementation batch and observable Test Design

Connect native installed-input admission, deterministic
complete images/fixed entries, Go pre-exec compiler self-child, inert/typed profile/
clock reads, real C guards/credential separation, v2 binding/diagnostic qualification
and the coordinator in one batch with shared tests/docs/evidence. Supporting helper
steps are not independent PRs. Keep these acceptance boundaries:

| Native case | Required observable result |
| --- | --- |
| Missing/tampered signed source/patch/header/tool/alias/permit | No compiler or capability child; originals/failed/skipped stage and independent VM teardown. |
| Initial Go modes and pending | Actual stop/registration/event/raw alias behavior, copied source-attested profile facts, full-duration pending rejection and positive cleanup; no manufactured full signed status. |
| Inert C ABI/profile/clock | Exact compiled/source/kernel/Go agreement, fixed reads and real completion/outer cleanup; no nested command or phantom command summary. |
| C zero/nonzero/alias/negative/minimum/maximum/signal | Actual full signed/code/effective UID and original event/wait bits; exact queue flags/token/coalescing; failed cases remain failed command evidence. |
| Distinct UID | Parent/root files remain root; source-controlled child has root real/saved UID and expected nonroot effective UID; kernel waitid proves that effective UID, with no root fallback. |
| Ordinary and compile-profile pending | Genuine 1 s/30 s failure, unchanged 100/3000 shared cap, no terminal invention, complete failed history/diagnostic stop and both cleanups; actual primary/process/time/export inventories. |
| Clock/capsule/v2 failures | Same absolute deadline, shorter conservative bridge, immutable parent/actual outer binding; wrong phase/job/ABI/source/UID/route or zero/backward/late/overflowed time cannot fork/resume. |
| Owned groups/FDs/descendants | Real compiler and controlled retained descendants use the declared private group/closed descriptors; SIGKILL precedes sole waits, PID/group absent. Escapes/uncertainty stop and destroy the VM without adoption. |
| Replay/probe | Exactly four compilers, original raw quarantine status absent full fields, replay genuine full 0/both cleanups, byte-identical held supervisor/source/vector/dependencies, probe built only afterward. |
| Remaining authority | No constructor/eight-arm/collector, native DNS/recovery/security/load/soak or personal-use acceptance is inferred from this bootstrap outcome. |

Admit each compiler artifact only as a bounded held native ELF image with the
authenticated target class/machine/ABI/loader/dependency identity; digest equality
alone does not make a foreign or unexpected-loader binary admissible.

Retain exact source/tree/base/title, image/install/patch/kernel/include/tool/source/
Go/C/ABI/clock/profile/permit identities, every original raw/status/stderr/history,
actual inventories/deadlines, failed/skipped cases and independent guest/QEMU
teardown. This packet and host source review supply no such native success receipt.
