# Native compiler bootstrap ownership Test Design

Status: Proposed research design for maintainer review. Scoped outcome:
[#159](https://github.com/gonz0w/nomvium/issues/159), under #55 and broader #22.
Related: [constructor packet](NATIVE-STOP-CONSTRUCTOR-TDD.md),
[capability packet](NATIVE-STOP-CAPABILITY-TDD.md),
[fixed terminal adapters](../../testing/command-terminal-adapters.md),
[command receipts](../../testing/command-ownership-records.md).
Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01, M1-09.
This is within the authorized isolated [M1 research scope](README.md).

The first C supervisor cannot own the command that compiles itself. The constructor
packet's compiler-owner requirement previously left that dependency unresolved.
This packet proposes a separate Go bootstrap owner and quarantined build stage.
It changes the proposed preparation sequence, not the admitted C command contract.
No owner implementation, native execution, artifact admission or production decision
is supplied. Review this packet before picking up its bounded implementation.

Current implementation: [bootstrap artifact admission coordinator](../../testing/bootstrap-artifact-admission.md)
under [#173](https://github.com/gonz0w/nomvium/issues/173) implements the complete
ordered policy with portable held-file/model evidence. It does not supply trusted
installed authentication, actual compiler/owner qualification, runtime wiring or
native artifact admission. The original design/receipt limitations below remain.

The proposed [complete integration packet](NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
under [#175](https://github.com/gonz0w/nomvium/issues/175) reviews the concrete
installed-source/tool-alias, image/registry, pre-C profile, credential/clock/v2
and native qualification boundary. Native wiring/execution requires its review;
the original packet and portable coordinator do not supply those missing proofs.

## Reviewed source boundary

The [OpenBSD 7.9 kqueue manual](https://man.openbsd.org/OpenBSD-7.9/kqueue.2)
describes process-exit events carrying wait-format status. Registration receipts
report errors separately; a finite relative timeout is required when collecting
an event. A queue is an observation mechanism, not a wait owner or PID reservation.

Immutable official source reference:
[21612d574e55a35b18163a15163dd95c2f2db152](https://github.com/openbsd/src/tree/21612d574e55a35b18163a15163dd95c2f2db152),
a later reference already used by the [profile meaning review](../../research/native-stopped-profile-meanings.md).
It is not authenticated installed OpenBSD 7.9 kernel/source evidence.

| Reviewed file | SHA-256 | Finding to qualify on the installed guest |
| --- | --- | --- |
| [kern_event.c](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_event.c) | `528c93b0a6727a265344019923e24a42b6e65d843d9c6f3900bfcc2055cdf8f5` | `filt_procattach` rejects an exiting target; exit detaches the note and marks EOF/one-shot, retaining wait-format data. Reading this note does not call the terminal reap path. |
| [kern_exit.c](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/kern/kern_exit.c) | `77159e412a9a679b4cb9d2d718e2178e9202416a464372f6487f1d63397c9a6c` | Non-reaping `waitid` retains signed `ps_xexit`; the terminal finish path frees the PID. Process-event notification and terminal wait ownership are separate. |
| [event.h](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/event.h) | `0bcea5f4c0e52ae2b761d6842c742dcdd8be25d4e5f330d8e8e95f4a5351eab1` | Event layout and flag families need independent installed/Go agreement; no host constants are adopted. |
| [wait.h](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/wait.h) | `51aa03831684df5e1f7ab7f72c7bf5f11b996c8ba5e84f4a835e4c8482eb0240` | Wait encoding shifts the exit value; the ordinary exit decoder selects eight bits. Encoded status cannot establish the original full signed value. |
| [sysctl.h](https://github.com/openbsd/src/blob/21612d574e55a35b18163a15163dd95c2f2db152/sys/sys/sysctl.h) | `f7b6e6f36cf847837cd415a6b7ac8a241cc53eb4dfd0ec5620dde6fa6783fbe2` | `p_xstat` is a narrow encoded value, not a substitute full signed exit witness. |

Locally checksum-pinned Go 1.27.1 sources expose Kqueue/Kevent, Getpgid/Getsid,
Wait4 and Exec through standard-library OpenBSD bindings. Kevent has a signed
64-bit Data field; its width does not recover information already lost in wait
encoding. The reviewed fork/exec implementation reports child setup errors to its
parent. Standard-library wrappers contain their own unsafe/runtime plumbing; this
proposal adds no unsafe syscall trampoline, cgo, dependency or copied ABI layout.
The receipt retains hashes for syscall_bsd.go, exec_bsd.go, exec_unix.go and amd64
zsyscall/ztypes/zerrors. Installed source/headers/libc/kernel and actual native
observations must agree before those bindings authorize a bootstrap operation.

Pinned Go review inputs (development toolchain source, not installed native ABI):

| Go 1.27.1 file | SHA-256 |
| --- | --- |
| [syscall/syscall_bsd.go](https://github.com/golang/go/blob/go1.27.1/src/syscall/syscall_bsd.go) | `b772fe50da97a5a4c76e480bf4240d3fdc85a6ee87513eb8f8a785812159d263` |
| [syscall/exec_bsd.go](https://github.com/golang/go/blob/go1.27.1/src/syscall/exec_bsd.go) | `f54afb57c5e19a670e00d76ee4f77538c700731cef252543de9f7bb2ecef9d62` |
| [syscall/zsyscall_openbsd_amd64.go](https://github.com/golang/go/blob/go1.27.1/src/syscall/zsyscall_openbsd_amd64.go) | `4c4146e8ea7db0d2ae9bec634d50660dda6ee617f36fb81fba5795d391983c08` |
| [syscall/ztypes_openbsd_amd64.go](https://github.com/golang/go/blob/go1.27.1/src/syscall/ztypes_openbsd_amd64.go) | `d5955d8e350f474de2de7e15e8989cf43ba8012e86115122e7553b9ae95c715d` |
| [syscall/zerrors_openbsd_amd64.go](https://github.com/golang/go/blob/go1.27.1/src/syscall/zerrors_openbsd_amd64.go) | `0382be781f596705553cd0576c3d6a37c885e8780d3d2976ae08139b28e1f763` |
| [syscall/exec_unix.go](https://github.com/golang/go/blob/go1.27.1/src/syscall/exec_unix.go) | `026985e8e1e9be3bf272bad3f708ba600292e09275c0071a31b67f6c7907a312` |

## Proposed stages and admission

| Stage | Authority and observable exit condition |
| --- | --- |
| Authenticate | Bind the fresh restricted guest's signed release, patches/reboot, source/include closure, base compiler/linker/loader/libc, pinned Go toolchain and transferred Go executable/source digest. Hold exclusive input/output namespace routes. No compiler starts before the independent bootstrap owner qualification below. |
| Qualify Go bootstrap owner | Use only fixed self-child research modes of the authenticated Go executable. Prove pre-exec stop/registration, event handling, reserved-group cleanup before sole terminal wait and independent absence. No C artifact is needed. Preserve actual raw events/waits, partial failures and VM teardown. |
| Quarantine builds | The qualified Go owner may run two fixed base-compiler jobs: the complete supervisor and a small fixed owner-qualification fixture. Retain every source/tool/argv/output digest and actual raw compiler status. Encoded-zero plus clean stderr and a complete artifact permits quarantine only; the full compiler exit value is unavailable here. |
| Qualify provisional C owner | Execute the quarantined supervisor only in this restricted qualification stage. Prove actual C waitid/kill/waitpid/absence, ABI agreement, guards and both ownership levels using the fixed fixture. Metadata/ABI operations perform their own reads and do not launch nested observers. No capability target/trace attachment or privileged constructor is permitted. |
| Rebuild and admit | Through the qualified C owner, repeat the identical supervisor compile with full signed waitid zero, compiled raw-status agreement, bounded outputs and both cleanups. Independently compare rebuilt bytes to the held provisional artifact. Only an exact match with complete qualification receipts admits that supervisor for later research jobs. |
| Compile capability probe | The fourth compile job uses the admitted C owner. Full signed status and ownership evidence are mandatory. Constructor/collector/export and the eight-arm native sequence still require their own implementation and admission. |

The first two compiler results are provisional even if their encoded raw value is
zero. They never become `NV_STOP_OWNER` receipts: absent siginfo/UID/code/full status
stay absent. A lost compiler status cannot be reconstructed from a digest or later
rebuild. Successful replay establishes a separate successful build with the same
bytes; it does not rewrite the bootstrap history. Tool/source authentication is a
trust premise, not proof against a malicious compiler. This research qualification
is not a reproducible-build security theorem or continuous root-actor protection.

Use identical fixed source paths, flags, clean environment and authenticated include
closure for replay. Avoid time/path-dependent generated inputs. Byte mismatch,
missing artifacts, stderr, tool drift, incomplete receipts or full-status failure
rejects admission. Do not weaken comparison, normalize differing bytes or loop until
a match. A non-reproducible toolchain requires another bounded reviewed design.

This is a proposed, explicitly limited bootstrap exception to full-status compiler
observation during quarantine. Every admitted C command, including replay, retains
the constructor's full signed-status contract. The old exec.Cmd research harness
and portable synthetic receipts provide no authority for either new owner.

## Bootstrap lifecycle and guards

Use one fixed Go self-child per job with held capped FD0/1/2 and Setsid. Before any
compiler Exec, that child enters a fixed pre-exec SIGSTOP barrier. The parent owns
its os.StartProcess result immediately, consumes only the expected owned stop and
checks actual Getpgid/Getsid equal the child PID and exclude itself. Register the
single owned PID's EVFILT_PROC/NOTE_EXIT with an explicit successful registration
receipt while still stopped. Authenticate exact expected flag/layout behavior on
the installed guest; reject extra/error/foreign events or registration failure.
Do not register after allowing the compiler to exit. Do not enable recursive
NOTE_TRACK/any-child observation or infer parenthood from an event identifier alone.

A sealed internal job selector determines the compiler vector. No operator-provided
executable, arbitrary arguments, PID, group or signal exists. Hold/authenticate the
Go child executable, base compiler and source/include/output routes before launch,
after the stop, around registration/resume and before every cleanup operation.
The stopped Go bootstrap has its own multithreaded/runtime/descriptor profile;
never reuse the single-threaded confined C capability profile to admit it. Close
bootstrap-only inherited descriptors before compiler Exec; independently qualify
the resulting compiler/descendant descriptor and group behavior.

After one authorized SIGCONT, collect only finite non-reaping process events. No
Process.Wait, Cmd.Wait or background waiter runs concurrently. The sole Wait4 owner
must not poll terminal state until the reserved group has received SIGKILL. Retain
full signed event Data and actual flags before any checked conversion; require
native qualified terminal encoding and agreement with the later exact raw Wait4.
Kill the authenticated original group while its direct child is still unreaped,
then perform the sole terminal reap and independent PID/group absence checks.
No post-reap mutation is allowed. Event deletion does not release the owner object.

A missing event, timeout or event-call error is failed evidence, not successful
completion. Cleanup may signal only while the locally owned direct child reservation,
private group and sole-wait invariants remain positively established. It must not
borrow event presence as reservation proof. ECHILD, foreign wait, early terminal
reap, unexpected waiter or uncertain group stops all later PID/group mutation;
retain failure and require independent VM teardown. A launch setup/early-stop
failure may have reaped the child; do not repair its former group using a stale PID.

Registration occurs before execution of each harness-controlled compiler/command,
not before every fork inside a trusted base compiler. Compiler subprocess creation
is controlled by authenticated compiler behavior and the fixed private group.
Qualification must demonstrate descendant containment, output closure and absence;
escaping descendants fail the stage and require VM teardown. No per-descendant PID
adoption is permitted. Unexpected subprocess behavior cannot be accepted by merely
counting one command child. This narrows the constructor's previously ambiguous
nested-registration wording without claiming interception of compiler internals.

Reserve monotonic execution and cleanup budgets before creating a child. Check
caller authorization, monotonic deadline, immutable source/tool/namespace bindings,
held output inode/device/mode/access/link count and byte caps before and after each
observation/transition. Guard denial prevents new work and authorization; cleanup
uses separately retained ownership authority only. Clock rollback, zero/overflowed
remaining budget, missing cleanup allowance or guard drift is a failed job. Bound
EINTR handling and pending polls within the same deadline; no infinite retry.

## Budgets and failures

The [constructor bounds](NATIVE-STOP-CONSTRUCTOR-TDD.md#deadlines-finite-work-and-cleanup)
remain fixed: at most four compiler jobs, thirty seconds/3,000 execution polls per
compile, complete cleanup within forty-seven seconds, 188 seconds for all four
compiles, 1,080 seconds in the guest and 1,800 seconds for the independent VM owner.
The pre-exec stop, registration, authorization and Exec consume the same compiler
execution budget; they do not add another forty-second window. Ordinary completion
owners retain ten seconds; compile completion owners retain forty seconds, without
widening the merged capability primitive. Output caps/export limits are unchanged.

Precompile Go qualification must fit the existing 120-second preparation allocation;
C qualification and all other preparation must fit the remaining phase allocations
without borrowing the eight-arm reserve. Measure complete job/process/poll/byte/time
inventories and reject starting any stage without its cleanup allowance. If the full
sequence cannot fit, preserve the failed original and review a new packet before
execution; no silent budget enlargement or extra compile retry is permitted.

No native run is claimed here. Execution stops at the earliest prerequisite failure;
keep failed/skipped stages, original raw/stderr/status, exact candidate identities
and independent guest/QEMU teardown even when no artifact is admitted.

## Required implementation and native qualification

| Observable regression | Required evidence |
| --- | --- |
| Pre-exec ordering | Fixed self-child cannot enter Exec before successful stop, identity/namespace checks, native registration receipt and sole authorized resume. Denied/late resume never launches compiler. |
| Queue semantics | Foreign identifier/filter/token, error receipt, duplicate/missing/extra event, truncated/wrong flags, data width/sign/conversion error and EINTR exhaustion fail without fabricated status. Registration of an already exiting child remains failure. |
| Status limitation | Fixed self-children exit 0, 17, 256 and negative/large signed values where native entry permits; retain actual encodings. Demonstrate ordinary decoder aliasing without claiming full signed equality. C fixture independently proves full waitid values, including nonzero values whose ordinary decoded status appears zero. |
| Reservation/cleanup | Actual group kill precedes sole terminal reap; original and retained descendants absent, output descriptors closed. Failed group signal, wrong/foreign/double wait, early reap, lost owner or ECHILD never causes later stale-target mutation. |
| Guard boundaries | Inject before/after failure at stop, registration, resume, event, kill, reap and absence; retain partial history. Swapped executable/source/root/output inode, extra link, wrong mode/access/group/session/parent and expired budget cannot authorize a job. |
| Build admission | Bootstrap raw status stays provisional; nonzero/signal/partial output, source/tool drift, C qualification failure, replay full-status failure or byte mismatch leaves the artifact quarantined and capability construction unstarted. |
| Two owner levels | Qualify separate ordinary/compile C-supervisor completion stops, inner waitid cleanup and outer Go kill-before-reap; expected outer SIGKILL never substitutes for successful inner compiler exit. No metadata/ABI job recursively spawns a watcher. |
| Containment and teardown | Controlled leaking compiler fixture exercises held descendant/output containment and all local failure paths; escaping or unproven ownership stops the sequence and independently destroys the VM. |

Next pickup is the bounded Go bootstrap event owner/self-child implementation with
portable ordering/guard tests and separately scoped installed-native qualification.
Its private receipt grammar must be reviewed before implementation; this packet
intentionally defines no new product API or detailed wire schema. Then implement
and qualify C launcher/poll history/guards and ordinary/compile completion owners.
Review fixed qualification fixtures and complete input authentication before the
native staged bootstrap run. Native meaning exporter/profile/ABI admission remains
independent. No constructor uses provisional artifacts or source-only guard results.

Closure of #159 requires only merged reviewed findings/design and source-bound
repository evidence. Full #55/#22, resource limits, historical EOF/25/460 SERVFAIL,
security/recovery/load/soak/backend and personal-use gates remain unfinished. No
base/resolver patch, new runtime dependency, Actions, service or live-system change.

## Source-bound repository receipt

The clean signed design candidate was `c3a584bb47e2940a1f57fc7d734733e495bba80d`, tree
`59b2c9d7b75c3d70e67ff850426a92f382ba0bd0`, resolved main base `575e27f95c8767a246fd43de73b82381f1e94d68`. Reviewed title:
`docs(lab): define quarantined compiler bootstrap ownership`. Checks ran from `2026-10-13T01:59:10.322807+00:00`
through `2026-10-13T02:00:36.965701+00:00` UTC on `Darwin 27.0.0 arm64` with `go version go1.27.1 darwin/arm64`.

Executed commands were full-range contributor `git verify-commit` with the trusted
SSH signer list, `tools/check-dco.py` for matching author sign-offs, the bounded
read-only source audit and `make verify`. All passed. Foundation verification
covered repository content/license/links/pins, ShellCheck/Gitleaks, 305 Python
behavioral/regression tests, Go fmt/vet/tests and configured OpenBSD/amd64 Go
cross-builds. The later receipt-only descendant receives clean final repository
verification and full-range signatures/DCO again; exact final identities and
log hashes are attached to the review PR without self-referential receipt hashes.

| Check | Private log SHA-256 |
| --- | --- |
| `signature-c3a584bb47e2940a1f57fc7d734733e495bba80d` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `source-audit` | `ea388d3535e15869e0a607449eae432004708252ffebe5a1d8e49f1df92c471d` |
| `repository` | `82d8431c47f4afc691e9c3c6dc2f3ec4207bc3e6f5034c7df0f9e4b1aeb29a5b` |

The audit checked eleven bounded inputs: five immutable later official OpenBSD
source/header files and six locally checksum-pinned Go source files, their exact
lengths/digests, documented hashes and reviewed source fragments. The audit script
SHA-256 is `8845be2fec6a11322085e36a57f91350e370ca821b32e69293791d7446640681`;
manifest SHA-256 is `c5a6c0cdd7f9cd58208d3cca6e0f4c1ff4f4299f3f026d57607a08ba21535481`.
This is source-integrity/review evidence, not an executed lifecycle or native ABI.

No unexpected working/candidate check failed. Initial web-tool cache misses for
two raw reference URLs were followed by bounded successful reads of the immutable
bytes; those lookup failures are not native test failures. Prior failed/skipped
receipts remain unchanged at their original candidate identities. Canonical PR158
was independently verified with GitHub's known official GPG public key in an
isolated ignored keyring and with the remote valid verification/author DCO; its
web-of-trust warning was retained separately from cryptographic verification.

Six documentation files changed. No owner/receipt/parser/guard/runtime code was
implemented or executed by this slice, so no new race/fuzz result or earlier
component result is claimed for it. Native Go/C compiler/bootstrap/owner/ABI/source/
status/descriptor/profile qualification, replay/artifact admission, privileged
constructor, eight-arm run, product staticcheck/govulncheck, browser/performance/
security/recovery and release/personal acceptance remain unrun. No native fixture
was launched or live system changed.

The [bootstrap event ownership prerequisite](../../testing/bootstrap-event-owner.md)
in [#161](https://github.com/gonz0w/nomvium/issues/161) supplies a separate unwired
Go primitive and typed in-memory evidence without a wire grammar. Portable/scripted
and actual Darwin self-child checks add no fixed native self-child/Exec caller,
installed authentication, native qualification or compiler/artifact admission.
