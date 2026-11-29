# Concrete installed-owner and memory proposal

Source direction adopted on 2026-10-21 within the approved one-shot publisher architecture.
The entry/bootstrap/updater source contract is [frozen separately](entry-updater-source-contract.md).
No native invocation, limits/security change, credential operation or deployment
is performed. The installed entrypoints remain refusing.

## Recommended owner without another privileged layer

Use the operator's qualified OpenBSD base `/bin/ksh` as the foreground parent.
Run one fixed publisher invocation directly, without backgrounding, a pipeline,
`nohup`, a user-supplied PID or a listening launcher. The shell already owns and
waits for its foreground child; P owns and reaps M and its fixed native helpers.
Require P's typed applied outcome, matching sealed durable records and ordinary
zero exit after complete nested cleanup. NoApply is not applied success. A crash,
signal, lost result or missing nested terminal receipt leaves recovery required.
Waiting for P never proves unknown grandchildren have exited.

This uses existing root-invocation authority and the existing shell, not another
privileged image or service. The exact base shell/source and direct-child wait
path still need target qualification. Only that actual foreground invocation can
report P's terminal result; P cannot manufacture it with a policy or receipt.

## Adopted exec-only native entry; installed qualification pending

Recommend one small non-setuid native entry which sets the fixed role's hard
limits, takes/validates the installation lease and then execs the pinned target
in the **same PID**. The shell still owns/waits for P; this is not another
concurrent supervisor or standing privileged layer. It introduces a root-trusted
image and fixed inherited-FD/role interface. The maintainer approved that
addition for source implementation only. It creates no root privilege for an unprivileged
caller, accepts no arbitrary executable/command and must use no shell internally.

This is concrete rather than assuming Go can set per-child resource limits:
the current `os.StartProcess` backend exposes no such pre-exec resource action.
Changing P's process-wide limits temporarily around a multithreaded fork is not
the proposed substitute. The entry also acquires the lease before P's Go runtime
and loader start, closing the otherwise unprotected pre-main upgrade window.

## Pin the installed generation through exit

Add one permanent root-protected installation lease to the appliance's existing
installation contract. The native entry takes a shared `flock` before its first installed
image/hash check through process exit; every Nomvium installer/upgrader must hold
the same file's exclusive lock before activating/replacing any profile image,
loader/library dependency, configuration or binding. Never unlink/recreate the
lock inode. Transfer only the fixed lease FD to P across the first exec; P
marks it close-on-exec before spawning M/helpers. The root-held lease is not
sent through management messages and children must not unlock or retain it.

Keep the lease intentionally until kernel exit, rather than closing it before
P's final result. The foreground parent's actual wait qualifies P's final
descriptor/memory reclamation only. P's death releases this lease even if M or
helpers survive. An updater acquiring EX must also require qualified nested
terminal evidence; otherwise activation stays blocked pending separately
authorized recovery/fencing. Neither a free flock nor P's exit proves closure
quiescence. Held descriptors, complete protected ancestry,
exact bytes/digests and installed closure checks remain required before each
exec; a pathname/hash alone is insufficient. Executables still use the approved
fixed paths. An updater stages new files separately, then waits for exclusivity.

The exec-only entry's own loader runs before it can acquire SH. It must therefore
be a separately qualified, stable bootstrap image outside this updatable closure;
its replacement requires cold maintenance with new invocations excluded. This
proposal does not claim its own pre-lock execution is pinned by a lock acquired
later. The exact bootstrap exclusion and installed-image lineage remain required
before a positive factory, rather than accepting a self-reported pathname hash.

This is a cooperating root-maintenance protocol, not mandatory filesystem
isolation. Generic package updates/in-place edits which bypass it are unsupported
inside a qualified invocation. Ordinary updates wait; uncertain invocation
cleanup blocks replacement. No updater or lock path is provisioned by this paper.
Running NSD/Unbound image lineage remains a separate profile fact; replacing a
pathname does not replace or authenticate an already-running daemon.

## Concrete memory mechanism and honest feasibility

Use inherited hard per-role `RLIMIT_DATA` and `RLIMIT_STACK`, applied by the
proposed exec-only entry before each fixed role's image executes, including P
before its Go runtime starts. Account the complete maximum overlapping
process graph, including entry/loader and required invocation-owner overhead,
plus serving-generation overlap required by the native
profile. No budget is refunded from timeout, signal request, PID absence or GC.
The entry's pre-limit loader peak needs a separate closed bound; lowering a
hard limit afterward does not retroactively bound that earlier allocation.

The retained OpenBSD source checks DATA for accessible anonymous mappings and
private writable file mappings. Read-only file mappings, stack classes and
special mappings require their own closed bounds. The installed profile must
therefore bind every executable/loader/library mapping, thread stack/cache bound,
fixed process maximum and all non-DATA mappings, counting shared pages fully for
each process as a conservative sum. Bound each stage by
`sum(DATA hard limits + separately bounded stacks + non-DATA resident mappings)`;
the maximum across overlapping stages must be at most **805306367 bytes**,
subject to the separate group ceilings in the adopted
[runtime rebaseline](publisher-runtime-rebaseline.md).
Every omitted/unknown component refuses admission. Go's `GOMEMLIMIT` may tune GC
within that envelope but is a soft runtime metric, not the enforcement proof.

No numeric positive profile is justified yet. In particular, Go's 64-MiB heap
arena reservation is not a 64-MiB RSS minimum: its initial PROT_NONE reservation
is excluded by the retained kernel's DATA admission path, and accessible heap
pages are mapped in smaller chunks. This source does not establish that two Go
processes cannot fit. It also does not establish that they do fit: allocator
metadata, native thread stacks/caches, text/libraries, helpers and serving overlap
remain in the sum. No sampled peak or logical/export byte table substitutes.

Use this approved fixed owner/lease/per-role-envelope source direction, subject
to qualification of the exact installed closure
before issuing a positive factory. Tight hard limits may
terminate an invocation; durable intent then stays blocked for recovery. If no
useful profile fits the unchanged ceiling, recommend replacing the root Go P
with a small native implementation while retaining Go M. That is a separate
implementation/trust choice, not adopted here. No further cap increase, RSS
enforcement claim from RLIMIT_RSS or new containment service is proposed. The
2026-10-22 runtime rebaseline supersedes this proposal's earlier128MiB runtime
figure; logical retained/export ceilings remain unchanged.

## Retained source support and remaining proof

The local authenticated Go1.27.3 SDK supplies `os/exec_posix.go`,
`syscall/exec_bsd.go`, `runtime/mem_bsd.go`,
`runtime/mheap.go`, `runtime/malloc.go` and `runtime/debug/garbage.go`.
Retained target `src.tar.gz`/`sys.tar.gz` supply `bin/ksh/jobs.c`, `flock(2)`,
`getrlimit(2)`, `sys/uvm/uvm_mmap.c` and `uvm_map.c`. These support mechanism
selection, not equivalence to the installed patched kernel or a positive RSS
profile. No new upstream retrieval was attempted for this proposal. The earlier
rejected NSD fetch was not retried; only retained inputs were used.

Already within the approved architecture: foreground base-shell wait, P's nested
M/helper ownership and the unchanged ceiling/cleanup requirements. The exec-only native image/FD handoff and cooperating updater obligations are
now approved for source implementation, with their maintenance and qualification
burden. No new privilege, cap increase or live action is authorized. A native root-P rewrite is the larger fallback if the
closed Go profile cannot fit; source does not yet prove that rewrite necessary.

Indispensable next inputs are the exact supported shell invocation, installed
updater/lease participation with crash-survivor blocking, stable entry bootstrap
exclusion, complete mapping/thread/process closure and hard
limit values with native failure/cleanup qualification. Those are concrete
implementation/qualification work inside this recommendation. A new wrapper,
platform containment or smaller native P would require a separate choice.
