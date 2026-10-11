# Owned startup trace collector prerequisite

Scope: [#117](https://github.com/gonz0w/nomvium/issues/117), an implementation
prerequisite of [CONTROL-02/CONTROL-03](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md)
and PROBE-07/PROBE-08/M1-09. Parent [#55](https://github.com/gonz0w/nomvium/issues/55)
retains native execution. The adapter is internal development tooling, with no CLI
caller, operator service or resolver integration yet. Tests supply synthetic native
metadata/trace-command results and exercise real disposable host helper supervision.
They do not establish OpenBSD tracing behavior or native resolver acceptance.

## Ownership and capture contract

[The adapter](../../tools/unbound-build/startup_trace.go) admits only explicit
`off`/`on` no-query diagnostic controls. Its native constructor requires OpenBSD
AMD64/root, the fixed private source/startup namespaces, exact direct launch
arguments/environment/directory, a root-owned held stderr file, and an unreaped
session leader. It independently looks up `_unbound` UID/GID. The caller must have
already authenticated the diagnostic executable, complete original/candidate trees,
configuration, native tools and matched build inputs; this adapter does not borrow
those checks from a banner or a digest supplied by a caller.

Before attachment, retain separate complete bounded `ps`, `ps -H` and parent/child
`fstat` snapshots. Check PID/parent/session, real/effective/saved IDs, groups,
confinement/trace flags, full command, four expected loopback listeners and exactly
one thread. Require trace flags zero. Match the child's regular writable FD 2 with
the parent's held descriptor: device tuple, inode, mode and access must agree;
`Stat` binds that inode to the held capture file. The native integration must still
qualify these actual observations and their temporal limitations. No post-start
FD-limit observation is inferred from `ps lim` or parent `Getrlimit`.

Create one exclusive `0700` trace directory per mode and a new empty regular `0600`
raw trace. Admit only the fixed vectors:

```text
/usr/bin/ktrace -t cui -f OWNED_FILE -p OWNED_PID
/usr/bin/ktrace -c -f OWNED_FILE
/usr/bin/kdump -H -T -n -d -x -m 128 -t cui -f OWNED_FILE
```

PID-only attachment excludes group/descendant/inheritance tracing. The
[OpenBSD 7.9 ktrace manual](https://man.openbsd.org/OpenBSD-7.9/ktrace.1) documents
these selections and file-scoped clearing. The
[kdump manual](https://man.openbsd.org/OpenBSD-7.9/kdump.1) documents full headers,
decimal numbers, suppressed translations and bounded hex display. No USER-only
filter or decoder PID/program filter discards ordinary syscall/I/O evidence.
The expected `0x80000216` flags derive from
[the base header definitions](https://github.com/openbsd/src/blob/master/sys/sys/ktrace.h):
root-set syscall/sysret/I/O/USER without inheritance. Installed-header identity and
actual flags remain native qualification inputs; a disagreement must fail.

After attachment, require the same thread, IDs/groups/profile/limits/command and
stderr routing, with exactly the expected trace flags. Scheduling state may vary.
Do not send orderly shutdown until these postconditions pass. Reserve the child
until collection/clearing completes; never call the collector after `Wait`.

## Bounds and lifecycle

The single owning controller calls `Guard` at least every 100 ms through exit.
Methods are serial, not a concurrent interface. The attachment window is strictly
less than 30 seconds/300 sampled polls, raw trace less than 8 MiB, decoded output
less than 16 MiB, stderr less than 2 MiB and metadata less than 64 KiB per snapshot.
Backward time, missing/swapped/symlinked/hard-linked artifacts, changed owners/modes,
size trips and expired windows fail. These are bounded admission/watchdog checks;
the enclosing native driver must retain its independent outer watchdog and
aggregate 128-MiB export bound.

The same window/file/size guard runs during attachment and decoder helper waits;
file-clear cleanup uses ownership guards even after a window failure.
Each fixed native helper has a one-second command deadline, strictly bounded Go
stdout/stderr writers (16 MiB/64 KiB), its own session, and retained original output
and error. Existing owned-child supervision signals the unreaped group before
`Wait`, then independently observes helper PID/group absence. Reap/absence waits
retain their separate five-/two-second cleanup bounds, with a one-second
output-pipe completion bound inside reaping; exceeding any command bound
cannot become success. At most two file-clear attempts are allowed, preserving the
first failure and any uncertain cleanup. No global `ktrace -C` or post-reap PID
mutation is allowed. A swapped namespace prevents clearing a replacement file and
returns an explicitly unproven cleanup outcome for the outer driver.

Normal `Finish` requires an owned terminal child and one canonical zero summary
before file-scoped clearing. Capture raw bytes, clear, decode, and require unchanged
raw/stderr afterward. Join the full decoded envelope and stderr with the
[existing summary/write checker](startup-summary-checker.md): owned PID/thread,
complete successful FD-2 write, exact bytes/counts/mode, no USER/utrace, and terminal
`exit(0)`. Reject explicit FD-2 close/replacement, range close, or process/thread/exec
creation that would invalidate the observed routing/ownership. This component
result still requires the outer driver's actual zero exit, child reap/absence,
path removal, source/tool postconditions and independent guest teardown.

Any failure calls `Abort` before child reaping. Early clearing can only yield a
failed result. Preserve raw/helper/partial decoder evidence; keep original raw bytes
and a separately observed changed raw snapshot on drift. The adapter removes no
evidence. The enclosing driver exports originals before deleting its owned paths;
unknown collection or cleanup cannot pass. Repeated/reordered calls cannot turn a
failed result into acceptance.

## Portable evidence and remaining native work

Candidate-specific verification is recorded below after freezing the signed clean
implementation. [Behavioral tests](../../tools/unbound-build/startup_trace_test.go)
cover both zero-summary modes, pre/post ownership/thread/profile/routing failures,
trace/decode/helper guards, changed namespaces, unsuccessful clearing/decoding,
partial writes/exit/USER disagreement and retained original drifted bytes. Real
host helper tests include nonzero exit, timeout, output caps and an unexpected
same-session descendant, all requiring independently absent PID/groups.
Bounded fuzzing covers thread and held-file routing parsers; race checks include
the existing supervisor and summary checker. Synthetic raw bytes and decoder
outcomes do not authenticate a native raw trace/decoder pair. The synthetic terminal
child is deliberately killed to exercise reservation, not used as evidence of
an orderly resolver exit.

The earlier eight native untraced controls remain authoritative in their
[separate receipt](untraced-startup-controls.md), including the original fstat
layout failure. No native execution is run or claimed for this collector candidate.
Next integrate it with the owned startup lifecycle, run fresh matched builds and
the two native traced `off`/`on` no-query arms, authenticate real descriptors/tools/
raw trace/decoder/summary, and verify all outer cleanup. Native forced-interruption
and small-guard failures, the complete post-start resource profile and overall
CONTROL-03 acceptance remain #55. Collector packet correlation/actual emission
and the serving/capability matrix remain #56/#57. Historical EOF/25/460 SERVFAIL,
recovery, backend selection, production confinement, load/soak and explicit
personal-use acceptance remain open. This work changes no resolver patch, compiler
flags, production runtime dependency or daemon installation.
