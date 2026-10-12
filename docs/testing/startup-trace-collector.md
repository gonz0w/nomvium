# Owned startup trace collector prerequisite

Scope: [#117](https://github.com/gonz0w/nomvium/issues/117), an implementation
prerequisite of [CONTROL-02/CONTROL-03](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md)
and PROBE-07/PROBE-08/M1-09. Parent [#55](https://github.com/gonz0w/nomvium/issues/55)
retains native execution. The adapter is internal development tooling. The later
[native integration component](traced-startup-controls.md) adds a scoped research
CLI caller through the owned startup lifecycle; its receipt is separate. Tests supply synthetic native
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
the parent's held descriptor: device tuple, inode and mode must agree. The parent Go-held capture is writable
with close-on-exec (`we`); the child's duplicated FD 2 is writable without that bit
(`w`). Validate both access flags independently;
`Stat` binds that inode to the held capture file. The native integration must still
qualify these actual observations and their temporal limitations. No post-start
FD-limit observation is inferred from `ps lim` or parent `Getrlimit`.

Create one exclusive `0700` trace directory per mode and a new empty regular `0600`
raw trace. Admit only the fixed vectors:

```text
/usr/bin/ktrace -a -t cui -f OWNED_FILE -p OWNED_PID
/usr/bin/ktrace -c -f OWNED_FILE
/usr/bin/kdump -H -T -n -d -x -m 128 -t cui -f OWNED_FILE
```

Append mode preserves the exclusive empty capture inode. Default ktrace file
creation unlinks its input path, which can race with the collector guards; it
must not replace this owned file. Empty-file admission, private directory and
continuous inode/owner/mode/link checks remain required.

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

The single owning controller calls `Guard` between bounded native metadata
commands and while waiting for owned helpers. The native integration records its
actual sampling limitations; a 20-ms loop interval does not establish a hard
100-ms cadence while serial metadata commands run.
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

The [portable failure prerequisite](native-failure-collector.md) adds separate
fixed post-attachment triggers and `AbortFailure` capture. It retains full failed
decoder output after clear under normal retention/window/helper guards. Ordinary
`Abort`, normal `Finish` and the normal CLI/analyzers retain their existing scope;
native failure integration and independent admission remain pending.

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

## Candidate-specific portable receipt

Executed source `16f613a30ffea2fa0554b0b5aa64841ea7b9aeb8`, tree `7764286257d9e940ef321308d9188314183eb17e`, base `7e4e61bc299cbd105552734391e66ae0a2c30c17`; actual PR title
`test(dns): add owned startup trace collector`. Clean verification ran `2026-10-11T23:55:30.013894+00:00` through `2026-10-11T23:56:59.505733+00:00` (UTC).
Execution host: Darwin 27.0.0 arm64, pinned Go 1.27.1 and Python 3.14.7.
`make verify` passed repository/link/license/configuration checks, ShellCheck,
secret scanning, all 289 Python regressions, Go tests/vet and OpenBSD AMD64
cross-builds. Nine collector behavioral tests and their negative subcases passed;
real helper PID/group absence was required. Builder/summary-checker race checks
passed. `FuzzStartupTraceThreadAndRoute` ran 30 seconds with two workers and
945,548 executions without failure, capped at 65,536 total input bytes.
Cross-builds/host tests supply no native execution result.

Both implementation commits had valid trusted SSH signatures and matching author
DCO sign-offs. The implementation ancestor `dcff82a39cd39135adbc74ec08443b62274631c0`
passed its original clean checks/race/760,670 fuzz executions; final review added
bounded helper output-pipe completion and protected partial-output snapshots,
then repeated verification on the source above. Documentation-only receipt
changes preserve all executed Go inputs; the PR supplies final head/tree and fresh
clean checks separately.

| Executed check | Retained log SHA-256 |
|---|---|
| signature-16f613a30ffea2fa0554b0b5aa64841ea7b9aeb8 | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| signature-dcff82a39cd39135adbc74ec08443b62274631c0 | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| DCO | `a70e65e078c115c1c17c997b27eaab8bf7e6065b54926a05eaac0c91ccd81186` |
| make verify | `b4ae4380090be4990655970789cbac239427cc7f4e8bc9e6ffe537b6e9f8e3b2` |
| collector regressions | `2c9dd112bae35d74512310db36487ddcce24a7e7d525246c038975721fbdac1c` |
| race | `d20a3c0a0876f59b5d2598dfa37071f251711cbd7bc5209a66bc1a9186e3eed6` |
| collector fuzz | `d6d225d56671eef1a646592507f16935faefc47fd50a33bf68e507de4f685674` |

Working attempts remain separately retained in ignored `.tools/`: the initial
sandbox denied process observations, and the first directory check incorrectly
compared directory link counts after creating its child trace directory. Regular
files still require one stable link; directories retain inode/owner/mode checks.
Later incomplete negative fixtures and an aggregate helper-error omission were
corrected before freezing the clean implementation. These failed working checks
are not native evidence and do not replace historical failed resolver receipts.

| Retained working failure | SHA-256 |
|---|---|
| working-trace-tests.log | `dddb46e939781ea22d4bbab512235efcc7bf09bc08aa3ba6da0b17919b69ebd2` |
| working-trace-tests-4.log | `9edf92316cb999d1f25f91de0f61f32958b6e463d3161bbd0f28910e3e5da919` |
| working-trace-tests-5.log | `dba604e0e52a4f58edef2a6341d9915788c5d41c6d2ee90fa72d3dbb86a9cfb1` |
| working-trace-tests-6.log | `6c3e571ca1487f73eb1630d550bba53bc0b3b50744aaf8a695bc5143b029dcfa` |
