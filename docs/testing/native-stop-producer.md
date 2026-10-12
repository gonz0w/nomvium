# Synthetic stopped-child C producer prerequisite

Scope: [#137](https://github.com/gonz0w/nomvium/issues/137), under
[#55](https://github.com/gonz0w/nomvium/issues/55). Requirements LIMIT-02/LIMIT-04–LIMIT-05 /
CONTROL-03 / PROBE-08 / M1-01 / M1-09 follow the reviewed
[native capability Test Design](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md) and
[merged record contract](native-stop-records.md), merged as
`81bf439c787741bf622246ac2963d7809f68bac1` in
[PR #136](https://github.com/gonz0w/nomvium/pull/136).

This internal research component supplies
[native-only C source](../../tools/native/stop-capability-probe.c) and a
[shared C phase/format engine](../../tools/native/stop-capability-records.h).
There is no Go native constructor, native compilation/execution, installed input
admission, metadata collector or authenticated trace result. Native source cannot
compile on a foreign target; portable checks compile only the shared engine and
[explicit host fixture](../../tools/native/stop-capability-test.c). Do not define
fake OpenBSD macros or substitute host headers to claim native compilation.

## Fixed native source boundary

The prospective constructor passes exactly the fixed root path and one internal
selector: normal, early-zero, early-17, early-signal or interrupt. Denied attachment
and post-attach guard rejection belong to the later parent, not this C child.
The root is `/var/dns-lab-stop.XXXXXXXX/root`, where X is one of eight ASCII
alphanumeric bytes. Outer and empty root directories must be root-owned 0700.
Hold no-follow descriptors for /var, the outer directory and relative root; inspect
and enter the held empty root inode rather than checking then reopening a leaf.
The later constructor must authenticate the system /var route and owned namespace,
reserve it, independently bind executable/command/source and reject ongoing drift.
Child-side checks alone do not supply that evidence.

Require initial real/effective root, private session/group leadership and initially
empty regular root-owned 0600 writable FD 2 with one link and offset zero. The parent must bind FD 2
to its own held inode/device/access route and authenticate fixed stdin/stdout.
Resolve existing nonroot `_unbound` before chroot, close extra descriptors, clear
supplementary groups, set all real/effective/saved GIDs and UIDs and pledge `stdio`.
Reassert all three IDs, zero groups, PID/TID/session/group and the same pledge
before the sole stop and again after its return. The child creates no thread,
process, listener or account and changes no limits. This synthetic confinement
profile remains separate from the resolver profile.

`getthrid` supplies the actual calling-thread identity for correlation; see the
[release manual](https://man.openbsd.org/OpenBSD-7.9/getthrid.2).
The [release pledge manual](https://man.openbsd.org/OpenBSD-7.9/pledge.2) lists
identity inspection, getrlimit and nanosleep under stdio. Self-stop behavior remains
the reviewed hypothesis; no promise broadening is allowed if native testing fails.
Installed header/include/compiler/linker/libc/loader authentication and native macro
agreement are later admission requirements, not supplied by these source references.
Compile-time native source checks require unsigned 64-bit rlim_t; nonzero installed
sentinels are checked before confinement. Definitions remain unqualified until
separately authenticated. OpenBSD sentinel aliases retain their ambiguous meaning.

## Shared phase and write contract

Trusted internal callbacks isolate behavior for portable tests; no operator API,
arbitrary resource/failure/signal callback or shell execution is exposed. Normal
order is exactly one self-stop, post-resume confinement reassertion, complete BEGIN
write, exactly one in-process RLIMIT_NOFILE read, complete READ write, then zero
exit. No record/read occurs before the actual stop returns or after a rejected
reassertion/BEGIN. Early selectors terminate after initial confinement before the
stop; zero/17/SIGKILL remain actual parent-owned terminal observations.

Use the merged exact LF/TSV grammar, real PID/TID and lossless unsigned64 values.
Canonical sentinel precedence is I/C/M; it never resolves numeric aliases. Both
complete lines include LF and fit 128 bytes each; formatter truncation fails before
a write. Each record gets one FD-2 write. Short writes and EINTR are failed, never
retried or buffered into repaired records. Their retained prefix remains diagnostic
only. A read error exports its immediately captured positive errno with `-`/`-`
values and a nonzero exit; invalid callback return/error combinations fail with no
READ. Successful reads normalize exported errno to zero. The engine restores its
entry ambient errno on every returning path; actual read errno is captured before
formatting/writing. It never substitutes a zero value for a failed read.

The fixed interrupt selector writes only BEGIN, then one five-second nanosleep
without a resource read. A parent that misses interruption gets exit 17, never a
normal result; failed pauses stay failed. The future native arm must retain actual
SIGKILL, partial trace/records and independent cleanup under its enclosing watchdog.

## Portable behavior evidence and remaining acceptance

[Go regressions](../../tools/unbound-build/stop_producer_test.go) compile the exact
shared engine using base cc, C99, optimization and warning-as-error checks. Compiler
helpers have independent bounded direct-child/group ownership, capped output and
verified teardown. Each executable child uses the merged single-Wait4-owner
primitive, held files and its own session; actual host SIGSTOP, empty output before
authorization, one resume, terminal status and PID/group absence are observed.
The C fixture checks callback phase/count invariants and preserved ambient errno;
Go independently round-trips emitted bytes through the merged strict reader.

Confinement, TID 456, ABI and read callbacks in these fixtures are **synthetic**.
They cover zero/large unsigned64 values, distinct infinity, both saved classes and aliases,
failed read/invalid errno/return, short or interrupted first/second writes, rejected
stop/reassertion/ABI, a late interruption that exits 17 and a real parent interruption
that retains only BEGIN plus actual SIGKILL. A zero producer exit for ambiguous or
saved values does not satisfy separate read-value admission. The producer preserves
observations; the reader's stricter qualification remains unchanged.

An initial sandboxed host attempt could not execute ps for the owned compiler's
state inspection; it failed and its owned helpers were reaped with groups absent.
The explicitly permitted disposable host run is separate. Neither attempt supplies
native evidence. Candidate-bound clean checks and log digests follow below.

Native compilation/source/input authentication, Go constructor and independent
installed ABI/process/thread/FD guards, marker/GIO/write/getrlimit envelope, bounded
native helpers/enclosing watchdog/export, separate failure analysis and the fresh
eight-arm sequence remain later bounded reviewed issues. No existing resolver
caller/validator is weakened or wired to this child. Full LIMIT-01/CONTROL-03/#55,
#22/#56/#57/#53, historical EOF/25/460 SERVFAIL, backend/confinement/pressure/recovery/
load/soak and explicit personal-use acceptance remain open. No installed daemon/base
patch, dependency, Actions, service, deployment or live-network change is supplied.
