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

## Clean portable candidate receipt

- Executed source: `824d8a039b4eb487d186d9f75d011919ec8078d5`.
- Executed tree: `5742a039c7edf3c935a93414f75f45529b2f4d1f`.
- Resolved main base: `81bf439c787741bf622246ac2963d7809f68bac1` (merged record PR #136).
- Actual PR title: `feat(lab): add fixed synthetic stopped-child C producer`.
- Host: `Darwin 27.0.0 arm64`; `go version go1.27.1 darwin/arm64`.
- Compiler: `Apple clang version 21.0.0 (clang-2100.3.20.102)`; host target arm64-apple-darwin27.0.0.
- Native C compilation/execution: **not run**. Configured Go OpenBSD/amd64 cross-builds only.

Clean `make verify` passed content/license/links, ShellCheck/Gitleaks, 305 Python
behavioral/regression tests, Go vet/tests and configured OpenBSD cross-builds.
Contributor SSH signature and matching author DCO were verified separately.
Focused `sh tools/go.sh test -count=1 -json -run '^(TestStopProducer|TestStopRecords)' ./tools/unbound-build`
passed 63 test/subtest entries (19 producer, 44 reader) from `2026-10-12T20:30:44.062915+00:00`
through `2026-10-12T20:31:58.287339+00:00`. All compiler/fixture children were reaped and groups
independently absent; the producer tests require distinct stdout/FD2 paths.

Relevant `sh tools/go.sh test -count=1 -race -run '^(TestStopProducer|TestStopRecords|TestStoppedChild|TestStartup)' ./tools/unbound-build`
passed from `2026-10-12T20:30:46.044874+00:00` through `2026-10-12T20:31:08.588282+00:00`.
`sh tools/go.sh test -run '^$' -fuzz '^FuzzStopRecords$' -fuzztime=30s -parallel=2 ./tools/unbound-build`
passed from `2026-10-12T20:30:47.226580+00:00` through `2026-10-12T20:31:25.715983+00:00` with 1,590,278 executions.
Fuzz input is capped at 65,536 bytes; parser admission remains 256 bytes.
This C engine formats trusted integer observations and has no untrusted text parser.

Executed input SHA-256 (native source is retained source only):

| Input | SHA-256 |
| --- | --- |
| `tools/native/stop-capability-records.h` | `f80b69f792e617f31721ec0c0828b2ee6f248397c785da4e4d39264aff039952` |
| `tools/native/stop-capability-test.c` | `8220b7a769353cd5b92ec3da7c184fc3fb92e4300f593e01efa63f7de1d52a06` |
| `tools/native/stop-capability-probe.c` | `4fe08d102a7fda819669772095a25b477db0461641ffd3bd58eb3659b993c75a` |
| `tools/unbound-build/stop_producer_test.go` | `8be3447e2779ae5ed235bb410d6730361de89d81af530721a914eab327277219` |

Private original check log SHA-256:

| Check | SHA-256 |
| --- | --- |
| `verify-signature` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `verify-dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify-repository` | `a601bd20c1e9ee20d8a93dbc37443fccbc6218017b6e9f4ce35862f385a1c2e8` |
| `verify-records` | `ee9e85ecf32d5512b6a55de320f205549d9e38b6e2654a605505ad345ad9780a` |
| `race-tests` | `23ef408f660e5fe63337fd98a7a7fc70dc0e2fa0221924964c41c0fc0e3626b2` |
| `fuzz-target` | `e79176fb2f59f34a70bbdb9958abe8ba95b8052a4ab18a3d2328b1f73610dbd3` |

Initial sandbox refusal was an uncommitted host attempt, retained as a failed
inspection/ownership result rather than a source-bound passing receipt. Subsequent
permitted host checks and the clean signed candidate above are separate. No native
original was rewritten or promoted. A later documentation-only receipt commit
changes no executed input; final clean-head signatures/DCO and make verify are
recorded separately in the PR. No product staticcheck/govulncheck, native security,
trace/ABI/process/FD authentication, constructor or runtime/performance result is
claimed for this unwired development-only C producer prerequisite.
