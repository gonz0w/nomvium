# Fixed native stopped-child metadata producer prerequisite

Scope: [#143](https://github.com/gonz0w/nomvium/issues/143), under
[#55](https://github.com/gonz0w/nomvium/issues/55). LIMIT-02/LIMIT-04–LIMIT-05 /
CONTROL-03 / PROBE-08 / M1-01 / M1-09 follow the
[constructor/guard packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md),
[capability Test Design](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md),
[metadata record contract](native-stop-metadata.md) and authorized isolated M1
research. Reader PR #142 merged as
`ecc20a01fb96f640b616bb3e042d7c57480647ef`.

The [native-only source](../../tools/native/stop-metadata-native.c) is an unwired
research function with no main/CLI/caller. It has **not been compiled or executed
on OpenBSD**. The [shared C engine](../../tools/native/stop-metadata-records.h),
[host C fixture](../../tools/native/stop-metadata-test.c) and
[Go behavioral tests](../../tools/unbound-build/stop_metadata_producer_test.go)
supply portable formatting/read/write checks with explicit synthetic kernel facts.
A compiled host fixture cannot authenticate native typedefs, sysctl, kernel layout,
process ownership, confinement, FD routes or helpers. No native capability passes.

## Fixed native read source

Admit only authenticated OpenBSD/amd64 inputs; foreign target source compilation
is rejected, never repaired with fake defines or replacement native headers.
The future authenticated supervisor supplies an independently owned/reserved PID
and retains its original object. The source itself grants no ownership authority.
Its compile-time checks require 8-bit bytes, 32-bit int/pid_t and PID/ID/flag/group
fields, group-count storage width 16, state width 8, pledge width 64,
positive installed KI_NGROUPS <=128, matching group-array capacity and a struct
size representable in the MIB's signed int. Width checks alone do not authenticate
signedness, constants, offsets, installed headers or the actual kernel ABI.

One zero-initialized kinfo_proc, one read-only sysctl call with exactly:

```text
CTL_KERN / KERN_PROC / KERN_PROC_PID / owned PID / sizeof(kinfo_proc) / capacity 1
```

No size-query/growth/retry, ALL/group/foreign-PID fallback, ptrace, kernel-memory
reader, signaling/waiting or getrlimit/ps-lim operation. Capture actual return and
errno immediately, preserve returned length even on failure, and map fields only
when return is zero and length exactly matches the compiled struct. Take success
PID from returned p_pid; the shared engine compares it to the independent request.
Do not echo the request as a successful observed PID. Short/zero/extra successful
length or mismatched/invalid observed identity is a structural failure, not an
invented syscall error or partial metadata record.

Map all real/effective/saved IDs in that order, actual parent/group/session and
explicit signed group count. Copy only the initialized group elements within
installed capacity; reject negative/over-capacity count before formatting.
Separately retain thread p_flag, process p_psflags, extra p_eflag and trace flags.
Explicit unsigned casts retain complete signed-field bit patterns; state retains
its raw unsigned byte and pledge its unsigned64 pattern. Diagnostic values still
need separate expected-profile qualification; do not drop unknown/high bits.

The [official header reference](https://github.com/openbsd/src/blob/master/sys/sys/sysctl.h)
identifies these field families; its moving source is not a pinned or authenticated
installed input. Native compilation, signed source/include closure, compiler/tool/
library/ABI constants/offsets and actual kernel agreement remain future gates.
The full kernel struct contains other fields, but this adapter interprets/exports
only the reviewed metadata subset. Unused pointer/resource fields remain private
stack data; no raw kernel struct/account database is serialized or logged, and no
resource-profile observation is qualified by this operation.

## Shared read, format and write contract

Internal callbacks and facts are trusted test/native code, never external inputs.
`nv_meta_run` requires a positive requested PID, installed capacity 1..128,
expected struct byte count in 1..INT_MAX, read/write callbacks and an internal
result pointer before any operation. The byte count is a scalar comparison, not
a variable allocation; native source fixes it to sizeof(kinfo_proc). Zero-initialize
the typed sample, call read exactly once and capture return/errno before formatting.

The unchanged [22-field metadata grammar](native-stop-metadata.md) is the only
wire output. Successful read requires exact returned bytes, matching positive PID,
three positive observed parent/group/session IDs and count in 0..installed capacity.
Emit every ID, count/list and unsigned flag/pledge/state losslessly, with normalized
success errno zero. Successful ambient errno is not proof of a syscall failure.
Count zero emits explicit absent-list `-`; nonzero preserves order/duplicates/zero/
maximum IDs. Never print the array beyond count or a substitute effective GID.

A read returning -1 with a positive immediate errno emits that actual reported
errno, the requested PID and all 17 subsequent fields absent. Failed read values,
even if populated by a callback, never escape as zero/default metadata. It still
returns failure after a complete diagnostic write. Missing errno, another return,
invalid input or structural success failure emits no metadata and returns failure.
Keep original actual return/errno/byte count independently; never disguise success
shape errors as syscall -1 or populate a failed record with success values.

Format the entire line in a fixed 4,097-byte stack buffer, including NUL storage;
complete output including LF remains <=4,096. Each append checks its actual format
return/remaining capacity. Then make exactly one write to fixed stdout. A short,
zero, over-reported or -1/EINTR result fails without retry, completion or another
read. Preserve any original partial bytes. FD1 authentication belongs to the future
owner; a fixed descriptor alone does not prove its held inode/access/offset route.
Return zero only when one successful read and one complete write both succeeded.

`nv_meta_result` is a typed internal observation, not a new wire/ABI/ownership
record. Its attempt flags distinguish absent operations from default numbers;
retain read return/errno/returned bytes, formatted length, write return/immediate
errno and input/read-status/read-shape/format/write fault class. On success, raw
ambient errno remains separately recorded and the wire error is normalized zero.
A write fault supersedes the fault class but cannot erase earlier read facts.
Restore entry ambient errno on every returning path, including invalid inputs and
failed formatting/writes. These fields do not qualify native calls or cleanup.

## Portable behavioral evidence and boundaries

The host fixture compiles C99/O2/Wall/Wextra/Werror with the exact shared engine,
not native source/headers. Synthetic reads set a fixed foreign 512-byte layout,
PID/parent/account/flags/state; those values never establish installed facts.
Cases cover complete zero groups, independently distinct observed IDs/PIDs, maximum
unsigned fields, ordered duplicate groups
and 128-group capacity, post-attach trace patterns, root diagnostic values, failed
reads with populated garbage, missing errno/bad return, zero/short/extra returned
length, wrong/zero PID/parent/group/session, negative/over-capacity count, invalid
inputs/missing callbacks and short/zero/over-reported/EINTR writes. The fixture
asserts sample initialization, exactly one read/at-most-one write, actual retained
callback returns/errno/byte counts/fault class and ambient restoration. Partial
real host writes remain partial, not reconstructed records.

Go independently parses original stdout through the merged reader and checks
separate profile expectations. Stderr is separately held/capped and must remain
empty for the shared-engine cases. Every compiler/fixture child has its own bounded
private group, actual terminal status, sole reap and independent sampled PID/group
absence. Existing host test helpers bound compilation to ten seconds and each
fixture to one second, with separate reap/absence/capped-output checks. They are
portable test owners, not qualification of the different proposed native C/Go helper
supervisor or bootstrap caller. Unsupported-host source compilation is an expected
negative test with checked compiler stderr and no object; on an actual OpenBSD/
amd64 host that foreign-target check is explicitly skipped rather than claimed.

Relevant producer/reader race and bounded existing reader fuzz checks accompany
clean signed/DCO make verify evidence after freezing the candidate. The engine
formats trusted typed values and is not a new untrusted text parser. Native C
compilation, ABI/read/process/FD authentication, exact ABI/helper ownership grammar,
metadata/helper completion stops, compilation bootstrap, native helper ownership
qualification, constructor/snapshots, trace envelope/collector/caller/admission/
export/failure and a fresh eight-arm native sequence remain separate outcomes.
There is no caller or runtime migration. No dependency, Actions, base/resolver
patch, service, fixture launch or live-system change is supplied. Historical source
and native failures remain original. Full LIMIT-01/CONTROL-03/#55/#22/#56/#57/#53,
security/recovery/load/soak/backend/stability and explicit personal-use acceptance
remain open; source and portable checks do not satisfy them.

## Clean portable candidate receipt

- Executed source: `e798766f9759ac3ddefb36e3c0c0497621cf61ea`.
- Executed tree: `0b684e14a2067f9eedec5dea4324c6da922c0928`.
- Resolved main base: `ecc20a01fb96f640b616bb3e042d7c57480647ef` (merged reader PR #142).
- Actual PR title: `feat(lab): add fixed native metadata producer source`.
- Host: `Darwin 27.0.0 arm64`; `go version go1.27.1 darwin/arm64`.
- Compiler: `Apple clang version 21.0.0 (clang-2100.3.20.102)`.
- Native OpenBSD compilation/execution and metadata/helper/constructor qualification: **not run**.

Clean make verify passed content/license/links, ShellCheck/Gitleaks, 305 Python
behavioral/regression tests, Go vet/tests and configured OpenBSD/amd64 Go
cross-builds. Contributor SSH signature and matching author DCO were separately
verified. Focused
`sh tools/go.sh test -count=1 -json -run '^(TestMetadataProducer|TestStopMetadata)' ./tools/unbound-build`
passed 122 test/subtest entries. Check window `2026-10-12T22:14:25.050655+00:00`
through `2026-10-12T22:15:43.990881+00:00` UTC.

Producer/reader/shared-number-parser race checks passed
`sh tools/go.sh test -count=1 -race -run '^(TestMetadataProducer|TestStopMetadata|TestStopRecords)' ./tools/unbound-build`
from `2026-10-12T22:14:24.431041+00:00` through `2026-10-12T22:14:36.109317+00:00` UTC.
The bounded target
`sh tools/go.sh test -run '^$' -fuzz '^FuzzStopMetadata$' -fuzztime=30s -parallel=2 ./tools/unbound-build`
passed from `2026-10-12T22:14:24.190127+00:00` through `2026-10-12T22:15:04.388936+00:00` UTC with
1,280,700 executions. Fuzz inputs <=65,536 bytes; parser records <=4,096 bytes.
All account/header/state/mask/layout facts remain explicitly synthetic. Shared C
fixtures compile C99/O2/Wall/Wextra/Werror; actual host compiler/fixture exits and
independent sampled PID/group absence are checked. Native source has not been
compiled/executed on OpenBSD. The foreign-target compiler rejection is an expected
negative case, not native compilation or a new failed native receipt.

Checked input SHA-256 (native source is a foreign rejection input/source only):

| Input | SHA-256 |
| --- | --- |
| `tools/native/stop-metadata-records.h` | `b5e752995f9f2424d72ee377e799ae5e182823b5382a3e1d8990ef7dfd3dfd6e` |
| `tools/native/stop-metadata-native.c` | `2fbc65ffa3363a3e5059598efce654b168b91c3b6479b314782d56b393152841` |
| `tools/native/stop-metadata-test.c` | `89b0a8e2bb4322352ebefcf2e8e94b443474ea340c3e9bb997130d39a4e03f6b` |
| `tools/unbound-build/stop_metadata_producer_test.go` | `bf86e43e25c848e1248f210cb28d2a2bdc36e2ffe1c064770c0ba547b0e23e3c` |
| `tools/unbound-build/stop_metadata.go` | `9ecfca0515f5ba0b21454c9848d1f060dc909d3390206de954db85ffe666ebbf` |
| `tools/unbound-build/stop_metadata_test.go` | `865a484d35eebb21fa45f7f73c7b17d7dac92fff7eb88410e12e50df6d6541a6` |
| `tools/unbound-build/stop_records.go` | `40787d1cc9ce0a4633128fbe52fd8fc85297847b585faccc5c10c5069be4d066` |

Private retained check log SHA-256:

| Check | SHA-256 |
| --- | --- |
| `verify-signature` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `verify-dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify-repository` | `4486c092a0b900cc37ccf15d6403875bbe54b079b1629b6437182a4b110088aa` |
| `verify-records` | `2545e7a0263500749b35c466bbf497ee9c4bc406169897b4835a840fd682ad97` |
| `race-tests` | `6668f9cd622dc5bde075ebc52d1a85cd03bc91bb61822bc474379293c2cd3dbb` |
| `fuzz-target` | `c89017e6f5f640040c3c477377e86867f94ef6d1ebea793f2ace2a0780d355e8` |

The initial uncommitted focused tests passed; they are working-file checks, not
this signed source-bound receipt. The shared-engine host run supplies no native original; the expected foreign
compile rejection was checked separately. No native receipt was rewritten.
Existing source-audit failures and native historical limitations remain bound to
their original candidates. A later documentation-only receipt commit changes no
executed input; final clean-head make verify, full contributor signatures/DCO and
exact head/tree/base/title are separately retained in the PR. No product
staticcheck/govulncheck, native security/ABI/process/FD/ownership, constructor,
runtime/performance or broader acceptance is claimed for this unwired research
producer source/shared engine. Removing it requires no runtime migration; no
native caller/service is connected.
