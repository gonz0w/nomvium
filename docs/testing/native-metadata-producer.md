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
negative test with retained compiler stderr and no object; on an actual OpenBSD/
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
