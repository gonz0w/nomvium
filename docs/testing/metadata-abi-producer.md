# Inert metadata ABI producer prerequisite

Scope: [#147](https://github.com/gonz0w/nomvium/issues/147), under
[#55](https://github.com/gonz0w/nomvium/issues/55). LIMIT-02/LIMIT-04–LIMIT-05 /
CONTROL-03 / PROBE-08 / M1-01 / M1-09 follow the reviewed
[constructor packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md),
[capability Test Design](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md) and authorized
isolated M1 research. Command-receipt PR #146 merged as
`f855d97037fb44a18e67a4dd318c4ed0173b53d2`; metadata source PR #144 remains
uncompiled and unexecuted on OpenBSD.

This component supplies [unwired native-only source](../../tools/native/stop-metadata-abi-native.c),
a [shared C formatter](../../tools/native/stop-metadata-abi.h),
[portable fixture](../../tools/native/stop-metadata-abi-test.c),
[pure Go reader/value checker](../../tools/unbound-build/metadata_abi.go),
[reader regressions/fuzz](../../tools/unbound-build/metadata_abi_test.go) and
[owned host interoperation checks](../../tools/unbound-build/metadata_abi_producer_test.go).
**The native ABI source has not been compiled or executed on OpenBSD.**
This is the metadata layout/typedef/selector subset, not complete native ABI,
ownership, constructor, confinement or resource-profile acceptance.

## Exact private grammar

Issue #147 fixed the grammar before coding and clarified typedef names before
candidate freeze. The first working compile caught a PID_SIGNED name collision
between typedef and member facts; the corrected typedef keys contain `_T_`.
The working failure remains distinct; no committed/native ABI receipt used that
ambiguous draft. All 68 keys below are unique.

A batch has exactly 68 canonical ASCII lines in fixed key order. Every line is:

```text
NV_STOP_META_ABI<TAB>1<TAB>KEY<TAB>VALUE<LF>
```

TAB/LF denote single bytes. Each complete line including LF is <=128 bytes;
the whole batch is <=8,192 bytes, within the reviewed helper metadata ceiling
of 64 KiB. VALUE is canonical unsigned32 decimal, no sign, padding, whitespace,
hex, exponent or fraction. Zero and UINT32_MAX remain diagnostic values;
unknown or absent data is never filled from a default. Reject partial, blank,
unknown-version/tag/key, missing, extra, duplicate or reordered records, CR/NUL/
other control/non-ASCII bytes and caps before returning a parsed result.
No raw struct, pointers, padding, hash banner or public protocol is exported.

First 14 keys, in order:

```text
CHAR_BITS INT_BITS PID_T_BITS PID_T_SIGNED UID_T_BITS UID_T_SIGNED
GID_T_BITS GID_T_SIGNED CTL_KERN KERN_PROC KERN_PROC_PID
KINFO_BYTES GROUP_CAPACITY GROUP_STRIDE
```

Follow those with `PREFIX_OFFSET`, `PREFIX_BYTES`, `PREFIX_SIGNED` for every prefix
below, in exactly this order. SIGNED `1` means signed, `0` unsigned. GROUPS_BYTES
is total array bytes; GROUP_STRIDE is element bytes; GROUPS_SIGNED describes the
element, not the array. Field intervals can be reordered/noncontiguous physically;
the batch always retains this semantic key order.

| Prefix | Native member | Supported bytes | Supported signedness |
| --- | --- | --- | --- |
| PID | p_pid | 4 | 1 |
| PPID | p_ppid | 4 | 1 |
| PGID | p__pgid | 4 | 1 |
| SID | p_sid | 4 | 1 |
| RUID | p_ruid | 4 | 0 |
| EUID | p_uid | 4 | 0 |
| SUID | p_svuid | 4 | 0 |
| RGID | p_rgid | 4 | 0 |
| EGID | p_gid | 4 | 0 |
| SGID | p_svgid | 4 | 0 |
| NGROUPS | p_ngroups | 2 | 1 |
| GROUPS | p_groups | capacity × stride | 0 |
| THREAD_FLAGS | p_flag | 4 | 1 |
| PROCESS_FLAGS | p_psflags | 4 | 0 |
| EXTRA_FLAGS | p_eflag | 4 | 1 |
| TRACE_FLAGS | p_traceflag | 4 | 1 |
| PLEDGE_BITS | p_pledge | 8 | 0 |
| STATE | p_stat | 1 | 1 |

The [moving official sysctl header](https://github.com/openbsd/src/blob/master/sys/sys/sysctl.h)
is a source reference for selected field names, not an installed/pinned layout.
The [OpenBSD 7.9 sysctl manual](https://man.openbsd.org/OpenBSD-7.9/sysctl.2)
describes the process selector interface. Neither authenticates this source's
compiled layout or any actual kernel read. No moving numeric constant or offset
is stamped into the native producer as an installed fact.

## Native source and shared formatter

`nv_stop_metadata_abi_native` has no main, CLI, PID input or connected caller.
It takes installed `sizeof`, `offsetof`, typedef/member signedness, KI_NGROUPS,
array stride and CTL_KERN/KERN_PROC/KERN_PROC_PID directly from native compilation.
For signedness it assigns `-1` to initialized local typed objects/members and
tests whether the converted value is positive. It reads no process/kernel data.
Compile-time bounds prove sizes/offsets/bit counts/selectors fit their uint32
representation before narrowing; unsupported byte size, group capacity or array
shape fails compilation. A complete kinfo_proc local exists only to evaluate
typed assignments: no kernel pointer, padding, resource value or local raw byte
is serialized. No sysctl/getrlimit/ptrace/read/signal/wait/fork operation occurs.

The source's only system operation is the fixed FD1 writer after complete
formatting. A future independently bounded owner must authenticate installed
source/include closure/compiler/linker/loader/libc/artifact identity, hold and
qualify that output route, and supply completion-stop/cleanup receipts. No owner,
completion stop, compiler bootstrap or native admission is supplied here. A
foreign target is rejected; fake OpenBSD defines/headers are never used in tests.

`nv_meta_abi_run` accepts a fixed typed 68-value vector and trusted writer callback.
Its fixed key table admits no caller key/vector/command string. It formats the
whole batch in an 8,193-byte local buffer, bounds each line and makes at most one
write. Invalid facts-pointer/writer/report performs no write. The internal typed
report retains format/input classification, attempted flag, whole batch length,
actual write return and immediately captured errno. A successful full write may
retain nonzero ambient errno diagnostically; it is not rewritten as failure.
Short/zero/over-reported/invalid-negative/EINTR writes fail without retry or prefix
repair. All paths restore the caller's ambient errno. The internal report is
not a new wire record or native authentication receipt. Values themselves remain
diagnostic until separately checked; the formatter supplies no ABI authority.

## Pure syntax and independently expected values

`parseMetadataABI` requires every row and retains the original batch plus a fixed
array of all uint32 facts, including unsupported values. It returns an error and
zero result for invalid syntax; callers must retain malformed/partial originals
separately. Arrays/strings/key-table results do not alias input, another parse or
shared mutable state. It performs no I/O/native call or default lookup.

`checkMetadataABI` requires a complete separately trusted expected vector. It
reparses the private original, compares every decoded fact and public Record,
and rejects unparsed, decoded-field or coordinated line/value substitution. It
compares all 68 expected values, including supported changes of selectors/offsets.
No expected constant/layout may be copied from this batch to create authority.
Passing a self-consistent fabricated batch/expected vector cannot qualify native
ABI, provenance, installed inputs, output route or ownership.

Supported value shape requires CHAR_BITS=8, INT_BITS=32, signed32 pid_t,
unsigned32 uid_t/gid_t, positive signed32 selectors, struct bytes 1..65,536,
group capacity 1..128 and stride 4. These are research policy/reader constraints,
not observed native measurements. Selector values at different MIB levels may
equal. Every field matches the table's bytes/signedness, fits the complete struct
using overflow-safe interval arithmetic, and is disjoint from the other selected
fields. Adjacent fields and a last byte at the exact struct boundary are allowed;
overlap, unknown width/sign or missing/oversized facts fail. Other unexported
members, pointer layout, field meanings and flag/state profiles remain unqualified.

Tests use explicitly synthetic 512-byte geometry and selectors 111/222/333,
with separate shifted/reordered layouts, maximum group/struct boundaries and
unsigned diagnostic extremes. They do not compile native source or use fake
native definitions. The exact shared C formatter is compiled C99/O2/Wall/Wextra/
Werror with bounded owned host compiler/child jobs, capped separate stdout/stderr,
actual exit statuses and independently sampled PID/group absence. Existing host
exec.Cmd-based helpers do not qualify prospective native C/Go helper owners.
Foreign-source rejection is an expected negative with no object; its test skips
on actual OpenBSD/amd64 rather than claiming a foreign test there.

## Remaining native gates

Installed source/header/tool/artifact authentication, actual native compilation
and kernel/metadata-read agreement remain unrun. The packet's waitid/siginfo/wait
status/options/signal ABI, resource rlim_t/RLIMIT_NOFILE/sentinels and state/profile
flag meanings require separate exact records and qualification. Bounded fixed
helper owners, compiler bootstrap and completion-stop/cleanup precede constructor
integration. Collector/envelope/admission/export/failure/fresh-eight-arm capability,
complete #55/#22, historical EOF/SERVFAIL, native security/recovery/load/soak and
explicit personal-use acceptance remain open. Product staticcheck/govulncheck,
browser/performance and complete product security are unrun/unsupplied for this
unwired research source. No dependency, Actions, base/resolver patch, service,
deployment or live-system change; original failed/skipped evidence remains original.


## Candidate-specific portable receipt

Executed clean signed source `823081d2e619ad9eccfc6eaa5d3f3de588cefa5d`, tree `bcac5e3636f98322c0caa8b1325764c776cbe551`, resolved main base
`f855d97037fb44a18e67a4dd318c4ed0173b53d2`. Actual Conventional Commit title:
`feat(lab): add inert metadata ABI producer source`. Host `Darwin 27.0.0 arm64`, `go version go1.27.1 darwin/arm64`.
Independent SSH signature and matching author DCO checks passed before execution.
A subsequent signed receipt-only descendant must pass final clean-head verification;
this receipt binds the executed source, not native installed inputs or kernel ABI.

- `make verify` passed repository content/license/links, ShellCheck/Gitleaks,
  305 Python behavioral/regression tests, Go fmt/vet/tests and configured
  OpenBSD/amd64 Go cross-builds. Source-bound verification UTC `2026-10-12T23:26:52.717944+00:00`
  through `2026-10-12T23:28:19.212959+00:00`.
- `sh tools/go.sh test -count=1 -json -run '^TestMetadataABI' ./tools/unbound-build`
  passed 61 test/subtest entries. Exact shared C fixture compiles
  C99/O2/Wall/Wextra/Werror with synthetic layouts/typedef/selectors, actual host
  exit statuses, capped separate outputs and independent PID/group absence.
  These host owners do not qualify prospective native helper owners/bootstrap.
- `sh tools/go.sh test -count=1 -race -run '^(TestMetadataABI|TestStopMetadata|TestStopRecords)' ./tools/unbound-build`
  passed UTC `2026-10-12T23:26:50.646816+00:00` through `2026-10-12T23:27:02.245076+00:00`.
- `sh tools/go.sh test -run '^$' -fuzz '^FuzzMetadataABI$' -fuzztime=30s -parallel=2 ./tools/unbound-build`
  passed 71,991 executions, UTC `2026-10-12T23:26:49.263449+00:00` through
  `2026-10-12T23:27:30.372549+00:00`. Fuzz fixture input <=65,536 bytes; batch <=8,192;
  record <=128. Every test fact is synthetic, never an installed observation.

The initial uncommitted working check failed exit 1 because the host C compiler
rejected the duplicate PID_SIGNED enumerator. Actual compiler exit 1 and reaped/
group-absent results were observed. The retained working summary (not reconstructed
raw compiler output) has SHA-256 `3c65f604fd5d21a32f96ffc448cdb0cb76ebbe7cd5de1df1cddb2d96fe572220`; its original six source-file
copies/hashes remain ignored. Raw temporary per-test files are not retained.
The corrected working check passed before freeze; it is not substituted for the
clean candidate receipt. The native source was never compiled or run on OpenBSD.
Foreign-source rejection is a separate expected negative test with no object.

The portable suite preserves complete/max/changed facts, supported independent
layout changes, every key's malformed tokens/order/version/shape, missing rows,
overlap/overflow/width/signedness/capacity failures, original and decoded binding,
isolation/concurrency and one-write/ambient-errno/failure-prefix behavior. Actual
native header/compiler/artifact/kernel agreement, helper ownership/bootstrap,
wait/siginfo/signal/resource ABI and state/flag profiles remain unrun/unsupplied.
Constructor/FD/process/trace/eight-arm and broad native/security/recovery/load/soak/
personal acceptance stay open; product staticcheck/govulncheck and browser/
performance are not claimed. No base/resolver/service/live-system change.

Execution input SHA-256:

| Input | SHA-256 |
| --- | --- |
| `tools/native/stop-metadata-abi.h` | `e7bc85d46aa5228c6ba95a2c4bd42f59b838bf0fc87f333d73a794271cacdc0c` |
| `tools/native/stop-metadata-abi-native.c` | `e7e03e39ebb4a24726233fe638a8826a3b5fecb41299e34a63a6977022204562` |
| `tools/native/stop-metadata-abi-test.c` | `5635bb1565192192f30ad1399f408fc21959313fc38a0ae07b337a5bf2dfd511` |
| `tools/unbound-build/metadata_abi.go` | `5325b2fb0c45efa9f93c75f11b9bea114ddd159ddcae51a8395f2a102bf9c5f5` |
| `tools/unbound-build/metadata_abi_test.go` | `a4dab444210bc844b2e68690997e008f887413b875a547c531c8cf3fe0ffb0b8` |
| `tools/unbound-build/metadata_abi_producer_test.go` | `a5f5ca37664b73b546f4c23ae6f463c6b739f43afb2a76e7b8480c5fffc02771` |
| `tools/unbound-build/stop_records.go` | `40787d1cc9ce0a4633128fbe52fd8fc85297847b585faccc5c10c5069be4d066` |

Private original check-log SHA-256 (ignored paths, exact source above):

| Check | SHA-256 |
| --- | --- |
| `verify/signature` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `verify/dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify/repository` | `15bc5604e8525235fa210278326f88320c198b55c46ccc02957b856d7a36dbdb` |
| `verify/records` | `75e9a18c3e146e4fa5b9476b307bc2c1ecf4324f7aad6da55bdfd65d30aff0e0` |
| `race/tests` | `2050c3873e55b72b3e9eea4a7424320d9837dd82083e796b0faf7f52c8ec571d` |
| `fuzz/target` | `ea3fd2a0428c195f289b16eb1188e4543a22881970992426320394bbc06c44b3` |
| `checks.py` wrapper | `4672088e9c7d7b111d310091ba2fa2d0fd437c71984010dcce72e9d9c86b0db2` |
