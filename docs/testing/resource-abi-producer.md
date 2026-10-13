# Inert resource ABI producer prerequisite

Tracking [#151](https://github.com/gonz0w/nomvium/issues/151), under
[#55](https://github.com/gonz0w/nomvium/issues/55). This bounded authorized M1
research component follows merged [PR #150](https://github.com/gonz0w/nomvium/pull/150),
canonical `aba7144d118a3178933a421012347822f5f5cd9c`, and the
[constructor packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md) and
[capability packet](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md).
LIMIT-02/LIMIT-04–LIMIT-05 / CONTROL-03 / PROBE-08 / M1-01 / M1-09 remain broader.
[Metadata](metadata-abi-producer.md) and [wait/signal](wait-abi-producer.md) ABI
subsets stay separately scoped; none supplies native ABI authentication.

Native-only inert source is unwired and has not been compiled or executed on
OpenBSD. Shared formatter/reader tests use synthetic facts. Existing stop-read
classification, owners, Go Wait4, collectors and native callers are unchanged.

## Private compiled-fact contract

Exact private grammar fixed before coding: 16 canonical ASCII LF rows, each `NV_STOP_RESOURCE_ABI<TAB>1<TAB>KEY<TAB>VALUE<LF>`, exact ordered keys below. VALUE is lossless canonical unsigned64 decimal (0..18446744073709551615), no padding/sign/space/hex/float/exponent. Each row including LF <=128 bytes; complete batch <=2048 bytes, with every fact required. Reject unknown/duplicate/reordered/missing/extra/partial/blank/CR/NUL/non-ASCII and oversized inputs before interpretation. Preserve unsupported facts diagnostically; no floats/signed conversion, raw struct/padding/pointer/live value or inferred defaults.

Keys in exact order: CHAR_BITS, INT_BITS, INT_SIGNED, RLIM_T_BITS, RLIM_T_SIGNED, RLIMIT_NOFILE, RLIMIT_STRUCT_BYTES, RLIM_INFINITY, RLIM_SAVED_CUR, RLIM_SAVED_MAX, CUR_OFFSET, CUR_BYTES, CUR_SIGNED, MAX_OFFSET, MAX_BYTES, MAX_SIGNED.

CHAR_BITS/INT_BITS/INT_SIGNED describe compiled byte/int representation. RLIM_T_BITS/SIGNED describe actual rlim_t. RLIMIT_NOFILE is the compiled selector, RLIMIT_STRUCT_BYTES sizeof(struct rlimit). RLIM_INFINITY/RLIM_SAVED_CUR/RLIM_SAVED_MAX retain full actual compiled unsigned64 sentinel values including aliases, with no guessed maximum or distinction from a banner. CUR/MAX describe offsetof/sizeof/member signedness of rlim_cur/rlim_max. Native source uses initialized local typedef/member values assigned -1 for signedness and no getrlimit/setrlimit or live process read. Compile bounds reject unrepresentable conversions before casts. No main/CLI/PID/command/resource selector input or lifecycle integration.

Supported shape: CHAR8, signed INT32, unsigned RLIM_T64; RLIMIT_NOFILE0..INT32MAX; struct bytes1..65536; two selected unsigned8-byte members in bounded disjoint intervals (wide arithmetic, check before addition), physical order/padding not guessed. All three sentinels nonzero full uint64; aliases allowed, no required equality or uniqueness. Compare all sixteen facts against separately valid independently trusted expected facts. Retain private original and reparse/compare every public decoded fact and original string to reject coordinated replacement. Self-consistent facts do not authenticate expected facts, include/tool/source/artifact/kernel/route identity or resource classification semantics. No conversion to stopLimitABI or native authority is wired.

Shared C formatter accepts a fixed typed uint64 vector and trusted writer; unique fixed keys, complete batch formatted before at most one write, actual ssize_t return and immediate actual errno retained in an internal typed report. Exact full write only success; invalid inputs do no write; short/EINTR/zero/over-reported/invalid returns remain failed without retry/prefix repair; ambient errno restored on every path. PRIu64 gives lossless C99 decimal without unsigned-int narrowing. Portable fixture values/layout/typedef/selectors/sentinels are explicitly synthetic, including distinct/aliased/full-MaxUint64 values. Future bounded native owner must separately authenticate installed inputs/compiled macros/kernel and held FD1/completion-stop/cleanup; state/profile meanings, helper owners/bootstrap/constructor/full resource-read/native acceptance remain separate.

## Source and trust boundary

[Native source](../../tools/native/stop-resource-abi-native.c) obtains installed
macro/sizeof/offsetof facts and signedness from initialized local values only.
Compile-time bounds require byte8/int32/unsigned rlim_t64, bounded struct size,
representable nonnegative signed32 selector and nonzero sentinel expressions no
wider than64 bits before uint64 casts. Member intervals necessarily lie within
that bounded complete struct. No live getrlimit/setrlimit, syscall resource read,
PID/selector input, main/CLI or raw struct/padding/pointer export occurs. The sole
fixed stdout write remains subject to future authenticated owner/route admission.

[Shared C formatter](../../tools/native/stop-resource-abi.h) formats every fixed
key before at most one trusted write. PRIu64 retains the full unsigned64 range;
no uint32/int/float/signed decimal narrowing. Stack buffer2049, batch2048 and
line128 are research caps within the packet's metadata ceiling. Its internal
typed result records attempted write, requested bytes, actual ssize_t return and
immediate actual errno; successful ambient errno is diagnostic. Exact full write
only success. Invalid inputs do no write, failed prefix/EINTR/zero/over-reported/
invalid returns remain original without retry/repair, ambient errno restored.

[Pure Go reader](../../tools/unbound-build/resource_abi.go) separates canonical
syntax from supported shape and complete independent expected-fact comparison.
It owns a copied original and reparses every public fact to reject coordinated
replacement. Since inputs are full uint64, geometry checks subtraction before
addition; malicious offsets/widths cannot wrap into a valid interval. Aliases do
not prove which semantic sentinel a native caller intended. The existing
[stop-read contract](native-stop-records.md) keeps its classification precedence
and unresolved saved-only values; this component performs no conversion into
stopLimitABI, no value classification or native authorization.

The [OpenBSD 7.9 getrlimit manual](https://man.openbsd.org/OpenBSD-7.9/getrlimit.2)
describes soft/hard limits and infinity/saved values. Moving
[official resource header](https://github.com/openbsd/src/blob/master/sys/sys/resource.h)
shows aliases in that reference. This informs a test case, not a pinned installed
header/kernel observation. Export actual compiled values and compare independently
admitted native include/tool/source/artifact/kernel identities; never stamp a
moving or host constant as an installed fact.

## Portable checks and remaining qualification

[Exact shared C fixture](../../tools/native/stop-resource-abi-test.c) supplies
synthetic layouts/types/selectors and distinct/full-MaxUint64 or aliased sentinels.
[Producer tests](../../tools/unbound-build/resource_abi_producer_test.go) retain
bounded owned host compiler/child actual exits, capped separate outputs and
independent PID/group absence. Foreign native-source rejection leaves no object;
native-host skip is explicit. No fake target defines/headers supply a native result.
[Reader tests](../../tools/unbound-build/resource_abi_test.go) check all-key
framing/numbers/order, uint64 overflow, precision/signed/32-bit boundaries,
unsupported geometry/types/absent sentinels, independent aliases/layout/selectors,
complete expected values, original replacement, concurrency and bounded fuzz.

State/profile flag meanings remain unqualified. Fixed command/completion/bootstrap
owners, authenticated installed include/tool/source/artifact/kernel/actual Go status
and metadata/resource-read agreement must be implemented and separately qualified
before constructor wiring. Constructor/FD/process/trace/eight-arm, historical
EOF/SERVFAIL, security/recovery/load/soak/backend/personal-use gates stay open.
Product staticcheck/govulncheck/browser/native performance gates are not supplied.
No dependency/Actions/base/resolver patch/service/deployment/live-system change;
removal has no runtime migration. Historical failed/skipped evidence stays original.
