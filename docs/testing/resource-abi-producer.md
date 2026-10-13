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


## Candidate-specific portable receipt

Executed clean signed source `6b795533159f18a7bc3020b663c41cebe61685aa`, tree `6fb6ec99f865277d0ea9280c14453dc9dfd4fd55`, resolved main base
`aba7144d118a3178933a421012347822f5f5cd9c`. Actual Conventional Commit title:
`feat(lab): add inert resource ABI source`. Host `Darwin 27.0.0 arm64`, `go version go1.27.1 darwin/arm64`.
Independent SSH signature and matching author DCO checks passed before execution.
A subsequent signed receipt-only descendant must pass final clean-head verification;
this receipt binds the executed source, not native installed inputs or kernel ABI.

- `make verify` passed repository content/license/links, ShellCheck/Gitleaks,
  305 Python behavioral/regression tests, Go fmt/vet/tests and configured
  OpenBSD/amd64 Go cross-builds. Source-bound verification UTC `2026-10-13T00:07:16.914794+00:00`
  through `2026-10-13T00:08:37.128986+00:00`.
- `sh tools/go.sh test -count=1 -json -run '^TestResourceABI' ./tools/unbound-build`
  passed 74 test/subtest entries. Exact shared C fixture compiles
  C99/O2/Wall/Wextra/Werror with synthetic types/layout/selectors/sentinels, actual host
  exit statuses, capped separate outputs and independent PID/group absence.
  These host owners do not qualify prospective native helper owners/bootstrap.
- `sh tools/go.sh test -count=1 -race -run '^(TestResourceABI|TestWaitABI|TestMetadataABI|TestStopRecords)' ./tools/unbound-build`
  passed UTC `2026-10-13T00:07:14.551818+00:00` through `2026-10-13T00:07:27.165012+00:00`.
- `sh tools/go.sh test -run '^$' -fuzz '^FuzzResourceABI$' -fuzztime=30s -parallel=2 ./tools/unbound-build`
  passed 1,422,843 executions, UTC `2026-10-13T00:07:16.561126+00:00` through
  `2026-10-13T00:07:57.046518+00:00`. Fuzz fixture input <=65,536 bytes; batch <=2,048;
  record <=128. Every test fact is synthetic, never an installed observation.

The focused working check passed before freeze and is not substituted for this
clean candidate receipt. Native source was never compiled or run on OpenBSD.
Foreign-source rejection is a separate expected negative test with no object.
Canonical prerequisite merge was GitHub-verified valid with matching author DCO;
separate local verification used the previously inspected HTTPS-published GitHub
web-flow key in an isolated ignored keyring and passed with fingerprint
`968479A1AFF927E37D1A566BB5690EEEBB952194`.
This supplies no native input or installed ABI authentication.

The portable suite preserves complete/max/changed facts, supported independent
layout changes, every key's malformed tokens/order/version/shape, missing rows,
overlap/overflow/width/signedness/selector/sentinel/precision-boundary failures, original and decoded binding,
isolation/concurrency and one-write/ambient-errno/failure-prefix behavior. Actual
native header/compiler/artifact/kernel agreement, helper ownership/bootstrap,
installed resource/kernel/read agreement and state/flag profiles remain unrun/unsupplied.
Constructor/FD/process/trace/eight-arm and broad native/security/recovery/load/soak/
personal acceptance stay open; product staticcheck/govulncheck and browser/
performance are not claimed. No base/resolver/service/live-system change.

Execution input SHA-256:

| Input | SHA-256 |
| --- | --- |
| `tools/native/stop-resource-abi.h` | `e7fa14ca46c6509683afa114d4b117226c3908b28be2cb128f0aa2f5a191a390` |
| `tools/native/stop-resource-abi-native.c` | `29a37c4e339d6759ac61502bd75987d82ac0d57590e1a811624e54341c1a24a6` |
| `tools/native/stop-resource-abi-test.c` | `4942518123abd914b4ba35e97e1228e452db4eaca3b35b85ae8fb0c25a5678a6` |
| `tools/unbound-build/resource_abi.go` | `954e68b9e192e339490be37b2040cf34567ded13ca887549b0676a2873afca0c` |
| `tools/unbound-build/resource_abi_test.go` | `16fcd89d3b298e41f49bffd9133c1e394ec6481773083a3251a455a144010fdf` |
| `tools/unbound-build/resource_abi_producer_test.go` | `4a85aa1bf60158ee163082b7ce7f05a609bab8e6ec98117b4d1c76441b9fa291` |
| `tools/unbound-build/stop_records.go` | `40787d1cc9ce0a4633128fbe52fd8fc85297847b585faccc5c10c5069be4d066` |

Private original check-log SHA-256 (ignored paths, exact source above):

| Check | SHA-256 |
| --- | --- |
| `verify/signature` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `verify/dco` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `verify/repository` | `aad2d8557d787d03acc20e6d812d82f3411dbe747ca0654a37b98a78c74361bb` |
| `verify/records` | `85f14327184321e41871244ffa26559473b236e1830d44737a49705176c6b783` |
| `race/tests` | `a1e7cc9bad5679b087e6c0b133cd2090f353ec6a566294f889e800929b153d02` |
| `fuzz/target` | `dcdf9556de64fc63a52a51af4f82a86e4e94ed28a700fd93f5624db88f9b3f61` |
| `checks.py` wrapper | `9caa5bf1b00015b6fee5c586b457af0e210b519b5982b29a0533122f713bd5fd` |
