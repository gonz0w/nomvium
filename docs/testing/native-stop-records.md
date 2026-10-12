# Synthetic stopped-child record prerequisite

Scope: [#135](https://github.com/gonz0w/nomvium/issues/135), under
[#55](https://github.com/gonz0w/nomvium/issues/55). Requirements LIMIT-02/LIMIT-04 /
PROBE-08 / M1-09 follow the reviewed
[native capability Test Design](../milestones/M1/NATIVE-STOP-CAPABILITY-TDD.md),
merged [PR #134](https://github.com/gonz0w/nomvium/pull/134) as
`ca10d9934c50eec1daf55a36b5d006e665bb07bd`.

This is an internal portable pure-Go record contract/reader. It has no caller,
producer, CLI, native process/collector, raw trace admission or resolver patch.
The [reader](../../tools/unbound-build/stop_records.go) and
[regressions/fuzz](../../tools/unbound-build/stop_records_test.go) use the standard
library. Supplied identities and ABI facts are trusted internal inputs that a
future native constructor must independently authenticate. A parsed record cannot
establish a real child, syscall/read, FD route, write, confinement or cleanup.

## Exact private record grammar

Two LF-terminated ASCII TSV lines, in this order, with no padding or extra fields:

```text
NV_STOP_BEGIN<TAB>1<TAB>PID<TAB>TID<LF>
NV_STOP_READ<TAB>1<TAB>PID<TAB>TID<TAB>RETURN<TAB>ERRNO<TAB>SOFT<TAB>HARD<LF>
```

`<TAB>`/`<LF>` above describe single bytes, not literal tokens. Each complete line
including LF is at most 128 bytes; aggregate input is at most 256 bytes. Reject
missing final LF, CRLF, blank/duplicate/reordered/unknown/partial records, non-ASCII
or control bytes and oversize input before interpretation. The fixed native
kdump `-m 128` display must later retain the full write; this reader alone does
not inspect that display. Future larger resolver receipts need separate review.

PID/TID must exactly match separately supplied positive signed-32-bit identities
in both lines; neither is borrowed from an input banner. Decimal tokens contain
only digits, with no sign, padding, exponent, float or leading zero except `0`.
Reject unsigned-64 overflow. Errno is additionally bounded to positive signed-int
range. The fixed record version is `1`; unknown versions are failures.

For a successful read, RETURN is `0`, ERRNO is normalized `0`, and SOFT/HARD each
contain one typed lossless atom. Normalized zero describes a successful return,
not proof the native ambient errno was zero; the future C producer must preserve
its surrounding errno and export an error only on actual failure. A failed read
has RETURN `-1`, a positive actual ERRNO and literal `-`/`-` placeholders. Parsed
failed reads retain actual return/errno and nil values; they never become zero
limits. Any other status/error/value combination is rejected.

| Atom | Meaning |
| --- | --- |
| `F:DECIMAL` | Finite unsigned value, different from all supplied sentinel values. |
| `I:DECIMAL` | Numeric match to the supplied infinity definition. |
| `C:DECIMAL` | Numeric match to the supplied saved-current definition. |
| `M:DECIMAL` | Numeric match to the supplied saved-maximum definition. |

The supplied ABI requires 64-bit rlim_t and nonzero infinity/saved definitions.
These shape constraints do not authenticate installed headers, their integer
signedness, actual getrlimit semantics or native syscall resource IDs. No host
header or synthetic test constant supplies those facts. A future native input
review must pin that complete closure and reject incompatible definitions.

Aliases have deterministic encoding precedence I, then C, then M. A raw number
matching several definitions cannot identify which semantic sentinel was intended.
Retain its complete raw value and original ABI facts; do not accept an alternative
tag to pretend the constants differ. This rule specifies representation only.

## Syntax, known values and original evidence

`parseStopRecords` checks exact framing/identity/numbers/tags and returns complete
original line copies, read return/errno and typed values. Valid failed-read or
saved/aliased observations remain parseable diagnostic evidence. Invalid framing
returns an error and no trusted parsed result; the caller retains the entire
original input separately, including partial failures. Inputs are never rewritten.

`checkStopRead` separately requires a successful read and a fully known pair.
It reparses the original lines, requires the original ABI facts and rejects any
changed identity, return/errno, value or record. It rejects saved-only values and
an infinity number aliased to a saved definition: numeric equality cannot prove
fully known sentinel meaning. It also rejects finite values at/above known
infinity, soft infinity against finite hard, or finite soft above finite hard.
Finite zero remains legitimate; distinct known infinity may qualify the numerical
pair. These semantic checks still provide no native authentication or gate pass.

In particular, a later larger infinity/header reinterpretation cannot repair an
original rejected pair. Any accepted facts change requires new candidate/native
input review and a fresh observation; do not relabel old records. Resolving aliased
sentinel meaning for a future complete resolver profile requires separately
reviewed evidence, not a weaker parser. The fixture's single NOFILE pair cannot
qualify all resources or continuous/peak state.

## Behavioral evidence and remaining work

Regressions cover exact unchanged originals, input/result isolation, finite zero,
large unsigned values, distinct infinity, failed reads, malformed identity/version/
framing, overflow/noncanonical numbers, wrong/unknown tags, sentinel aliases,
unresolved values, contradictory pairs and attempted ABI/parsed-field rebinding.
The bounded fuzz target accepts at most 65,536 bytes and checks no input mutation,
substitution, panic or accidental identity acceptance; the parser itself retains
the stricter 256-byte cap. Relevant race/fuzz and clean signed/DCO make verify
receipts are recorded after freezing the candidate. Synthetic header facts are
explicitly foreign test data, never installed OpenBSD evidence.

Fixed C producer and native constructor/metadata/FD/process/header/ABI guards,
complete marker/GIO/write/getrlimit envelope, bounded native helpers/watchdog/export,
failure analysis, the fresh eight-arm sequence and independent VM teardown remain
later bounded issues after component review. The existing normal summary/control/
failure validators and stopped-child callers are unchanged. No native execution,
resource snapshot, support claim or new dependency/workflow/service is supplied.
Full LIMIT-01/CONTROL-03/#55, packet/capability #56/#57, budgets #53, historical
EOF/25/460 SERVFAIL, backend/confinement/recovery/load/soak, M1 #22 and explicit
personal-use acceptance remain open. Original failed receipts remain unchanged.

## Clean portable candidate receipt

- Executed source: `955978ac0c366a0327f53897ae6790e4c8f11745`.
- Executed tree: `a811c60fab04d7965cfb8d722534b9ad69e8008b`.
- Resolved main base: `ca10d9934c50eec1daf55a36b5d006e665bb07bd` (merged design PR #134).
- Actual PR title: `feat(lab): validate synthetic stopped-child read records`.
- Host: `Darwin 27.0.0 arm64`; `go version go1.27.1 darwin/arm64`.
- Native OpenBSD execution: **not run**. Configured OpenBSD/amd64 cross-builds only.

Clean `make verify` passed repository content/license/link checks, ShellCheck,
305 Python behavioral/regression tests, Gitleaks, Go vet/tests and configured
OpenBSD cross-builds. Contributor SSH signature and matching author DCO were
verified separately. Focused
`sh tools/go.sh test -count=1 -json -run '^TestStopRecords' ./tools/unbound-build`
passed 44 test/subtest entries. Verification window: `2026-10-12T19:31:20.368410+00:00`
through `2026-10-12T19:32:04.681779+00:00`.

Relevant parser/lifecycle/startup races passed
`sh tools/go.sh test -count=1 -race -run '^(TestStopRecords|TestStoppedChild|TestStartup)' ./tools/unbound-build`
from `2026-10-12T19:31:22.718072+00:00` through `2026-10-12T19:31:31.720893+00:00`.
The parser fuzz target passed
`sh tools/go.sh test -run '^$' -fuzz '^FuzzStopRecords$' -fuzztime=30s -parallel=2 ./tools/unbound-build`
from `2026-10-12T19:31:22.727906+00:00` through `2026-10-12T19:31:54.216296+00:00`.
Its accepted-input ceiling is 65,536 bytes; parser admission retains 256 bytes.

Private retained original check log SHA-256 values:

| Check | SHA-256 |
| --- | --- |
| `verify-signature` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `verify-dco` | `a70e65e078c115c1c17c997b27eaab8bf7e6065b54926a05eaac0c91ccd81186` |
| `verify-repository` | `03503175163b42f9b4edd16d42736b828ff83e322d15e9bc0c6ae0d1dfde5769` |
| `verify-records` | `9f3855b7842298ebb3fa84704cc5f27c7c88c799baa272c15761e89d7ce0edee` |
| `race-tests` | `dd2e1895f9b5d311ab53b7b4dbe2b52945a53a8c4d2bdd7c819e08d9fb4242c7` |
| `fuzz-target` | `b5b7bff887f2f87b72d75cc811473529182a5cc055f93a606b97e8eff6a6e4df` |

The earlier clean implementation `263c30bd5fd5b0e2b37d2e57e84de031840370aa`
passed its checks. Subsequent diff review added independent original-line binding
and a regression for coordinated decoded-line/value changes, including concurrent
readers. Those earlier receipts remain separate; all relevant checks above were
rerun on the corrected source. No failed native receipt was rewritten or promoted.

A later documentation-only receipt commit changes no execution input; final clean
PR-head verification/signatures/DCO and identities are recorded separately in the
PR. No product staticcheck/govulncheck, native input/trace authentication, producer,
constructor or runtime/security/performance gate is claimed for this unwired
internal research reader. Its synthetic ABI values remain explicit test data.
