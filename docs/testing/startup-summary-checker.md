# Portable no-query summary and write admission

Scoped research component: [#113](https://github.com/gonz0w/nomvium/issues/113).
Parent native acceptance: [#55](https://github.com/gonz0w/nomvium/issues/55).
Requirements: CONTROL-02 / PROBE-07 / M1-09 and the parser bounds portion of
CONTROL-03 in the [approved build/control Test Design](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md),
[probe EDD](../milestones/M1/UDP-PROBE-EDD.md) and
[probe Test Design](../milestones/M1/UDP-PROBE-TDD.md).
This is development-only consistency admission. No native controls were executed
for this component, and no production resolver patch is adopted.

## Contract

`tools/udp-probe-record` adds `CheckControlSummary` and `CheckControlTrace` for
the already specified no-query startup/shutdown arms. The expected mode must be
independently supplied as disabled (1) or enabled (2). Stderr must be nonempty,
newline-terminated and strictly smaller than 2 MiB. It must contain exactly one
research prefix `NV_UDP_` and one standalone canonical line:

```text
NV_UDP_SUMMARY 1 MODE 0 0 0 0 0 0 0 0
```

All eight counters must be literal zero. Schema, spacing, mode, overflow,
noncanonical values, activity, faults, live state, duplicate/malformed summaries
and incomplete capture text reject. Other bounded diagnostic lines remain opaque.
The line must fit the unchanged native writer's exclusive 256-byte buffer bound.
Enabled zero activity is permitted only by this no-query interface; the existing
enabled `CheckRecords` and `CheckTrace` capability checks still reject empty records.

Trace admission requires independently expected PID, thread and nonzero exact
SHA-256 digests of supplied stderr and decoded trace. The unchanged full-envelope
checker preserves its exclusive 16 MiB input cap, line/call/I/O bounds, strict
ownership and timestamps, attachment-boundary handling and terminal `exit(0)`
CALL. Any USER/utrace activity rejects. Ordinary calls and I/O remain in the result.

Exactly one `write(2,pointer,length)` must have one complete write GIO display
equal to that same newline-terminated summary, a canonical nonzero decimal
pointer, matching requested/displayed/returned lengths and successful numeric RET.
Missing, failed, short, restarted, duplicate, split-display, wrong-descriptor,
read/writev or late/incomplete attempts reject the entire result. Failed stderr
writes and positive stderr writes without GIO also reject; decimal descriptor aliases
cannot bypass that guard. A displayed research prefix or even a short prefix of
the expected summary is conservatively treated as an attempted summary. This can
reject ambiguous ordinary diagnostics rather than infer successful completeness.
Errors return no partial evidence. Returned I/O bytes are owned copies; inputs
remain immutable under concurrent checks.

## Trust boundaries and remaining acceptance

A supplied-text digest establishes consistency only. A caller must independently
authenticate raw trace and decoder flags/identity, complete stderr capture,
descriptor routing/reuse, owned process/thread, startup and expected mode,
configuration, executable/source/build identity, operation/artifact bounds,
trace clearing, process reaping and guest teardown. Normal exit text alone proves
none of those postconditions. Stock/unchanged absence and invalid-mode early
rejection are separate caller checks. The ten native arms remain pending in #55.

The cumulative source patch, C emitter, fixture generator and existing full-trace
checker remain unchanged. No native emission/packet/client capability, serving
matrix (#56/#57), failure cause, backend adoption, confinement, load/soak or
M1/personal-use acceptance is established. Historical EOF/25/460 SERVFAIL and
failed/skipped native evidence remain unchanged.

## Portable validation design

Behavioral tests exercise both zero modes, schema/counter/duplicate mutations,
full/partial/failed writes, descriptor aliases, ownership/digest/exit mismatches,
incomplete prefixes, exclusive byte bounds and concurrent immutable results.
Some partial/split writes first pass the existing generic envelope checker, then
must fail this stricter summary join. Explicit assertions retain the enabled
probe-corpus empty-coverage rejection.

The existing portable C composition fixture uses explicit/implicit port-selection
contexts, both compiled with `-O2`, and supplies 20 actual
writer/record output pairs. Eight disabled zero summaries join this checker through
synthetic CALL/GIO/RET envelopes; eight active and four fault summaries reject
zero-control admission. These are portable C bytes and synthetic traces, not
native syscall receipts. The fixture's default Go skip remains a skip; the Python
suite explicitly generates and selects the fixture and rejects a skipped join.
`FuzzControlTrace` bounds each mutated trace to 64 KiB and stderr to 8192 bytes,
checking deterministic admission/rejection, immutability and expected-mode binding.
Race and bounded timed fuzz checks supplement the required clean `make verify`.

## Clean signed candidate receipt — 2026-10-11

| Identity | Value |
| --- | --- |
| Executed source | `302e96f0528cf2df815d2c51c4c001ecad405d3d` |
| Executed tree | `c7ba8a99bba2cb52487cdcf5dbf16fb85ba52d11` |
| Resolved base | `ab3cf2aa1021e6d0892fa59f5c415993b0f0c7fc` |
| PR title | `test(dns): validate no-query shutdown summary writes` |
| Main check interval | `2026-10-11T21:26:41.128363+00:00` to `2026-10-11T21:28:45.015946+00:00` |

Clean `make verify` passed 281 Python regressions, Go behavioral tests/vet,
ShellCheck, repository/link/license policy, secrets scanning and OpenBSD
cross-builds. All five focused control tests and their rejection subtests passed.
The package race check passed. Two-worker `FuzzControlTrace` requested 30 seconds,
completed 822,678 executions in 31.145 seconds and found no failure. Input-size
fuzz skips outside its stated budgets do not establish larger-input coverage.

The suite explicitly selected the C composition join. A separate retained verbose
receipt also passed all 20 pairs without SKIP: eight zero summaries joined
synthetic writes and twelve active/fault summaries rejected. Both generated C
contexts used `-O2`; temporary binary and output directories were independently
absent after cleanup. The default Go fixture skip remains unqualified when no
explicit fixture directory is supplied. No native execution occurred.

Trusted SSH signature and matching author DCO checks passed separately. The
cumulative patch, emitter, C fixture/context/generator and generic full-trace
checker match the resolved base. The receipt commit changes documentation only;
final source/diff/signature/DCO and clean repository checks are recorded in the PR.

| Executed-source check | Raw log SHA-256 |
| --- | --- |
| `signature-302e96f0528cf2df815d2c51c4c001ecad405d3d` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `DCO` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `make verify` | `12e691317f0ad66e3742c8048315d8cdef93c051a7d2ba91e7ac79a8a39e25f8` |
| `control regressions` | `eba6f8fbf43eb8d4e43cd2461beddf6ae7ac7da36e08e5eae217aaf0c858d124` |
| `race` | `24dd5c3ba8e37eb095e14fde7d2123565fc915a8652b6c8dd1de179c7dbda431` |
| `control fuzz` | `469b6c7db8fb6148206c01453e8b48f5cd7d4f7b4f64d6efd4813434ee815293` |
| `explicit portable C join` | `07386a02f2e3e4627e9dca775e5c350352c8905088834775b903a0f97cba4ecf` |

| Package input | SHA-256 |
| --- | --- |
| `tools/udp-probe-record/composition_test.go` | `12765eb169083d434123c1367b99058acf25d06a463722f9becbd70c13c7da2e` |
| `tools/udp-probe-record/control.go` | `d0669aa6f2cc5a3113f9c66de6f902679decbdcf07a06cd0bfa9f520d0b07cc9` |
| `tools/udp-probe-record/control_test.go` | `14e399a933880b0cba84f076f7d921a97aa93f7f86f9d1888961af555b139037` |
| `tools/udp-probe-record/lifetime.go` | `7ae9e23822f889049b34339b79b9604f950d5d08759ef637d76679b0e89492cf` |
| `tools/udp-probe-record/lifetime_test.go` | `f13cdb80be4e6b348be5d001d5a904862f5ddfe9978d9894caa9df5895b175c3` |
| `tools/udp-probe-record/record.go` | `658afb4d292af141f7fa26cdd47e6566b03828aa391034c1a8fc67529aff6c5f` |
| `tools/udp-probe-record/record_test.go` | `91e984bf0d717c2eb13e57685a039299c55952b78757ce4fd4772e2816cf4f0c` |
| `tools/udp-probe-record/trace.go` | `8d2e01b891d0e825aa64fece320245ab257486c028efd7421afb1ba6cf07e810` |
| `tools/udp-probe-record/trace_test.go` | `b8e8b5a948063f122a04195185b6e579446de806fdfc9565569e3eb07118f6d9` |

## Retained failed attempts

Two initial pointer mutations targeted a preceding ordinary log write instead of
the summary; their failed assertions were corrected to target the summary CALL.
An added `+2` descriptor regression then found a guard bypass, which was corrected
before freezing source. Both working-tree test reports remain failed and supply
no candidate acceptance. The first clean `make verify` attempt also failed because
the sandbox prohibited existing disposable loopback UDP binds. The same signed
candidate was rerun with the permissions required for those tests; the successful
receipt above is separate from that retained failure.

| Failed attempt | Retained log SHA-256 |
| --- | --- |
| `working-tests-initial-failed.log` | `163989d0d0ba32a07da436eb5f236cbe0bc0d3aaa5e23d907376c41f8fcba7c6` |
| `working-tests-guard-failed.log` | `a47e0e63155fae0f41db8c6d26484df39b5d8d6a58ba88f7f86f24d3fda872f3` |
| `verify-sandbox-failed.log` | `0043e0fae13a55f83d899b5f92363601a73f57b27a7269d52d8685da90de11d0` |

These are portable development failures, not new native results. Earlier native
failures, collector limits and broad acceptance remain unchanged.
