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
writes and positive stderr writes without GIO also reject; descriptor aliases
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

The existing two-optimization portable C composition fixture supplies 20 actual
writer/record output pairs. Eight disabled zero summaries join this checker through
synthetic CALL/GIO/RET envelopes; eight active and four fault summaries reject
zero-control admission. These are portable C bytes and synthetic traces, not
native syscall receipts. The fixture's default Go skip remains a skip; the Python
suite explicitly generates and selects the fixture and rejects a skipped join.
`FuzzControlTrace` bounds each mutated trace to 64 KiB and stderr to 8192 bytes,
checking deterministic admission/rejection, immutability and expected-mode binding.
Race and bounded timed fuzz checks supplement the required clean `make verify`.

Candidate-specific results are recorded after freezing and checking signed source.
