# Native startup failure caller and separate admission

Scope: [#125](https://github.com/gonz0w/nomvium/issues/125), under
[#55](https://github.com/gonz0w/nomvium/issues/55). CONTROL-03 / PROBE-08 / M1-09,
FAIL-01/FAIL-02/FAIL-04 fixture integration follows the merged
[failure Test Design](../milestones/M1/NATIVE-CONTROL-FAILURE-TDD.md) and
[portable collector contract](native-failure-collector.md).
This component supplies development tooling and portable evidence. No native
failure qualification, daemon patch, runtime dependency or product adoption is added.

## Fixed caller and original failed evidence

The development-only [lab caller](../../tools/dns-lab.py) exposes exactly two
failure choices. Each creates a fresh owned snapshot guest with revoked bootstrap
access, reviewed signed patches, eleven stock protocol and sixteen stock security
cases, installed-key source authentication/tamper checks and two separate five-binary
native builds. Eight unchanged successful baseline arms precede exactly one
selected traced failure arm. The ordinary ten-arm caller and strict analyzers remain
separate. No supplied SSH host, PID, signal, threshold or fault string is accepted.

```sh
.tools/venv/bin/python3 tools/dns-lab.py --startup-interruption
.tools/venv/bin/python3 tools/dns-lab.py --startup-raw-guard
```

These commands must return **1**, including the original Go driver, native shell
and outer lab run. Original trace `Passed`, outer `passed` and `native_subset_passed`
stay false. The fixed off interruption requires successful post-attachment SIGKILL
and actual WaitStatus signal 9. The on rejection requires the first observed size
at least 64 bytes within the fixed sampled window; its final owned cleanup also
records actual SIGKILL. Unrelated failure, missing cause or Exit -1 alone is insufficient.

Serial lifecycle callbacks attach/trigger/abort while the direct child reserves
its PID/session before Wait. The failure capture clears the original private file
and invokes the unchanged full fixed kdump vector. Failure observations store
trigger/checkpoint and completion metadata without duplicating the large trace
inside the JSON. Source/build/executable/configuration checks run after failure;
normal callbacks and summary/envelope acceptance are unchanged.

The [native shell](../../tools/native/unbound-source-cap.sh) preserves the actual
driver status while collecting source/build/tools and original exports before
owned path removal. Actual successful prerequisite/cleanup RESULT markers may
remain PASS; it emits no normal startup-control PASS marker. Separate
`FAILUREDRIVER` and `FAILUREPOSTCONDITIONS` markers preserve the observed failure
and completed postconditions. Missing artifacts, log guard trips or uncertain
cleanup cannot qualify an intended failure.

The private run retains the full framed log, original driver JSON and source/build
blocks under `startup-interruption-evidence` or `startup-raw-guard-evidence`.
Original raw/decoder/stderr, captured stderr and all helper stdout/stderr are exported
as bounded files, including explicit empty outputs. Partial prefixes exactly at a
retention cap are retained for diagnosis and rejected by admission. Export errors
leave the original JSON and a separate partial-export error. Original reports never
become successful because evidence was retained.

## Independent failed-run analysis

After original failure and completed VM teardown, analyze that same owned UUID run:

```sh
.tools/venv/bin/python3 tools/startup-failure-report.py \
  .tools/dns-lab-runs/RETAINED_RUN_UUID
```

The [separate analyzer](../../tools/startup-failure-report.py) rechecks original
failed schema/status/profile/count/cause, successful stock 27 cases, reviewed patch
and reboot receipts, build/source/tools/executable lineage, baseline arms and
pre/post/trigger native process/thread/session/profile/FD-2 route observations.
It requires complete raw/decoder/stderr hashes and identical full helper output,
actual native signal, fixed rejection size and independently observed child/helper
cleanup in the native receipts. Unknown fields, duplicate JSON keys, borrowed
checkpoints, altered exports, missing empty outputs and extra errors are rejected.

It independently checks the executed clean commit/tree and exact source inventory
against committed and current bytes, reviewed image/source/patch caches and host
QEMU identity. It compares original stock/patch/security log hashes and parsed
observations, checks original VM started/teardown agreement and requires actual
PID and process-group absence using signal **0 only**. Live, reused, inaccessible
or uncertain VM identities are rejected; analysis sends no terminating signal.
Candidate source commits may have documentation-only descendants with unchanged
executed inputs. These are development receipt consistency checks, not a claim
of cryptographic execution attestation or an independently trusted guest.

The fixed host Go replay (`--check-startup-failure`) checks bounded complete partial
kdump syntax, PID/TID, timestamps, full capped GIO hex displays and forbidden
USER/summary/normal-exit or FD-2/execution-boundary changes. It permits an unfinished
syscall at interruption and explicit complete empty decoding of header-only raw
trace. It establishes neither complete normal envelopes nor native raw authenticity.
The ordinary `CheckTrace`/`CheckControlTrace` parsers retain their full normal-exit
and summary requirements; none are relaxed for failures.

Only a separate `startup-failure-analysis.json` can report
`failure_postconditions_admitted: true`; `normal_controls_passed` remains false.
It links original run/report/log hashes and executed commit/tree. Repeating analysis
requires the identical separate result. Original report/log/JSON are never rewritten.

## Portable checks and next qualification

[Go regressions](../../tools/unbound-build/startup_failure_integration_test.go)
exercise the integrated callbacks with real owned host children and synthetic
OpenBSD metadata/helpers, checking actual signal, no normal SIGTERM, full collection
before reaping, absence and unchanged baseline selection. Partial-decoder rejection
and bounded fuzz cover ownership, malformed/filtered output, unfinished calls,
GIO display bounds, timestamps, FD replacement and execution changes.
[Python regressions](../../tools/tests/test_startup_failure.py) run the actual Go
replay on both synthetic fixed profiles, including complete empty decoding, original
status/cause/checkpoint/helper/byte/export failures and independent stock/VM/source
admission checks. Adapter subprocesses and positive outer receipts are synthetic;
source drift/committed-tree and real live-PID rejection are checked separately.
They cannot establish OpenBSD support. Required race/fuzz/make verify receipts
are recorded on the frozen signed candidate below.

The first working Go run lacked sandbox process-observation/socket access and failed
those checks; the isolated required-access repeat passed. A working outer synthetic
test exposed a recursive test mock and was corrected; no native evidence was involved.
A working full check also caught pending Go formatting, and a stricter export-path
check rejected the synthetic test directory through the host /var alias; formatting
and the fixture's canonical path were corrected. These working failures supply
no native failure qualification.

After maintainer review, #55 still requires two fresh OpenBSD failures using these
fixed callers and separate analysis, then a third fresh unchanged normal ten-arm
repeat of the same executable source. Preserve every original failed report and
historical accidental failure. Complete post-start resource limits remain another
bounded slice. Packet/emission/capability #56/#57, budgets #53, historical
EOF/25/460 SERVFAIL, production confinement, backend adoption, concurrent recovery,
load/soak, M1 #22 and explicit personal-use acceptance remain open.
