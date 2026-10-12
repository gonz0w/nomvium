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


## Candidate-specific portable receipt

Executed source `d1ad03292de553a92556c64fa3238f10f42017bc`, tree `ddb9ebb4b75fac9a774a9958d28514488c69c9bb`, resolved base
`939fe3f9d8fea44dc659e2b3e4a2f360dbadecda`; actual PR title `test(dns): integrate fixed startup failure admission`.
Clean checks ran 2026-10-12T14:58:15.599959+00:00 through 2026-10-12T15:00:29.253137+00:00 UTC on
Darwin 27.0.0 arm64, pinned Go 1.27.1 / Python 3.14.7.
No native experiment was run.

`make verify` passed content/link/license/configuration checks, ShellCheck,
secret scanning, **305 Python tests**, Go tests/vet and OpenBSD AMD64 cross-builds.
Focused startup/lifecycle/collector/failure regressions passed, including integrated
real owned host-child callbacks and the ten Python failure/export/admission cases
with their negative subcases and actual portable Go replay. Child/helper PID and
group absence were independently required. OpenBSD metadata/helpers and positive
outer receipts remain synthetic. Builder/summary-checker race tests passed.

Both fuzz targets ran 30 seconds with two workers and a 65,536-byte input bound:
`FuzzStartupFailureDecode` completed **1,797,026 executions**;
`FuzzStartupTraceThreadAndRoute` completed **20,525 executions**.
Neither failed. Trusted contributor SSH signature and matching author DCO were
verified separately on the clean frozen implementation.

| Executed check | Retained log SHA-256 |
|---|---|
| signature | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| dco | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| verify | `5ea7a7d256702500458d634920ef9f28aea6ff05a2830676f769cfac3fd5f96d` |
| failure-regressions | `6c52f3150b3e55cf2ac871c833bdc6ddc7970600bdbb8b5862c43decff867519` |
| race | `51ac51f6f00f544279a7fcbc189a11ec8154cc3a79cede0961de465870795253` |
| failure-fuzz | `ee6eff5c02cf7b38db2db48b13d0118819bcc2dee43866876753f5bd9816d478` |
| collector-fuzz | `5488e394810f50511e51b0862d1155d6a9f7a1fc30bf679117ffda63d8a8dc2c` |

The receipt-only descendant preserves all executed tool inputs. Final head/tree,
resolved base, actual PR title, fresh clean make verify and both contributor
signatures/author DCO are recorded in PR review evidence. This receipt supplies
portable fixture evidence only. No native interruption/raw-rejection qualification,
normal repeat, resource profile or stability acceptance is added. Existing normal
native receipts and historical accidental failures remain unchanged; two fresh
failure runs and a third fresh clean ten-arm repeat remain #55 after review.
