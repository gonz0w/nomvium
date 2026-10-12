# Fixed native startup failure qualification

Scope: [#127](https://github.com/gonz0w/nomvium/issues/127), under
[#55](https://github.com/gonz0w/nomvium/issues/55). Requirements CONTROL-01–CONTROL-03 /
PROBE-07–PROBE-08 / M1-09; FAIL-01–FAIL-04 follow the merged
[failure Test Design](../milestones/M1/NATIVE-CONTROL-FAILURE-TDD.md).
The [merged caller/admission implementation](native-failure-integration.md) supplies
fixed fixture mechanics; its portable checks do not qualify native failures.

## Frozen sequence and admission

Freeze clean signed/DCO source and pass make verify, lifecycle/analyzer regressions,
race and bounded decoder/routing fuzz before execution. Each run owns a fresh
restricted OpenBSD 7.9 AMD64 snapshot guest with 2 TCG CPUs and 2 GiB memory,
revoked bootstrap access and reviewed signed patches 001–034. Independently complete
installed-key source authentication/tamper rejection, both fresh matched five-binary
builds and eleven stock protocol/sixteen stock security cases.

Run the fixed `--startup-interruption` profile first and separately admit its
immutable failed originals using `startup-failure-report.py`. Run
`--startup-raw-guard` in a second fresh guest and separately admit its actual sampled
rejection. Each has eight unchanged baseline arms and exactly one selected traced
failure arm. Preserve actual signal/cause/size/checkpoint/FD routing and full bounded
helper/raw/decoder/stderr exports, with source/tool/image and owned process/group/path
postconditions. Original driver/native/outer failures remain failed; unrelated errors,
missing exports or unknown cleanup remain unqualified.

Only after both failures are separately admitted, execute `--traced-startup` on a
third fresh guest using the same signed implementation and unchanged execution inputs.
Require all ten normal arms and both complete authenticated traces through orderly
zero exit. Retain strict normal summary/envelope acceptance and independently observe
all three VM PID/group absences. Documentation-only evidence descendants preserve
every executed input and never rebind original candidates.

## Evidence boundaries

This pickup document records the authorized experiment, not its result. Candidate
receipts below will identify source/tree/base/actual PR title, each UUID/profile,
original run/report/log hashes, runtime, prerequisites, separate analyses and cleanup.
Retain every failed/skipped attempt individually. A failed native precondition cannot
be relabeled as the intended injection or repaired by a normal repeat. Corrections
must preserve reviewed bounds, original evidence and affected fresh-run sequence.

Complete post-start FD/resource limits remain a separate #55 slice. These sampled
file guards and inherited limits are not a complete reduced-daemon resource profile.
Packet/emission/capability #56/#57, budgets #53, historical EOF/25/460 SERVFAIL,
production confinement, backend adoption, concurrent recovery, pressure/load/soak,
M1 #22 and explicit personal-use acceptance remain open. No resolver patch,
performance claim, runtime dependency, new workflow, service installation or live
network change is authorized by this component.
