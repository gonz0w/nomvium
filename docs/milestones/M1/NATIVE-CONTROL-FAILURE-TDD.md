# Native startup interruption and guard Test Design

Status: Merged scoped research fixture packet (PR #122). The
[portable collector prerequisite](../../testing/native-failure-collector.md)
implements the bounded #123 slice; [caller/admission #125](../../testing/native-failure-integration.md)
is merged in PR #126. [Fresh native qualification #127](../../testing/native-failure-qualification.md)
remains separate. This is not broader design, budget or release approval.
Owner: Cam. Date: 2026-10-12.
Tracking: [design #121](https://github.com/gonz0w/nomvium/issues/121), under
[native gate #55](https://github.com/gonz0w/nomvium/issues/55).
Parents: [native build/control Test Design](NATIVE-BUILD-CONTROL-TDD.md),
[probe EDD](UDP-PROBE-EDD.md) and [probe Test Design](UDP-PROBE-TDD.md).

The merged [two traced startup controls](../../testing/traced-startup-controls.md)
qualify normal collection on an owned resolver. Their two original failures
exposed descriptor admission and capture replacement. Those accidental failures
do not qualify deterministic interruption or guard enforcement. This packet
specifies that remaining CONTROL-03 slice before implementation pickup. It adds
no native result, runtime support, performance budget or release acceptance.

## Requirement and acceptance mapping

| Test | Requirements | Observable outcome |
|---|---|---|
| FAIL-01 | CONTROL-03 / PROBE-08 / M1-09 | Kill only the owned traced resolver after verified attachment; retain the actual signal outcome, original failure and incomplete control evidence. Clear before reaping and independently verify cleanup. |
| FAIL-02 | CONTROL-03 / PROBE-08 / M1-09 | Activate a fixed 64-byte raw-file guard after verified attachment; demonstrate rejection by the real sampled size check, retain observed size and original failure, and complete owned cleanup. |
| FAIL-03 | CONTROL-01–CONTROL-03 / PROBE-07–PROBE-08 | After both separately admitted failures, repeat fresh matched builds and all ten normal no-query controls on the same clean signed implementation. |
| FAIL-04 | CONTROL-03 / PROBE-08 | Independently reject wrong triggers, borrowed snapshots, wrong failure causes, missing originals, permissive expected-failure matching and unknown cleanup. |

FAIL-01/FAIL-02 produce original **failed** native reports. A separate analysis may
qualify their intended failure postconditions; it cannot change a failed report,
set normal control acceptance, or satisfy FAIL-03. An unexpected failure remains
an unexpected failure even if all owned resources were removed.

## Shared fixture and prerequisites

Keep the existing restricted disposable OpenBSD 7.9 AMD64, root-owned development
fixture, revoked bootstrap credential and disabled guest egress. Use only the
fixed synthetic loopback port-15359 configuration, one resolver thread and direct
foreground session leaders. No DNS queries, recursion or trust-anchor refresh
are permitted in these controls. Empty chroot/pledge remain direct-launch fixture
observations, not production confinement acceptance.

Each of the three runs uses a fresh guest, installed-key authentication and tamper
rejection, full authenticated source reconstruction, fresh unchanged/diagnostic
five-executable builds and the independent 11 stock protocol / 16 security cases.
Preserve the resolver patch, original build wrapper, default hooks, `-O2 -pipe`,
configuration and feature/library comparisons. No faster surrogate child, synthetic
ktrace output or previously built guest binary can qualify a native failure.

The two failure runs each complete the eight existing untraced baseline arms
before one traced failure arm. FAIL-01 selects diagnostic `off`; FAIL-02 selects
diagnostic `on`. This gives nine attempted control arms and one trace per failure
run. These are deliberately incomplete normal ten-control runs. The following
clean run supplies all ten normal arms and both complete traces. Keep the original
normal analyzer strict; never make nine arms or a missing summary acceptable there.

Before any injection, require independent startup/listener/identity observations
and a successful complete collector attachment, including pre/post PID, parent,
session, IDs/groups, command, single native TID, FD-2 route and exact trace flags.
Use the collector's exclusive empty `0600` capture and `0700` mode directory;
`ktrace -a -t cui -f OWNED_FILE -p OWNED_PID` preserves its inode. Retain the
native `ps`/`ps -H`/parent-child `fstat` observations and original tool/header hashes.
An earlier constructor, startup, attachment, namespace or helper failure cannot
satisfy either intended injection. Record an explicit completed-attachment checkpoint.

Profiles are fixed internal development-fixture choices with mutually exclusive
triggers. They are unavailable in product handlers and ordinary normal controls.
Do not accept arbitrary PIDs, signals, commands, file paths, limits or fault strings
from the operator. A subsequent implementation issue will record the reviewed CLI
and receipt representation; this packet defines their required meaning.

## FAIL-01: owned child interruption

After successful attachment and before any orderly SIGTERM, recheck ownership,
capture namespace and the live unreaped child. Record the target PID/session and
trigger order. Send exactly one SIGKILL to that direct resolver PID, not the driver,
VM, helper or an unrelated process group. Require the actual signal call to succeed;
a failed signal request does not demonstrate interruption.

Record the injection as an explicit failure cause and enter the existing failure
cleanup path. Do not send normal SIGTERM or manufacture a normal `Finish` result.
Reserve the child until private-file clearing and evidence capture complete.
Observe terminal state within the existing bounded shutdown wait; use actual
`Wait` status to require signal termination by SIGKILL. Exit code -1 alone is
insufficient to identify the signal. The ordinary completed-zero-summary predicate
must remain false; no canonical summary or orderly zero exit may be borrowed from
the earlier baseline arms. A child that exits before injection or produces an
orderly summary/exit supplies the wrong experiment.

The original driver and outer native operation must return nonzero and retain the
interruption cause. The trace receipt remains failed. Clear only the original
private trace file before `Wait`; retain raw bytes and complete bounded stderr,
including any startup log. A truncated trace or absent exit CALL is expected
incomplete control evidence, not successful trace-envelope admission.

## FAIL-02: reduced sampled raw guard

Complete attachment under the unchanged normal guards first. Only then activate
a fixed **64-byte** raw-file rejection threshold for this one owned trace, before
SIGTERM. Keep capture identity, owner/mode/link checks, deadline and poll bounds
active. Run the actual size guard against the native file, rejecting `size >= 64`.
Record the enabled threshold, activation checkpoint and first rejecting native
size observation. The guard must observe at least 64 bytes and return its specific
raw-size failure; simply injecting a matching error string is insufficient.

Use at most the existing one-second helper budget to reach the size observation,
inside the existing 30-second collection window. If the native trace remains below
64 bytes or the time bound expires, preserve that different failure and reject
FAIL-02 qualification. Never change the threshold dynamically until an experiment
passes, add corpus traffic to grow the file, or disable another guard.

After the real guard trips, keep the child unreaped, retain that first failure,
clear only its private file, and terminate/reap the owned resolver through failure
cleanup. No orderly SIGTERM or complete summary is required from this rejected
control. Require actual nonzero/signal termination and failed trace/driver/outer
results. A matching raw-size message cannot excuse a prior ownership, deadline,
helper or attachment failure. Record observed size and cleanup order independently.

The 64-byte threshold is an intentionally tiny **sampled rejection threshold**,
not a kernel file-growth ceiling or proposed performance budget. Preserve the
normal exclusive 8-MiB retention/admission ceiling for original raw failure evidence.
Record sampled overshoot instead of claiming the native file never exceeded 64
bytes. Do not create a busy producer or pressure benchmark in this slice. Sampling
and bounded serial metadata/helper delays retain their documented limitations.

## Failed evidence and independent admission

Keep original driver JSON, native stdout/stderr, raw capture and helper output
before removing paths. Record source/tree/base/title, run identity, selected profile,
baseline results, attachment checkpoint, trigger/guard observations, actual child
termination, helper actions and all cleanup postconditions. Hash original bytes;
partial captures remain partial, with observed native size and retained byte count
reported separately. Preserve the first failure when later cleanup/decode also fails.

After successful file-scoped clear, a bounded failure-only decoder must retain the
complete original `kdump -H -T -n -d -x -m 128 -t cui -f OWNED_FILE` output while
the resolver leader is still reserved. It uses ownership/namespace, normal retention,
output and deadline guards, not the already-tripped 64-byte predicate. A decoder
error is retained and prevents qualification; it cannot overwrite the trigger.
No USER-only/PID-filtered decoder or successful-envelope shortcut is permitted.
Require unchanged raw bytes after clear/decode. Ordinary summary/envelope acceptance
must reject these incomplete controls; a successful decoder exit does not accept them.
An empty decoder result is retained explicitly when the raw file contains only its
native header; missing export cannot be substituted for that observed empty output.

Independent host failure analysis must require the chosen profile, exact arm counts,
all eight baseline results and completed pre-trigger source/build/stock checks.
Validate actual owned PID/TID/FD routing, fixed helpers and raw/decoder/stderr lineage,
then the profile-specific trigger and termination, failed report/trace predicates
and every cleanup postcondition. Do not accept an error substring or merely
`passed=false`. Unknown fields, duplicate markers, wrong mode/counts, swapped
snapshots and unrelated errors fail admission. An expected-failure analysis receipt
links its immutable failed run; normal pass markers are never synthesized for it.

If source/tool/library/configuration postconditions fail, evidence export fails,
or cleanup is uncertain, retain an unqualified failure. A clean repeat cannot repair
that missing failure evidence or retroactively qualify its trigger. Fix the candidate,
retain the previous attempt, and repeat the affected native sequence on fresh guests.

## Bounds, cleanup and regression evidence

Retain both existing build maxima, copy/namespace admission and 10,800-second outer
source/build/control deadline. Retain ten-second startup/shutdown waits, 30-second /
300 sampled-poll trace window, exclusive 8-MiB raw / 16-MiB decoder / 2-MiB resolver
stderr / 64-KiB metadata and helper-stderr bounds. Each trace helper keeps its
one-second command and output completion budgets plus separate five-second reap /
two-second absence waits. Failure export stays below the existing 120-MiB log and
cumulative export admission and 128-MiB outer transport limit. No bounds are relaxed
to obtain expected-failure acceptance; FAIL-02 only reduces its rejection threshold.

File-clear cleanup uses ownership guards after the collection failure, with at most
two attempts and original errors retained. Never issue global `ktrace -C`, clear
a substituted path, signal a reaped PID/group or treat unknown helper absence as
success. Evidence operations complete before resolver `Wait`. Signal owned groups
only while the unreaped leader reserves them, then independently verify resolver
and helper PID/group absence. Retain actual cleanup signal errno and status.

Recheck authenticated source/candidate/configuration/tool/library/executable and
base-image identities even after injection. Export originals, remove only owned
control/source/object/input paths, and independently verify outer VM PID/group
absence. A failure run can qualify its failure postconditions only with completed
cleanup and unchanged source/tool/image postconditions. This does not qualify a
controller crash, reboot recovery or interruption at every lifecycle point.

Before native execution, freeze clean signed/DCO code and run `make verify`,
focused lifecycle/collector/failure-analyzer regressions, relevant race checks and
bounded parser fuzz. Portable tests must distinguish normal and failure profiles,
reject injection before full attachment, reject failed/wrong-target signals and
wrong causes, preserve actual signal status, and prove every callback precedes
reaping. Exercise the real reduced size predicate at below/exact/above-threshold
sizes, fixed activation order, partial retention and unchanged normal bounds.
Reject expected-failure receipts with successful reports, missing snapshots,
incorrect raw size, modified evidence, filtered decoder output, unknown cleanup,
or evidence borrowed from another arm/run. Fixtures remain synthetic and bounded;
portable tests and cross-builds cannot substitute for the three native runs.

## FAIL-03 and remaining acceptance

After separately qualifying FAIL-01 and FAIL-02, run the unchanged normal ten-arm
fixture on a third fresh guest using the same clean signed implementation. Require
both matched builds, all 27 independent stock cases, all eight baseline arms and
both full authenticated off/on traces through actual orderly zero exit. Preserve
every original failed report and the separate failure-admission analyses. A
documentation-only descendant must preserve all executed source inputs and record
the final PR head/base/title without rebinding the original native candidates.

The [resource-profile Test Design](NATIVE-RESOURCE-PROFILE-TDD.md), tracked in
[#129](https://github.com/gonz0w/nomvium/issues/129), scopes the separate review packet.
It supplies no implementation or native observation.

The complete post-start FD/resource-limit profile remains a separate #55 slice:
parent `Getrlimit`, explicit inherited limits, `ps lim` and these sampled file guards
do not measure every limit inside the reduced resolver. Packet joins and successful
probe emissions remain #56; the native capability matrix remains #57. Proposed
load/soak budgets and target approval remain #53/#61. Historical EOF/25/460 SERVFAIL,
controller/reboot/pressure recovery, backend adoption, production confinement,
load/soak and explicit personal-use acceptance remain open. No resolver patch,
new dependency, Actions workflow, installed service or live cutover is specified.

This design-only review issue can close when its scoped packet is merged. Native
execution requires a separately tracked implementation outcome after fixture review;
component closure does not accept CONTROL-03 as a whole or the M1/release gate.
