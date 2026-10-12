# Portable startup failure collector prerequisite

Scope: [#123](https://github.com/gonz0w/nomvium/issues/123), under
[#55](https://github.com/gonz0w/nomvium/issues/55). Requirements CONTROL-03 /
PROBE-08 / M1-09; portable prerequisites for FAIL-01/FAIL-02/FAIL-04 in the merged
[scoped failure Test Design](../milestones/M1/NATIVE-CONTROL-FAILURE-TDD.md).
This authorized isolated research component exposes no new CLI. Native driver,
transport/export, independent failure analysis and three fresh native runs remain
a subsequent bounded outcome. No resolver patch or production dependency changes.

## Fixed triggers and actual termination

The [internal trigger implementation](../../tools/unbound-build/startup_failure.go)
requires the collector's completed full post-attachment checkpoint. A successful
attach helper or `Attempted` bit is insufficient. Before activation, run unchanged
normal guards and recheck the live owned PID/session, native thread, credentials,
profile, listeners and FD-2 routing. Metadata delay must still fit normal bounds.
Reject unknown profile, wrong mode, early/repeated/terminal trigger, changed
ownership/namespace, prior unrelated failure and expired window.

The fixed `off` interruption sends exactly one SIGKILL to the direct unreaped
child. Retain successful signal request, actual PID/TID/checkpoint, fixed signal
and original interruption cause. Observe terminal state within ten seconds while
reserving the leader and continuing normal window/namespace/retention guards.
The owning Started callback returns failure, entering Abort
before normal SIGTERM or Wait. A failed signal or terminal observation is a failed
experiment, even when cleanup succeeds. These observations do not identify actual
termination: [the supervisor](../../tools/unbound-build/startup.go) now records
`Signal` from the real `syscall.WaitStatus` after Wait. Exit -1 alone cannot prove
SIGKILL. Zero signal is omitted from JSON, preserving normal receipt shape and
the unchanged strict normal analyzers.

The fixed `on` raw rejection activates only after full attachment under normal
guards. Sample the real owned file with a fixed 64-byte rejection predicate for
at most one second, preserving normal clock/poll/namespace/stderr guards and the
8-MiB raw retention bound. Retain the first actual rejecting size and specific
cause; a below-threshold timeout or another guard failure is different evidence.
The trigger records overshoot; 64 bytes is a sampled rejection threshold, not a
physical growth ceiling or approved performance budget. No arbitrary PID, signal,
threshold, path, command or operator fault text is accepted.

## Failed capture before reaping

`AbortFailure` uses separate trigger/capture observations. The trace stays failed
and its first cause remains first when cleanup or decoding also fails. Clear only
the original private file before Wait, then retain raw bytes, observed size and
retained count, complete or bounded partial stderr, original helper receipts and
hashes. `RawComplete` records bounded capture completion with matching observed
size; it does not qualify native trace content. Preserve a separately changed raw
snapshot after decoding rather than replacing the original bytes.

After successful clear and complete raw capture, invoke only the full fixed vector:

```text
/usr/bin/kdump -H -T -n -d -x -m 128 -t cui -f OWNED_FILE
```

Failure-only decoding retains normal ownership/namespace, 30-second/300 sampled
poll, 8-MiB raw, 2-MiB stderr and 16-MiB output guards. Its helper keeps the existing
one-second command/output completion, five-second reap and two-second absence
bounds, with 64-KiB helper stderr. It does not replay sticky failure or the tiny
64-byte rejection predicate. Check raw stability and normal guards afterward.
An explicit empty successful decoder output is distinct from a missing/failed
decoder, with separate attempted/completed observations and the hash of empty
bytes. Partial original decoder output remains when a helper fails.

`DecodedComplete` means successful bounded helper completion, not accepted trace
semantics. No failure collector calls the normal summary/envelope checker to
manufacture acceptance. Original driver/outer failures, actual wait status and
independent build/tool/export/process/path/VM lineage must still be checked by
the future native caller/analyzer. Unknown cleanup, missing cause, namespace
drift, cap trip or raw drift cannot qualify a native failure. Methods are serial;
repeated failed capture returns the recorded failed observation without repeating
helpers or claiming a new live observation. Files are never removed by this adapter.

## Portable validation and remaining work

[Behavioral regressions](../../tools/unbound-build/startup_failure_test.go) use
real disposable host session leaders for interruption, actual SIGTERM/SIGKILL
WaitStatus and independently observed child/group absence. Synthetic OpenBSD
metadata and trace helpers test completed attachment ordering, wrong/early/failed
signal rejection, real 63/64/65/4096-byte file boundaries, bounded below-threshold
timeout, normal retention independence, full clear/decode order before reap,
explicit empty output, decoder/clear failures, partial retention and raw drift.
Unrelated stderr/retention/poll/clock failures cannot satisfy the tiny rejection.
Normal controls and their JSON shape remain strict. Relevant race tests and bounded
thread/FD-routing parser fuzz are required on the frozen clean signed candidate.
Candidate-specific checks are recorded below after execution.

This component does not execute OpenBSD resolver failures. Native CLI/receipt
export, strict independent failure-admission regressions and the two fresh failure
runs plus a third fresh clean ten-control run remain #55. Complete post-start
resource limits remain a separate slice. Packet/emission/capability #56/#57,
proposed profile/budget #53, historical EOF/25/460 SERVFAIL, production confinement,
backend adoption, recovery/load/soak and explicit personal-use acceptance stay
open. Existing native receipts and original failures are unchanged. Cross-builds
and host children cannot establish native support or stability.


## Candidate-specific portable receipt

Executed source `e4b14a77d97e15c17f8b47c87ec50edfc2e9e756`, tree `b37fd9f4a1a94472a8c3d6072376e44208eb2133`, resolved base
`c8b5d3a0134edf7cd98e72c0d42a7f100ecc674e`; actual PR title
`test(dns): add owned startup failure capture prerequisites`. Clean checks ran 2026-10-12T03:25:58.906921+00:00 through
2026-10-12T03:27:26.653473+00:00 UTC on Darwin 27.0.0 arm64, pinned Go 1.27.1 /
Python 3.14.7. No native experiment was run.

`make verify` passed repository/link/license/configuration checks, ShellCheck,
secret scanning, 295 Python regressions, Go tests/vet and OpenBSD AMD64 cross-builds.
Focused startup/lifecycle/collector/failure regressions passed, including all eight
failure tests and their negative subcases. Real owned host-child/helper PID and
group absence were independently required. Builder and summary-checker race tests
passed. `FuzzStartupTraceThreadAndRoute` ran 30 seconds with two workers and
1,038,373 executions without failure, capped at 65,536 total input bytes.
Trusted SSH contributor signature and matching author DCO were verified separately.

| Executed check | Retained log SHA-256 |
|---|---|
| signature | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| dco | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| verify | `109760b26f8eb9814e502b23f17d306c9f156bc0a0b0f2c6da6d888d6133d703` |
| failure-regressions | `08eace9cb01f855b8bb89292a9be52434af295fa1da2649762cf0e8b56cd9b0e` |
| race | `d863b7966f41e7b3e6117065e69ba6c0118671a222a647d90266ae24ffd1a76a` |
| collector-fuzz | `e5d78800fc580622a5a18fef3696618d32ca495b4e8fd56d424a7aa893fbc6a7` |

The following receipt-only descendant preserves all executed Go inputs. Final PR
head/tree/base/title, fresh clean `make verify`, contributor signatures and author
DCO are recorded in PR review evidence separately. The source above supplies host
fixture evidence only; it is not a native candidate or failure qualification.
Existing resolver patch, native build/transport/normal analyzers, normal native
receipts and historical failed runs are unchanged. Native integration, independent
failure admission, both fresh failures and the subsequent clean repeat remain #55.


## Separate caller integration

The subsequent [#125 caller/admission component](native-failure-integration.md)
uses these primitives without changing their scope or promoting portable tests
to native evidence. It adds fixed CLI choices, bounded full exports and independent
failed-run analysis. Two fresh failures and the third clean repeat remain #55.
