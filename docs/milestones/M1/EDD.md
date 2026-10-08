# Native resolver qualification design

Status: Draft. Related: [PRD](PRD.md), [Test Design](TDD.md).
Isolated research spike authorized on 2026-10-08; see [scope](README.md).

The initial harness uses a checksum-pinned independent OpenBSD image copy,
QEMU snapshots and restricted user networking with loopback-only SSH. There are
no host mounts, bridged interfaces or outside guest routes. A supervisor owns the
guest process group and tears it down on controller EOF, failure or termination.
The runner rotates and revokes the public fixture bootstrap key before tests.
Independent queries use the guest's base `dig` against loopback Unbound on port
15353. The next slice adds authenticated offline syspatches/reboot and a separate
native NSD process on loopback port 15454 serving freshly signed test zones. A Go
standard-library fixture writer supplies Ed25519 signatures, signed denial and
deliberate faults. No private signing key is persisted. Fixed local trust anchors
establish an isolated validation island without bypassing DNSSEC globally.
Separate VM/client networks and production authority selection remain subsequent work.

## Fixture boundary

Use a disposable OpenBSD guest with separate synthetic DNS client and controlled
authoritative peers. Restrict fixture networking so DHCP/RA/listeners cannot reach
the operator's LAN. Resolver root access and native configuration changes are
allowed only inside the declared disposable fixture. Guest credentials remain
outside source; sanitize manifests. No SSH target or host inventory is embedded
in this packet. Select an available lab mechanism after the scoped review.

## Native experiments

Collect OS/patch and binary/build/module receipts before exercising behavior.
Use deterministic authoritative zones with signed-valid, signed-bogus and unsigned
answers; retain serials/trust anchors as synthetic public fixture inputs. Independent
clients check answers and timing, while control observations inspect daemon state.
Actual clients must exercise UDP/TCP and IPv4/IPv6; compilation cannot waive them.

Evaluate only commands/capabilities present in the measured build. Prepare private
candidate files, validate them with native check tools, and measure changes with
a continuing query stream. Separate record-only, policy and listener changes;
some changes may require a restart. Compare ordinary/cache-preserving/incremental
paths where present without relying on newer experimental upstream commands.

## Publication and recovery experiment

Capture before/after files, observed daemon generation and independent answers.
Interrupt preparation, validation, file publication, native reload, postcondition
checks and durable acknowledgement separately. Simulate lost responses and failed
rollback. Record which generation is actually serving rather than guessing from
command exit. File replacement, multiple daemon updates and cache state are not
assumed atomic. M1 results select the subsequent apply/recovery ADR.

During controller death, healthy native DNS must keep serving. During an intentional
resolver kill/reboot, measure actual outage and recovery separately; this test
does not claim a single daemon survives its own termination. Independent expiry
and filtering semantics are later native gates and cannot be inferred from M1.

## Privilege and abuse

Keep native control inaccessible to query clients. Confirm listener ACLs with
unauthorized IPv4/IPv6 peers. Constrain collection output/time and account for
children, FDs and memory. Test invalid file permissions/owners/symlinks and blocked
diagnostic paths in the guest. Characterize actual local peer credential and
pledge/unveil support before choosing the product boundary; no confinement claim
is made by a cross-build or read of a manual.

## Load and evidence

Run the [proposed profile](PRD.md) against controlled answers. Preserve comparable
baseline/candidate corpus, arrival schedule, durations and client counts. Record
timeouts/RCODEs, p50/p95/p99, CPU/RSS/FDs, cache state, restart/reload timestamps and
resource recovery. Keep errors visible; do not discard failing samples or infer
success from an empty log. Teardown verifies guest/peer processes and isolated
network resources were removed. An interrupted or unverified cleanup is unqualified.

## Decisions remaining

The lab transport, supported resolver build/modules, authoritative backend,
native operation set, privilege transport, persistence and outage budgets require
recorded evidence/review. M1 does not define speculative HTTP routes or daemon names.
