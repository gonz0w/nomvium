# Native resolver qualification requirements

Status: Draft. Owner: Cam. Date: 2026-10-08.
Isolated research spike authorized on 2026-10-08; see [scope](README.md).
Related: [EDD](EDD.md), [Test Design](TDD.md), [product scope](../../product/PRD.md).

Establish native resolver protocol, failure and recovery behavior before developing
management mutations. The result is a qualified lab baseline and documented
implementation decisions, not an operator appliance or personal-use approval.

## Requirements

| ID | Required outcome | Parent |
|---|---|---|
| M1-01 | Record exact OpenBSD release/patch, architecture, native binary digests/build/modules and fixture identity. | DNS-01 |
| M1-02 | Independently verify A/AAAA, positive/negative answers, aliases, UDP/TCP, IPv4/IPv6 and TCP fallback with deterministic fixtures. | DNS-02 |
| M1-03 | Verify valid/bogus/unsigned DNSSEC, trust/time failures and observable diagnostics without global validation bypass. | DNS-02 |
| M1-04 | Verify declared private ACLs and local namespace/reverse containment, including unknown local names. | DNS-04 |
| M1-05 | Measure serving continuity during management absence/process death and during each available reload/update method. | DNS-07 |
| M1-06 | Reject invalid candidates and characterize crashes/interruption/acknowledgement loss during native publication and rollback. | DNS-07 |
| M1-07 | Verify unavailable/slow upstream, cache retention and explicit encrypted-mode failure behavior where available. | DNS-04 |
| M1-08 | Exercise reboot, full disk/blocked logs, resource pressure and listener/control protections in disposable fixtures. | DNS-07, DNS-09 |
| M1-09 | Retain repeatable source-bound evidence and verify fixture teardown; mark missing capabilities and failed cases honestly. | DNS-11 |

## Proposed profile and budgets

The [qualification profile](QUALIFICATION-PROFILE.md) makes these unchanged
proposals reviewable with explicit topology, workload, measurement and admission
boundaries. It is not frozen or executed; [#53](https://github.com/gonz0w/nomvium/issues/53)
tracks the maintainer decision. Historical TCG fixtures do not qualify its performance.

Initial functional profile: disposable patched OpenBSD 7.9 AMD64, 2 vCPU and
2 GiB RAM, separate synthetic client and authoritative peers, isolated test
networks and a separate management path. Refresh the release at entry. This is
a lab profile, not a hardware/support promise.

Proposed baseline load: 500 queries/second for 30 minutes using a fixed corpus
of cached and deterministic private-authority answers, with TCP/IPv6 cases retained.
Compare against the same native fixture without management load. Target cached/
local p95 <=20 ms and <=10% latency regression; allow no management-attributable
timeouts, corrupt answers or unexpected SERVFAIL. External Internet latency is
not a pass/fail input. Record cache misses and designed refusals separately.

Initial resolver RSS target <=256 MiB at this baseline; record peak reload memory,
CPU, FDs and observed limits. These are proposed budgets to validate/review, not
measured results. Saturation experiments report the limit and recovery rather than
claiming unlimited QPS. M1 includes a 24-hour baseline soak; M5 requires a longer
combined candidate soak including feeds and DHCP. Do not silently weaken budgets.

## Exclusions

No product console, production helper, native installer, public listener, live
cutover, external blocklist or EdgeWall mutation is required for this milestone.
Build facts and lab DNS serving must be reported separately from product behavior.
