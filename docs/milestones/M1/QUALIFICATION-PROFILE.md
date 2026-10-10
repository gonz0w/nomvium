# Native qualification profile

Status: Proposed review candidate; not frozen, executed or accepted.
Owner: Cam. Tracking: [#53](https://github.com/gonz0w/nomvium/issues/53).
Refs [M1 gate #22](https://github.com/gonz0w/nomvium/issues/22) and
[load/soak #61](https://github.com/gonz0w/nomvium/issues/61).
Requirements: M1-01–M1-09, LOAD-01 and SOAK-01.
Authority: [PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md),
[scope ADR](../../adr/0001-private-scope-and-stability.md) and
[personal-use gate](../../testing/stability-gate.md).

This document makes the existing proposed budgets reviewable and defines how a
future run must instantiate them. It does not approve those budgets, select a
production backend or qualify a release. Git holds the profile and run receipts;
GitHub holds review status and blockers. Maintainer review freezes the profile specification. A later concrete environment
and bounded runner admission are also required before a qualifying run. Profile
review can finish before that runner exists; it does not depend on executing #61.

## Target and topology

The proposed reference target is an AMD64 OpenBSD VM with two reserved vCPUs and
2 GiB fixed RAM, hardware acceleration, no memory ballooning/CPU oversubscription,
and separate synthetic client and authority peers. A physical AMD64 alternative
needs its own reviewed profile and comparison; results cannot be pooled with VM
results. The existing two-vCPU/2-GiB QEMU TCG loopback lab remains a functional and
diagnostic profile. It cannot supply this profile's load/performance acceptance.
No qualifying target has been provisioned or identified by this document.

Use three isolated paths: an allowed IPv4/IPv6 query network from independent
clients to the device under test (DUT); a DUT-to-authority/upstream network; and a
management path for the fixture controller. An additional denied client network
exercises recursion ACLs. DUT listeners bind only to the declared fixture
interfaces. Peers have no route to a live LAN, VPN, public DNS or Internet; no host
filesystem mounts or live DHCP advertisements are permitted. Freeze routes, ACLs,
MTU, addresses and network ownership in the sanitized run manifest. Test negative
namespace containment against an observing synthetic upstream, not real DNS.

Provision client/authority/collector capacity independently of the DUT allocation.
A shared host must reserve capacity for them and report host contention. Generator,
authority, storage or network saturation invalidates a performance comparison;
it never becomes a smaller silently accepted offered load. Controller/collector
failure must cause bounded owned teardown and a retained partial/invalid run.

Instantiate the following before the first qualifying run; blank or unreviewed
values prevent admission, rather than representing support claims:

| Receipt | Required identity or observation |
|---|---|
| Source | Signed candidate commit/tree, clean status, full fixture/generator/analyzer inputs and actual executable hashes. |
| Runtime | OpenBSD release/architecture, relinked kernel, authenticated installed patches, native Unbound/checkconf/control/NSD versions and digests, built and active modules. |
| Virtualization | Physical host CPU/model, host OS, hypervisor/version, actual acceleration, vCPU reservation, RAM, virtual NIC/storage models and competing workload. |
| Networks/peers | Isolated topology, IPv4/IPv6 routes and ACLs, exact client/authority/collector identities, listener endpoints and ownership. |
| Daemon configuration | Full synthetic configuration hashes, thread/cache/timer/TCP/log settings, launch method, login class, inherited/effective limits, UID/GID/groups and observed chroot/pledge. |
| Corpus | Public synthetic zone/anchor hashes, expected answer oracle, generator seed/order, TTLs/signature validity, authority serials and clock offsets. |
| Measurement | Offered schedule, generator capacity, clocks, query deadline, quantile calculation, interval boundaries, resource sampling and evidence bounds. |
| Review | Maintainer decision linked to this profile revision and concrete manifest; explicit deviations and unavailable capabilities. |

Existing [image](../../../tools/openbsd-image.json) and
[patch pins](../../../tools/openbsd-patches.json) identify the research starting
point: OpenBSD 7.9 AMD64 and patches 001–034 reviewed on 2026-10-08. The
[native evidence](../../testing/native-lab.md) observes Unbound 1.26.1 and NSD
4.15.2. These are historical identities, not a claim that the patch set is current
or a promise of hardware support. Review release/security updates at run entry;
changed pins/configuration/runtime require a new identified profile revision and
affected qualification. Preserve prior failures and receipts.

## Reference corpus and offered load

Proposed corpus: 128 fixed request definitions, half intended cached and half
private-authority, rotated deterministically within each class. Cached definitions
include 16 each of signed A, signed AAAA, alias and signed NXDOMAIN; private
definitions include 16 each of A, AAAA, PTR and NXDOMAIN. Private forward names use
`home.arpa`; reverse data uses documentation-only addresses. Signed cached names
use the existing synthetic validation island. No real queries or host inventory.
All expected answer/provenance/RCODE/AD data must come from an independent oracle.
DNSSEC denial, bogus/time/anchor faults, NODATA, TCP fallback and hostile inputs
remain separate functional cases; this corpus does not replace those tests.

Use a fixed 50/50 class mix and equal IPv4 UDP, IPv6 UDP, IPv4 TCP and IPv6 TCP
shares: eight class/transport streams, 62.5 scheduled queries/second each, 500
aggregate QPS. The proposed TCP baseline reuses one established connection per
stream; connection setup/churn is measured separately and cannot borrow its
latency result. Each request has one attempt and a two-second deadline, including
connection/reconnection time when incurred. Preserve every error without retries.
Warm-up and cache preparation are outside measurement and explicitly timed.
Cached records use 3600-second TTLs; verify effective positive/negative cache limits
and sufficient remaining TTL for each 30-minute arm. Private-authority records
use zero TTL to exercise the independent authority path. Signatures cover the
entire run; no clock override is used in performance runs.

The intended cached stream is not proof of an actual hit. Record native hit/miss
counters and direct upstream observations. Misses, refreshes and TCP reconnects
remain in that stream's latency/error accounting; report them separately without
removing them. During the 24-hour soak normal TTL expiry is expected, and refreshed
answers must still match the oracle. Freeze corpus/configuration bytes before
measurement; no adaptive cache, timeout, worker or load tuning within an arm.

Schedule requests by elapsed monotonic time independently of completions. Retain
scheduled, attempted, completed, late, unsent and timed-out counts per stream and
interval. A client that slows its schedule when DNS slows cannot establish 500 QPS.
Late/unsent requests invalidate the offered-load gate and remain visible. Drain
outstanding requests only up to their declared deadline after an interval; do not
extend its measurement window to manufacture the required rate. Report successful
latencies and failures separately; a success-only percentile cannot pass the error
gate. Latency includes client waiting/connection work, with schedule lag retained.
Use nearest-rank p95 (sorted sample at ceiling of 0.95 times the count), both per
stream and aggregate, plus per-minute counts/quantiles and maximum latency.

## Budgets and matched comparison

The original numeric proposals are retained unchanged. New workload details in
this document are also proposals for review, not measured capabilities.

| Measure | Proposed criterion | Accounting boundary |
|---|---|---|
| Reference load | 500 QPS for 30 continuous minutes per arm; 900,000 scheduled requests. | Same corpus/mix/target across matched arms; all eight streams present. |
| Latency | Intended cached and private/local p95 <=20 ms; <=10% regression against matched baseline. | Require both limits for each stream and aggregate; misses/errors cannot be hidden by reclassification. Compare with-management p95 divided by without-management p95; retain raw durations. |
| Correctness/errors | Zero unexpected timeouts, corrupt/wrong answers or SERVFAIL in healthy intervals, including management-attributable failures. | Unknown attribution is an unresolved failure. Designed refusals, validation failures and outage errors are separately retained. |
| Resolver memory | Steady baseline resolver RSS <=256 MiB. | Sample every second; include all resolver processes and report shared-page accounting. This is a sampled bound, not proof of transient peak usage. |
| Other resources | Record CPU, FDs/limits, cache/log/disk use, controller/authority RSS and peak reload observations. | No invented CPU/FD numeric pass threshold. Exhaustion affecting healthy DNS fails RESOURCE-01; unmeasured peaks remain unavailable. |
| Baseline soak | 24 continuous hours at the declared 500 QPS mix; 43,200,000 scheduled requests. | Retain all healthy/fault/repair intervals and resource observations; no unexplained attributable errors or unbounded growth. |

Proposed load comparison: three independently fresh pairs, alternating
without/with, with/without, without/with controller order. Each arm measures a
full 30 minutes after the same bounded warm-up; retain every pair individually,
with no best-run selection or averaging away a failed arm. Both arms use the same
source/runtime/configuration/corpus and equivalent initial cache/process state.
Record client/authority/host resources alongside DUT data.

The with-controller research workload proposes one bounded native status read per
second and one validated synthetic record publication per minute using the exact
method under review; record every operation and postcondition. No command output
may grow without a declared cap. Compare with no controller work in the paired arm.
A reload/update method with retained continuity failures is not eligible for a
healthy publication claim until its gate is resolved. Do not replace it silently
with a different method to pass the workload. Diagnostic tracing/probes stay off;
a separate instrumented run is not a performance baseline.

This controller is a lab stand-in. A future Go management service, browser or
privileged helper must repeat its own load/continuity cases when implemented;
fixture performance cannot establish their independence or resource budget.

## Soak, fault windows and outcome rules

One uninterrupted 24-hour soak follows the same reviewed workload/candidate. Freeze
the fault schedule and expected affected streams before launch: controller
absence/kill/restart, qualified publication operations, upstream outage/restoration
with both primed and uncached controls, and resolver restart as a distinct outage.
The future runner design must state each operation's exact barrier, duration,
recovery bound and oracle before admission; this document does not invent a product
recovery promise. Healthy traffic outside an intentionally affected stream/window
still has a zero-error gate. Controller absence never authorizes a DNS outage.
Reboot, disk/log blockage, floods and FD/memory exhaustion require their own bounded
RESOURCE-01/REBOOT-01 cases, not destructive faults on an undeclared shared host.

Mark expected outage/validation/ACL results using the predeclared window and
independent cause receipt. Never move a window after seeing an error. Record
observed return to health using independent answers/state, not command success.
A timeout/error outside its exact expected window fails the applicable gate.
Retain failed characterization and successful repair separately. Missing sampling,
clock jumps affecting validity, generator overload, incomplete chunks, analyzer
rejection or failed teardown invalidate the run and cannot yield a pass.

Sample resources every second and retain interval summaries plus raw observations.
Report initial/final and interval trends, cache occupancy, process restarts and
observed reload maxima; no sample-only claim of true peak RSS/FD use. Any unexplained
growth stays unresolved. A shorter run, reboot, controller/collector interruption,
or candidate/configuration change cannot be stitched into a 24-hour pass. A changed
behavioral candidate restarts affected load/soak qualification; original failures
remain authoritative. Documentation-only changes do not rebind old run identities.

Before admission, a separate bounded collector pilot must set memory, individual
query/raw-response, chunk/file, aggregate artifact/disk, duration and pending-request
limits in the reviewed runner design. Provision storage from the complete 43.2-million
sample budget with margin. Stream bounded artifacts outside the DUT; a full disk
or size limit fails visibly with partial receipts rather than dropping slow/error
samples. Preserve all compact per-request outcomes and bounded raw answer evidence
sufficient for independent oracle verification. No unbounded in-memory query list,
new database, runtime dependency or synchronization service is approved here.

## Supported scope and exclusions

| Capability | Boundary for this profile |
|---|---|
| Native runtime | Exact reviewed OpenBSD AMD64 target and stock native binaries only. Other architectures, physical hardware and versions need separate receipts. |
| DNS transports | Independent IPv4/IPv6 UDP/TCP, functional fallback and declared TCP baseline; no DoH/DoQ listener acceptance. |
| DNSSEC | Synthetic private validation island plus complete VALIDATE-01 cases. No root/public chain, live Internet latency, public signing/key rollover or global bypass acceptance. |
| Private namespaces | Deterministic forward/reverse data and observing-upstream containment. NSD as test peer does not adopt an authority/update backend or M2 ownership semantics. |
| Transport policy | TLS-01 remains required if the selected native mode exists; missing capability is unsupported/deferred and explicitly reviewed, never passed. Encrypted mode cannot silently fall back to plaintext. |
| Serving/recovery | Exact tested native launch/control/publish methods only; helper/browser independence, durable multi-daemon transactions and production confinement remain separate. |
| Filtering/DHCP | No blocklists, scoped policy, real leases, EdgeWall mutation or generic DHCP-provider acceptance in M1. |
| Release/operations | No installer, public listener, production configuration, redundancy/HA, live cutover or personal-use permission. |

## Review and freeze procedure

For #53, maintainer review must identify the exact document revision, selected
target class/runtime policy, topology, corpus/mix/connection policy, unchanged
original budgets, new comparison details and exact scope exclusions. Record this
specific profile decision in a reviewed Git change linked from #53. Until that
decision, this document remains proposed and #53 remains open; no label, general
"continue", unrelated component merge or short sample is profile acceptance.

Concrete host/runtime/corpus hashes and bounded runner design are later run-admission
conditions owned by #61. They do not block review/freezing of this specification or
create a reverse dependency on #61. A frozen profile alone cannot admit a run with
missing environment/collector bounds, and approving those bounds never weakens
this specification. A material change to the target class, workload or budgets
needs a reviewed profile amendment before execution. A later amendment records
rationale and affected requalification, never retroactively changes an old run's
oracle or budget. GitHub remains the live acceptance tracker.

[NATIVE-01 through CLEANUP-01](TDD.md#requirement-traceability), historical unknown
causes/continuity failures, [#58](https://github.com/gonz0w/nomvium/issues/58),
[#59](https://github.com/gonz0w/nomvium/issues/59) and
[#60](https://github.com/gonz0w/nomvium/issues/60) remain separate prerequisites
for full M1 acceptance. LOAD-01/SOAK-01 execution belongs to #61 after profile and
runner admission. This review adds no generator or multi-peer network runner.

M5 still requires at least seven continuous combined days, feeds/DHCP churn,
proposed 100,000 rules/10,000 private records, measured release resource budgets,
backup/upgrade/security/browser evidence and explicit candidate acceptance.
Neither a reviewed M1 profile nor an M1 load/soak pass satisfies that boundary.
