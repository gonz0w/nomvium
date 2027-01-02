# Development roadmap

Live work and dependency tracking: [GitHub roadmap index](github-roadmap-index.md)
and [canonical workflow](../engineering/github-workflow.md).

Design status: Draft sequence. Private-first scope and stability before personal use are
accepted. Milestone packets require scoped design acceptance before implementation.

| Milestone | Outcome | Exit evidence |
|---|---|---|
| M0 | Repository foundation and design baseline | Local checks, provenance, scope decision, draft packet and honest bootstrap status. |
| M1 | Native resolver and recovery qualification | Exact OpenBSD/daemon receipts, protocol/validation/lifecycle/apply experiments and backend decisions. |
| M2 | Private DNS management | Qualified authority, records/ownership/import-export, safe apply/drift/recovery, authenticated CLI and Go/HTMX shell. |
| M3 | Filtering and resolution policy | Explainable scoped rules/feeds, exceptions/pauses, cache effects, signed-name behavior and bounded updates. |
| M4 | DHCP integration | EdgeWall shared contract, source adapters, collisions/expiry/reuse, disconnect/resync/restart acceptance. |
| M5 | Stability and personal-use candidate | Combined native abuse/recovery/load/soak, backup/restore/upgrade and manual usability acceptance. |
| Later | Public authoritative management | Separate request and public-hosting/security design after private qualification. |

Each milestone retains previous accepted behavior. Add design/test packets as a
milestone becomes active; avoid speculative detailed future APIs. M1 answers the
native questions that determine M2's apply, privilege and persistence contracts.
M5 acceptance does not automatically authorize installing or migrating live DNS.

## Optional private DNS provider study

Use the [pinned provider management standard](../providers/README.md) for
this study. The local snapshot includes the schema and synthetic exchanges.

[Provider research #409](https://github.com/gonz0w/nomvium/issues/409) builds
on the [private record model](M2/records-PRD.md) and
[owner semantics](M2/owner-state-semantics.md). At
[Aervium M7 entry](https://github.com/gonz0w/aervium-core/issues/130), evaluate
a single non-apex A record in an isolated, pre-bound private zone. Aervium
owns tenant identity, hosted-zone association and change status. Nomvium
retains local record ownership checks, publication and recovery.

Evaluate strict versioned JSON over HTTPS with mutual TLS for discovery,
observation and generation-bound preview only. Reject stale state, manual
and DHCP conflicts, overlapping scopes and split views. Keep publication
acknowledgement separate from independent DNS answers. Review the shared
schema and native failure cases before any adapter work.

This optional study adds no first-release gate, listener, write path or
runtime dependency. Keep standalone DNS available during management loss.
[Public hosting #27](https://github.com/gonz0w/nomvium/issues/27) stays deferred.

## Release sequence

Use the [execution queue](https://github.com/users/gonz0w/projects/3/views/6)
for open work and the [Ready view](https://github.com/users/gonz0w/projects/3/views/3)
for authorized pickup. Check native prerequisites before starting. Queue position
alone grants no execution authority.

M1 has two paths that can advance independently. The protocol and namespace
matrix feeds recovery testing. Native bootstrap and matched probes feed
collector and continuity testing. Both paths must supply their evidence
before the reference load, soak and backend decision. The
[frozen profile](M1/QUALIFICATION-PROFILE.md) defines the comparison.
The [installer handoff](M2/bootweave-appliance-requirements.md) has its own
package, commissioning and restart checks.

## Dashboard pickup

The [dashboard roadmap](../ui/dashboard-roadmap.md) is documentation-only planning
with uPlot selected for future qualified time series. No public management contract
or product telemetry is qualified today; M1 remains native research, not UI work.
After backend/apply adoption and an approved M2 PRD/EDD/Test Design, start with a
bounded HTML service/publication attention snapshot. A first uPlot resolution panel
requires separately approved aggregate/history semantics and dependency review.
Zone/activity views follow M2 contracts; filtering and DHCP views follow M3/M4
contracts and native evidence. M5 retains combined stability and explicit acceptance.
The plan owns proposed budgets and stable DASH requirement/test IDs; it neither
approves implementation nor chooses future API routes, storage or collectors.

## Suite service reuse

At milestone entry, check existing Suite services and planned capabilities before
building a parallel implementation. Prefer qualified reuse. Record any gap, local
fallback and recovery test in the owning issue. Preserve standalone operation and
all native gates.

- [#409](https://github.com/gonz0w/nomvium/issues/409) Prefer Aervium for Route 53 resource identity and change status (gonz0w/aervium-core#130). Nomvium owns publication. Preview one delegated private A record and reject manual or DHCP collisions. Future writes require independent authoritative observations and restart recovery.
- [#78](https://github.com/gonz0w/nomvium/issues/78) Prefer Arxwall as a lease source where qualified. Keep lease authority with DHCP and DNS publication here. Verify expiry, address reuse and stale source behavior without disturbing manual records.
