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
