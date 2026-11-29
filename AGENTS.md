# Agent instructions

1. Read README, CONTRIBUTING and relevant milestone documents before editing.
2. OpenBSD is the runtime target. Cross-builds and macOS/Linux fixtures do not
   establish native support. Use disposable OpenBSD networks for native tests.
3. The user authorized development setup and specifications on 2026-10-08.
   M0 permits tooling/documentation. Product implementation requires approved
   scoped PRD/EDD/Test Design, or an explicitly authorized research spike.
   Preserve session authorization; ask only about genuinely unresolved decisions.
4. Private LAN/VPN DNS, filtering and DHCP integration are the first-release
   scope. Public authoritative hosting is deferred. Personal use requires the
   documented native stability gate and explicit maintainer acceptance.
5. Prefer OpenBSD base facilities and Go standard library. Significant new
   dependencies require review and an ADR. No SPA, UI kit, runtime Node/Python,
   container platform, general broker or external database by default.
6. Follow BSD Classic: semantic HTML5, Go templates, project CSS and locally
   pinned HTMX; keyboard/no-JS/light-dark/reduced-motion behavior is required.
7. Management and DNS serving remain independent. HTTP handlers/templates never
   invoke native commands. Privileged operations use typed validation and caller
   authorization; never interpolate untrusted data into shell execution.
8. Separate desired, published and observed state. Detect drift. Apply/recovery
   work requires intent, validation, bounded operations, postconditions and
   honest uncertain outcomes. Do not assume cross-daemon atomicity.
9. Treat DHCP names, feeds, zone imports and DNS traffic as untrusted. Preserve
   record provenance, expiration and namespace authority. TTL is not lease expiry.
10. Use meaningful behavioral/regression tests and bounded parser fuzzing.
    Run make verify for foundation changes; product changes add relevant native,
    contract, race/fuzz, security and recovery gates. Update compatibility evidence.
11. Keep signed Conventional Commit history and author DCO sign-offs. Do not
    disable signing when unavailable. Leave PRs open for maintainer review; do not
    merge, publish, install services or cut over a live network without authorization.
12. Never commit secrets, private keys, real query histories, host inventories,
    production configuration dumps or generated fixture credentials.
13. Research is evidence until adopted in an ADR/EDD. Do not invent detailed
    future APIs, service names or wire schemas before their milestone design.
14. Do not spawn agents unless the user explicitly requests parallel agent work.
15. Follow docs/engineering/github-workflow.md and the stable milestone index.
    Inspect open PRs and native blockers before pickup; select an unblocked Ready
    issue with approved design or authorized research scope. Split broad future
    planning into reviewed implementation slices before coding.
16. GitHub owns live status, priority and dependencies; Git owns design/evidence.
    Maintain exactly one status label and matching Project Status/Phase/Priority,
    milestone, native parent and blocked-by links manually. Use Refs for broader
    gates; Closes only for a fully satisfied scoped outcome. Never infer phase,
    native, browser, performance or release acceptance from a component merge.
17. Batch related implementation, tests, documentation and evidence into coherent
    reviewable PRs; multiple bounded issues may share one PR. Continue a suitable
    open PR within authorized scope, preserving explicit approval boundaries,
    individual issue criteria/blockers and fresh candidate evidence. Do not split
    PRs merely at each helper, codec, fixture or evidence update.
18. The maintainer clarified on 2026-10-15: batch similar work across related
    issues and continue until a PR is created or the suitable existing PR is
    updated. Do not finish an implementation turn with only a plan, local commit
    or pushed branch. Create and attach one consolidated PR, keeping it Draft
    while the declared capability is incomplete; continue related authorized
    work in that PR and request merge review at the capability boundary.
    A failed native gate blocks its dependent execution/acceptance, not independent
    authorized implementation or tests. Inspect unfinished work inside an active
    or Validation issue even when the Ready queue is empty. Preserve real approval,
    authority and native prerequisites. Fold batching-guidance changes into the
    capability PR rather than opening a separate process-only PR. If PR delivery
    is genuinely blocked, preserve the work and report the exact blocking action
    and limitation; do not silently replace the requested PR with a branch link.

## Task context

Use the [local task context](docs/engineering/agent-tasks.md) for the compact shared
packet and repository command/path index. Existing instructions, required reviews
and source/native execution and acceptance gates remain authoritative.

## Agent Temper routing

Apply the pinned [method](.agent-temper/METHOD.md), the selected
[Codex profile](.agent-temper/profiles/codex.md) and [project policy](PROJECT.md)
alongside all existing instructions. Only when delegation is already authorized,
use the policy's bounded role routing, explicit fallback and default serial limit.
The lead owns tracker updates and integration and verifies returned evidence;
final review must be separate from authorship. Routing grants no permissions,
concurrency or native authority, and source parsing does not prove runtime use.

## Storage prevention

Follow the [artifact lifecycle](.agent-temper/docs/reference/artifact-lifecycle.md)
and [local storage gates and retention](docs/engineering/storage.md) before
substantial output. Include external run roots and concurrent demand. Preserve
source, current work, canonical inputs and backing chains; no broad purge.

## Backlog delivery

Follow the authoritative [central delivery contract](https://github.com/gonz0w/suite-standards/blob/5b5a36ea63989357c62eba132bec6f59c9e4f1e3/docs/backlog-delivery.md)
and [rollout](https://github.com/gonz0w/suite-standards/blob/5b5a36ea63989357c62eba132bec6f59c9e4f1e3/docs/backlog-delivery-rollout.md)
at Suite-Standards `5b5a36ea63989357c62eba132bec6f59c9e4f1e3`.
Product independence and installer ownership follow the [central boundary](https://github.com/gonz0w/suite-standards/blob/5b5a36ea63989357c62eba132bec6f59c9e4f1e3/docs/standards.md#product-independence-and-bootweave-boundary). Product profiles, setup/commissioning code and Bootweave usage instructions stay in this repository; Bootweave is an external generic installer with no product dispatch or runtime dependency. Existing execution/authority and qualification holds remain.

Adoption owner: delegated LAB product lane; [issue #221](https://github.com/gonz0w/nomvium/issues/221).

WIP:2 active batches per repo,1 per implementer; Blocked/Review count.
[PR #219](https://github.com/gonz0w/nomvium/pull/219) merged the inherited
administration and filtering source batch. Follow the linked GitHub issues for
remaining work and status. Native/resource/settlement and MVP guarantee decisions
still gate acceptance. Closed fixture grants are not reusable; installed P/M/F
still refuse.
Checks/holds: make check lint secrets; focused pure/intercepted Go tests, scoped
vet and OpenBSD cross-builds as applicable. Full/native acceptance remains
required and held; Actions stay disabled.

Local mapping: legacy Validation means source awaiting acceptance; issue text
names blocked reasons and it still counts as WIP. The inherited-WIP exception
covered instruction/backlog maintenance in that held batch and did not authorize
a new custom architecture batch. Review at2026-10-24 handoff.
Existing safety, independent review, signatures, evidence and acceptance rules
remain; this pointer does not enforce unrelated advisory profiles or grant effects.
