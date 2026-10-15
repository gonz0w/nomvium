## Problem and behavior

Describe the concrete problem and resulting behavior. Keep the change bounded.

## Tracking and design

Refs OWNER/REPO#N (broader gate, related work or partial outcome).
Closes OWNER/REPO#N only when merging satisfies every criterion of that issue.

For a batch, list included issues, their prerequisite order and the shared
observable result. Identify which outcomes close and which retain acceptance
work. Related implementation, tests, documentation and evidence share this PR.
State the implemented observable result, remaining criteria and merge-review boundary.
Keep the PR Draft while the capability is incomplete; continue related authorized
work here. A pushed branch alone does not satisfy implementation delivery.

Link requirement IDs, authoritative PRD/EDD/ADR/contracts/Test Design and approved
scope or explicitly authorized research spike. Identify remaining acceptance.

## Validation

Record candidate source/tree, resolved base, actual Conventional Commit PR title,
commands/results, signature and author DCO verification, and clean candidate
`make verify`. Distinguish portable checks, exact native OpenBSD receipts,
contract/browser/security/recovery/performance gates, failed/skipped capabilities
and remaining work. Preserve original failures and candidate provenance.
Actions are disabled; Cam reviews source-bound local evidence.

## Security, compatibility and recovery

Describe changed authority, state/publication/drift behavior, migration/rollback
and partial or uncertain failure where relevant. Link compatibility changes.
Confirm disposable-fixture teardown; omit secrets and private operator data.

## Documentation and review

- [ ] Scope matches the approved design or authorized research spike.
- [ ] Issue references and requirement/design/evidence links are complete.
- [ ] Evidence matches current head/base/title; native limits are explicit.
- [ ] Signed commits and author DCO trailers were verified separately.
- [ ] Documentation/compatibility and manual issue/Project status are reconciled.
- [ ] No secrets, generated credentials or operator data are included.

Leave this PR open for maintainer review and signed, DCO-preserving squash merge.
A component merge does not automatically accept its broader phase/release gate.
