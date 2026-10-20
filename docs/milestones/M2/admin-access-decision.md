# Administrator access and credential custody decision

Status: **Model A selected by the operator, 2026-10-20. Runtime not provisioned.**
Refs DNS-08/DNS-09/DNS-10 and #63/#66. No implementation or runtime change.
Read the [PRD](admin-access-PRD.md), [EDD](admin-access-EDD.md) and
[Test Design](admin-access-TDD.md) together.

Cam approved one authenticated administrator limited to assigned private zones.
R-M03/1 implements that authorization policy over a fixed trusted snapshot. The
approval originally left credential custody open. The operator has now selected
model A, including operator custody, local fresh replacement/restart recovery and
the old-verifier rollback limitation. The alternatives below preserve the rationale. Routine encodings, finite limits and standard-library choices below
are proposed engineering details, not requests for separate permission.

## Two complete access models

| Choice | Operator experience and custody | Trust and recovery consequence | Delivery consequence |
|---|---|---|---|
| **A: dedicated Nomvium administrator secret, recommended** | The operator provisions a distinct random secret locally, keeps it in their own protected password manager/offline custody, and uses it to sign in from the browser or CLI. The appliance retains only its verifier and fixed principal mapping. | Host administrators can replace the verifier locally. Lost or suspected-stolen secrets require that local recovery and a management restart; every session is invalidated. No unattended API key, user-chosen password, OS password, peer certificate or shared suite secret is accepted. | A bounded standard-library verifier/session component can be implemented and tested without a privileged password verifier, a live credential or a DNS backend. Real provisioning, held-file loading, sessions over an actual listener and native integration remain separate execution/qualification steps. |
| **B: existing OpenBSD account authentication** | The operator signs in with an explicitly enrolled local OS account. Nomvium maps exactly that account to its one administrator and explicit zone assignments; OS group membership is not a grant. | Credential custody, account locking and password recovery remain with OpenBSD. A narrow authentication helper must verify the real account through an adopted base authentication method; management must not read password databases or invoke an arbitrary login command. Account rename/removal/lock and helper failure invalidate access. | Requires a separate native caller/helper identity, authentication method and confinement design, plus disposable native negative/timeout/cleanup evidence. A mock verifier cannot qualify that boundary. |

**Recommendation: A for the initial single-administrator private appliance.** It
keeps the authenticated management core standalone and avoids introducing an OS
password/privileged authentication boundary merely to begin private record review.
The operator accepts custody of one additional appliance-specific secret and
local-only recovery. If that custody/recovery experience is undesirable, choose B
and review its real native authentication boundary instead. These models cannot
be selected by a request flag or silently tried in fallback order.

Initial Nomvium management selects **A, a dedicated locally provisioned secret
with local recovery**. B remains an unselected alternative, never a fallback.
The selection accepts the custody/restart invalidation behavior and old-verifier
rollback limitation; it does not authorize creating a real secret, provisioning
access or starting a service.

Model A is now selected. Continue the bounded [A-CORE/1 source contract](admin-core-contract.md)
in the same Draft PR; broader management/native acceptance remains incomplete.
The original proposed packet and its signed evidence remain historical. No real
credential or persistent access is provisioned by source development.
There is no need for another inert checker or for a blanket proceed confirmation.

## Existing reference and explicit differences

Read-only reference: user-owned `gonz0w/arxwall-console`, clean source
`43e67107c42b0f3441bd2c1b5272506bb2ef1199` (tree
`284b6bb6eafc60fa0cd5c85319fabba6e996fd6d`), specifically
`internal/console/auth.go`, `internal/console/server.go` and
`internal/privatefile/privatefile.go`. Its dedicated Console credential, detached
Core authority, bounded sessions, exact Host/Origin checks and protected local
file checks provide a useful reference. This is not Nomvium adoption or native
security evidence, and no sibling code or secret is copied.

Option A proposes verifier-only appliance storage, explicit browser/CLI session
classes and restart-only credential/policy replacement for this first increment.
The operator retains the actual secret; management need not retain it after
verification. A compromised management process can impersonate management users;
it still must not acquire native publication authority. The future publication
owner has independent caller/operation/zone checks.

Appliance peer mutual TLS remains a separate accepted direction. It does not
select operator client-certificate login. Aervium, an external identity provider,
an enrollment broker, remote management TLS, multi-user roles, MFA and unattended
automation credentials are outside this initial decision and are not defaults.

## What can progress before runtime adoption

Review this scoped packet and its abuse/lifecycle cases independently. With A
selected, freeze independent pre-Go vectors and implement its real bounded
component under A-CORE/1. Do not wait for Suite-Standards or the DNS backend to
review this decision. Conversely, native authentication/provisioning, active-owner
freshness, persistent publication, cache behavior and deployment cannot be inferred
from a source verifier/session result.
