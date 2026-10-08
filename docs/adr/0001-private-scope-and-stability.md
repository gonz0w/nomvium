# Private scope and stability before personal use

Status: Accepted scope decision. Date: 2026-10-08. Decision owner: Cam.
Evidence: the user selected OpenBSD, Go/HTMX and sibling standards, then explicitly
deferred public DNS and stated personal use must wait until the system is proven
very stable.

## Decision

First-release scope is private LAN/VPN DNS management, resolving, filtering and
DHCP integration. Private forward/reverse authority remains in scope. Defer public
authoritative hosting. Start with a repository foundation and scoped native
qualification; require stability evidence and explicit acceptance before cutover.

## Consequences

No public listener, registrar integration, live network migration or production
support claim follows from development authorization. Define fail/recovery/load/
soak tests against an identified candidate. Private DHCP authority and filtering
are core reliability concerns, not optional dashboard features.

Backend selection, privilege transport, persistence and exact performance budgets
remain proposals until their milestone reviews. Revisit public scope only after
private operation is qualified and a separate public-hosting design is requested.
