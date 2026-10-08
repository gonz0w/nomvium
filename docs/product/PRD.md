# Private DNS product requirements

Status: Draft. Owner: Cam. Scope confirmed 2026-10-08; detailed acceptance and
implementation remain subject to milestone review.

Provide dependable private DNS for LAN/VPN networks with clear forward/reverse
record management, useful blocking diagnostics, and DHCP-derived names. Keep
routine setup easy and advanced DNS administration available. Match the sibling
projects' Go/HTMX, BSD Classic, security and engineering standards.

## Operator outcomes

An operator can establish a private resolver, manage zones/records, explain a
lookup or block, connect EdgeWall or another qualified DHCP source, and recover
a bad change. Service health exposes resolution, authority, validation, filtering,
source freshness and management separately. A working DNS service does not depend
on a browser session, management uptime, or an available DHCP-source connection.

## Requirements

| ID | Requirement |
|---|---|
| DNS-01 | Run natively on qualified OpenBSD releases with independent DNS daemons. |
| DNS-02 | Resolve over IPv4/IPv6 UDP and TCP; validate DNSSEC and diagnose failures. |
| DNS-03 | Manage private forward/reverse zones and typed records with ownership, validation, import/export and recoverable changes. |
| DNS-04 | Support explicit recursive or authenticated encrypted-forwarding mode, conditional resolution and local namespace containment. |
| DNS-05 | Filter ads, trackers and malicious domains with scoped policies, exceptions, temporary pauses and matching-rule explanations. |
| DNS-06 | Consume qualified DHCP sources with authenticated namespace authority, lease lifecycle reconciliation and observable freshness. |
| DNS-07 | Preserve serving through management failure, reject bad candidates, detect drift and recover from partial apply/reboot. |
| DNS-08 | Use authenticated management contracts consistently from CLI and Go/HTMX console; separate privilege and enforce authorization server-side. |
| DNS-09 | Bound collection, jobs, feeds, logs, caches and concurrency; publish limits with measured evidence. |
| DNS-10 | Keep configuration, trust and recovery material exportable; protect secrets and distinguish audit from optional query history. |
| DNS-11 | Require disposable native security/recovery/load/soak qualification and explicit acceptance before personal deployment. |
| DNS-12 | Work standalone; EdgeWall, NAS and FWS integrations remain optional. |

Private authoritative zones include IPv4/IPv6 forward and reverse records.
Initial record-type and split-view support must be enumerated in the M2 packet;
"full DNS management" cannot substitute for a tested compatibility matrix.
DHCP reservations remain owned by their DHCP server; DNS records identify their
source and namespace authority. Do not make IP/MAC identity an authentication claim.

## Deferred scope

Public authoritative hosting, registrar automation, public DNSSEC signing/key
rollovers, anycast, general clustering and live network enforcement are deferred.
No built-in DHCP server is required for the first release. DoH/DoQ listeners,
standard RFC 2136 updates and additional providers require scoped evidence/design.
Private authoritative management remains part of the first release.

## Release boundary

Implement incrementally according to the [roadmap](../milestones/ROADMAP.md).
Personal use remains blocked until the [stability gate](../testing/stability-gate.md)
passes at one identified release candidate. A quiet lab or a compilation result
does not establish reliability. Scope confirmation is not a production-use decision.
