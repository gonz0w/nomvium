# DHCP integration contract proposal

Status: **Proposed requirements, 2026-10-19; unimplemented.** Owner: Cam.
The [HTTPS/JSON transport decision](../adr/0003-appliance-peer-https-json.md) is
accepted separately. Arxwall (formerly EdgeWall) develops concurrently; its paired
`docs/integrations/nomvium-dhcp.md` proposal records the producer boundary.
Coordinate Nomvium M4 and Arxwall M3/M9 EDD/Test Design before either implementation.

Arxwall owns DHCP scopes, reservations and lease allocation. Nomvium consumes
authorized facts and owns DNS publication. Other providers need an adapter,
capability map and conformance fixtures; there is no generic DHCP lease format.
Nomvium publishes only within its assigned private forward/reverse authority.
Both products remain standalone; Aervium is optional, no shared communication
service is required, and HA/replication/failover remain separate designs.

## Authority and observations

Pair each source with verified identity, least-privilege credentials, permitted
network scopes and allowed forward/reverse namespaces. Source transport cannot
write arbitrary zone files or invoke commands. The accepted remote baseline is
versioned HTTPS/JSON, mutual TLS and scoped peer authorization. Authenticate the
enrolled identity independently of claimed JSON fields; certificate possession
does not grant every operation, network or namespace. Reject silent identity
changes and unauthenticated fallback. Exact endpoints, wire schema, certificate
provisioning/rotation/revocation, peer removal and numeric limits remain in the
coordinated M4 EDD; no credential or listener is created by this proposal.

Require bounded complete snapshots with source incarnation/revision, observation
time, stable lease identity, address family, network scope, approved name, expiry,
lease state and provenance. Reservation facts have explicit separate authority.
Events may accelerate changes; complete reconciliation repairs missed events.
Detect duplicates, replay, out-of-order revisions, producer restart, gaps and
partial snapshots. A truncated snapshot cannot authorize deletion of all records.
Conflicting content at the same revision rejects. Keep the enrolled appliance
identity distinct from incarnation and revision; restart cannot reset replay
protection or acquire another source's records. Incarnation/source replacement
requires an explicit authority transition and complete verified reconciliation.

## Naming and ownership

Normalize bounded DNS names and reject malformed/unauthorized labels, addresses
outside source scopes and reverse mappings outside assigned authority. Treat a
client-supplied name as untrusted input. Protect manual records, reservations,
infrastructure names and zone apexes. Collision rules must be explicit: no
last-writer-wins takeover by a dynamic client. Preserve source ownership across
provider replacement and require review for namespace reassignment.

Track manual, reserved and dynamic records separately. Publish matching forward
and reverse data with explicit partial-publication recovery. Reuse of an IP must
not attach old client policy/history to the new holder. VLAN/subnet context matters
when addresses overlap. A shared forwarding/NAT resolver may hide original client
identity; per-client filtering is then unavailable without a qualified identity path.

No hostname, reservation, DNS record or DHCP event authorizes firewall opening,
WAN NAT, reverse-proxy routing, certificate issuance or application publication.
Those effects require separate explicit operator intent and product contracts.
Neither product writes the other's database, files or native command interface.

## Expiry and disconnection

Renewal updates expiry; release/expiry removes source-owned dynamic records and
invalidates affected caches as qualified. TTL must not exceed remaining approved
lease lifetime; this alone does not delete authoritative data. The expiry worker
continues independently of UI availability and reconciles after restart. Define
clock-skew bounds and conservative behavior for untrustworthy time.

During source outage, keep valid known leases only to their accepted expiry and
show source freshness/degradation. Do not delete manual records or reservations
because a source is offline. Require a complete verified resync before applying
new deltas after a gap. If safe expiry cannot be maintained, expose the condition
and block readiness rather than claiming healthy DNS/DHCP synchronization.

## Provider qualification

| Provider | Current status | Required evidence |
|---|---|---|
| Arxwall | HTTPS/JSON transport accepted; DHCP contract proposed/unimplemented | Coordinated source/consumer EDD, scoped mutual TLS authorization, snapshot/event/recovery vectors and native DHCP facts. |
| OpenBSD dhcpd export | Candidate | Bounded parser, last-declaration semantics, rotation/partial-write safety and separate reservation input. |
| Other DHCP server | Deferred per adapter | Maintained native/API source, IPv4/IPv6 scope, auth, expiry and shared conformance cases. |

IPv6/SLAAC clients may have no DHCP lease. Do not claim DHCP supplies all IPv6
addresses or use a MAC alone as durable identity. M4 defines supported discovery
boundaries and makes missing capability visible.

Shared future acceptance vectors must cover wrong peer/scope, manual/reserved
collisions, empty versus truncated snapshots, duplicate/conflicting revisions,
restart/gaps, expiry/IP reuse, clock faults and partial forward/reverse publication.
Test certificate rotation/revocation/removal, finite resource/deadline limits,
outage recovery and standalone behavior without the peer or Aervium. Native DHCP
facts and DNS postconditions require disposable-network qualification and teardown.
No such tests ran in this documentation change. Polling/event delivery, version
compatibility, storage and recovery formats remain scoped design work.
