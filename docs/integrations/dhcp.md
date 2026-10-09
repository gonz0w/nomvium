# DHCP integration contract proposal

Status: Draft requirements, not an implemented EdgeWall API. EdgeWall is developing
concurrently; this review grants no changes in its repositories. Coordinate the
producer/consumer contract before implementing either side.

EdgeWall owns DHCP scopes, reservations and lease allocation. Nomvium consumes
authorized facts and owns DNS publication. Other providers need an adapter,
capability map and conformance fixtures; there is no generic DHCP lease format.

## Authority and observations

Pair each source with verified identity, least-privilege credentials, permitted
network scopes and allowed forward/reverse namespaces. Source transport cannot
write arbitrary zone files or invoke commands. Authenticate remote transport;
pin/verify the source identity and reject silent identity changes. Choose exact
transport, authentication and wire schema in the scoped M4 EDD.

Require bounded complete snapshots with source incarnation/revision, observation
time, stable lease identity, address family, network scope, approved name, expiry,
lease state and provenance. Reservation facts have explicit separate authority.
Events may accelerate changes; complete reconciliation repairs missed events.
Detect duplicates, replay, out-of-order revisions, producer restart, gaps and
partial snapshots. A truncated snapshot cannot authorize deletion of all records.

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
| EdgeWall | Contract pending | Versioned source/consumer agreement, snapshot/event/recovery vectors and native DHCP facts. |
| OpenBSD dhcpd export | Candidate | Bounded parser, last-declaration semantics, rotation/partial-write safety and separate reservation input. |
| Other DHCP server | Deferred per adapter | Maintained native/API source, IPv4/IPv6 scope, auth, expiry and shared conformance cases. |

IPv6/SLAAC clients may have no DHCP lease. Do not claim DHCP supplies all IPv6
addresses or use a MAC alone as durable identity. M4 defines supported discovery
boundaries and makes missing capability visible.
