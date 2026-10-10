# OpenBSD DNS service review

Status: Research evidence. Reviewed 2026-10-08. These observations do not establish
native product support or adopt an implementation.

## Resolver and policy

Unbound is the preferred resolver candidate: caching, recursive resolution and
DNSSEC validation are documented in the OpenBSD manual. The 7.9 manual identifies
1.24.2; actual guest patch/build receipts remain required. The current upstream
manual is newer and cannot substitute for the release build.
[OpenBSD release](https://www.openbsd.org/),
[7.9 resolver manual](https://man.openbsd.org/OpenBSD-7.9/unbound.8).

Upstream RPZ supports policy zones, explicit actions, ordered evaluation and
client/interface tags. Assess exact-name/subdomain matching, overrides, signed
answers, local namespaces and client visibility on the target build before adoption.
DNS-only lists do not implement every browser/AdGuard filtering rule format.
[RPZ documentation](https://unbound.docs.nlnetlabs.nl/en/latest/topics/filtering/rpz.html).

QNAME minimization, rebinding protection and Extended DNS Errors are useful
candidates. Encrypted forwarding must verify both CA trust and upstream name;
local authority exceptions must not become global validation bypass.
[Unbound configuration](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html),
[OpenBSD configuration](https://man.openbsd.org/unbound.conf).

Stale-cache service can help during upstream failures, but needs explicit age and
validation policy. Reload behavior matters: ordinary reload clears cache, cache
retention has conditions, and newer fast reload is experimental with temporary
memory cost. Do not assume that command exists in the target build.
[Stale service](https://unbound.docs.nlnetlabs.nl/en/latest/topics/core/serve-stale.html),
[Control operations](https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound-control.html).

The [release-pinned UDP reply/timeout review](unbound-udp-timeouts.md) distinguishes
packet capture, socket reads, pending-query matching, timer callbacks and iterator
error caching. It records the historical failure log path and proposes bounded
identity-aware instrumentation; it adds no native reproduction or timeout policy.

## Private authority alternatives

NSD is authoritative-only and present in OpenBSD. Avoid resolver/authority port
conflicts. It is a strong candidate for generated zones and secondary transfer;
RFC 2136 support must not be assumed. Standard DDNS and automatic signing change
the backend comparison.
[NSD manual](https://man.openbsd.org/nsd),
[NLnet Labs dynamic-update clarification](https://community.nlnetlabs.nl/t/rfc-2136-in-nsd/2242).

The [release-pinned TCP retirement review](nsd-tcp-drain.md) distinguishes queued
requests, processed queries and unfinished answers during publication. It scopes
the next native experiment without qualifying admitted-query continuity or adopting NSD.

BIND offers automated DNSSEC key/signing policies with dynamic or inline-signed
zones. Evaluate only if the approved private requirements justify its extra
operational surface.
[ISC signing policy](https://kb.isc.org/docs/dnssec-key-and-signing-policy).

Knot DNS provides live zone updates and signing facilities, but its operation
manual explicitly warns that modifying configuration-database transactions do not
work on OpenBSD. Native qualification must identify the supported operation path;
this restriction does not mean all Knot functionality is unavailable.
[Knot operations](https://www.knot-dns.cz/docs/latest/html/operation.html).

## DHCP and naming

OpenBSD lease records append updates, with the last declaration representing the
current state for an address and lease timestamps in UTC. Names are client input.
Reservations need separate configuration authority; exports need safe bounds and
partial-file handling.
[Lease format](https://man.openbsd.org/dhcpd.leases.5),
[DHCP server](https://man.openbsd.org/dhcpd).

For residential installations, home.arpa is the specified local namespace;
organizational deployments should use a controlled domain/subdomain. Avoid
using .local as ordinary unicast DNS because it has mDNS semantics.
[Residential namespace](https://www.rfc-editor.org/rfc/rfc8375.html),
[mDNS semantics](https://www.rfc-editor.org/rfc/rfc6762.html).

## Usability references

Pi-hole is a useful filtering/diagnostic reference but its supported systems are
Linux distributions. AdGuard Home lists OpenBSD support as experimental. Neither
platform statement qualifies this project's native engine or UI.
[Pi-hole prerequisites](https://docs.pi-hole.net/main/prerequisites/),
[AdGuard platforms](https://github.com/AdguardTeam/AdGuardHome/wiki/Platforms).

## Required experiments

M1 measures native resolver build/capabilities, protocol behavior, validation,
reload/cache/lifecycle interruption and recovery. M2 compares authoritative backends
against actual private record/update requirements. M3 measures policy precedence,
signed-answer behavior, cache effects and peak memory under list replacement. M4
qualifies DHCP facts, ownership, expiry and producer/consumer gap recovery.
