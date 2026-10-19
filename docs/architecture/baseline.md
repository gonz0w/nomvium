# Nomvium architecture

Status: Proposed implementation baseline. Runtime, Go/HTMX and private-first
scope are confirmed; backend/apply/persistence contracts await milestone evidence.

```mermaid
flowchart LR
    Clients[LAN and VPN clients] --> Resolver[Independent Unbound resolver and filtering]
    Resolver --> Authority[Private authoritative DNS]
    Resolver --> Upstream[Internet authorities or explicit upstreams]
    Browser[Browser and CLI] --> Management[Unprivileged Go management contracts]
    Sources[EdgeWall or qualified DHCP source] --> Reconcile[Lease reconciliation worker]
    Reconcile --> State[Desired and publication state]
    Management --> State
    Management --> Apply[Narrow privileged apply boundary]
    Reconcile --> Apply
    Apply --> Resolver
    Apply --> Authority
```

## Serving and management

Unbound is the preferred resolver candidate. Query traffic goes directly to
native daemons. Independent service supervision preserves DNS while management
restarts. One repository initially keeps management, native adapters, UI and
independent acceptance responsibilities distinct. Browser and CLI use the same
authorized management contracts; HTTP/templates never execute commands.

Private authority may use NSD or a qualified alternative. Separate listener
addresses/ports avoid conflicts. Resolution knows local forward/reverse boundaries
and must not leak misses upstream. Public-facing authoritative service is deferred.
Avoid binding all interfaces or opening recursion before listener/ACL validation.

## State and publication

Keep desired configuration, durable publication intent, last acknowledged native
state and current observation distinct. Declare project-owned files and manual
adoption/read-only paths; detect external drift rather than overwriting it silently.
Configuration export and recovery must work independently of query-log storage.
Select the smallest durable store supporting approved transaction/recovery needs;
no database or public schema is chosen here.

Publish a validated candidate generation: capture intent and current baseline,
render bounded private files, validate with native tools, record the intended
generation durably, apply using allowlisted operations, verify actual queries and
state, then record the outcome. Atomic rename of one file does not make multiple
files, daemons, caches and acknowledgements atomic. Define interruption points,
rollback and uncertain outcomes in the apply ADR after M1 experiments.

Prefer qualified incremental updates or batched changes over restarting on each
lease or rule edit. Candidate replacement may temporarily require both generations
in memory; account for peak RSS. A rejected feed never replaces healthy policy.
Cache invalidation needs scoped behavior for removed/reassigned private records and
allow/block changes. Restart avoidance is an objective, not an untested guarantee.

## DHCP lifecycle

The [DHCP contract proposal](../integrations/dhcp.md) defines source and namespace
authority. A worker independent of browser requests reconciles observations,
renewals/releases/expiry and replacement. It must have explicit lifecycle and
restart recovery. A DNS record TTL limits caching, not its authoritative existence.
If the worker stops, last-known records may outlive leases; expiry containment
must be proved and shown as degraded until a qualified mechanism resolves it.

The [appliance peer transport ADR](../adr/0003-appliance-peer-https-json.md) records
accepted versioned HTTPS/JSON with mutual TLS and scoped peer authorization.
The DHCP contract remains proposed and unimplemented: Arxwall owns leases and
reservations, while Nomvium owns authorized private DNS publication. No shared
communication service or Aervium dependency is required; HA is a separate design.
Exact endpoints, wire schema and certificate lifecycle still need coordinated M4
review. Existing management/native transports and current M1 work are unchanged.

## Failure and resources

DNS continues with the last acknowledged configuration during management failure.
Differentiate source unavailable, upstream failed, validation rejected, filtering
stale, native failed and uncertain publication. No automatic public bypass or
global DNSSEC disablement is a recovery strategy. Bounded jobs and logs cannot
exhaust the daemon's resources. Two equivalent resolvers are a later resilience
profile; advertising an unfiltered fallback does not preserve filtering policy.
