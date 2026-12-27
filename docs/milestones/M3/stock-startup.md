# OpenBSD VM filter installation and restart

[Issue #71](https://github.com/gonz0w/nomvium/issues/71) implements the
[stock Unbound decision](https://github.com/gonz0w/nomvium/issues/70)
for a private VM. Installed selections refuse before effects. No service is
enabled by the package. The following describes the source contract.

## Fresh target

The trusted installer must authenticate the instance, policy and input origin,
retain original successful [producer](OFFLINE-SEED.md) custody, exclude other
writers and supply a fresh filesystem and permanent lock. A directory of
matching hashes cannot establish these conditions or exclude snapshot rollback.

The root enrollment tool's `--filter-seed` path checks protected files in
`/etc/nomvium`. It binds `filter.network` to the client scope, checks the
private zone against `publisher.policy` and `owner.policy`, and renders the
complete guarded configuration pinned by `filter.policy`. The installer
places `filter.seed`, `seed.catalog` and `seed.manual` as root-owned 0600
inputs. Recompile with the protected source order and exclusions before
creation. Recompile again into the fixed outputs and require matching results.

| Output | Mode |
| --- | --- |
| /var/db/nomvium-filter/filter.catalog | 0600 |
| /etc/nomvium/filter.manual | 0600 |
| /var/unbound/nomvium/filter-a.rpz | 0644 |
| /var/unbound/etc/unbound.conf | 0644 |
| /etc/nomvium/filter.enrollment | 0600 |

Creation is exclusive. Only a protected byte-identical configuration may
already exist. Sync, read back and check identities, then sync the parent
directories before writing enrollment last. Preserve partial output on any
error including late close failure. Never adopt it as a successful attempt.

## Startup and updates

The separate `--filter` enrollment path verifies the protected placement and
writes Prepared with generation one reserved and no acknowledgement. The
resolver owner takes the writer lock and rechecks files, policy, enrollment
and configuration before starting the foreground daemon. The static root
refusal guard covers startup. First load requires durable Loading before any
control command. Disable both slots, reload the intended slot, check its
serial, enable it and flush requests and cache before removing the guard.
The owner checks the same ledger and input identities between commands.
Only a known successful sequence and durable Clean replacement acknowledge
the generation. A local seed supplies no successful HTTPS refresh time.

Clean startup recompiles the acknowledged catalog and manual rules, checks
the selected RPZ and retained previous files, then repeats guarded loading.
It leaves generation, slot and freshness unchanged. A sequential restart
requires retirement of the original child before a replacement can start.
A later feed or manual edit publishes to the opposite slot, regardless of
skipped generations. Enable the new slot before disabling the old one.
During overlap, exceptions may take effect late. Already encoded answers may
finish. Memory exhaustion can stop service.

Loading, Updating, Pending, stray staging files, failed readback or uncertain
retirement block normal startup. Preserve the failed attempt for recovery.
A crash after guard removal may leave serving state ahead of the ledger.
Never infer observed DNS answers from a file, PID or command exit.

## Evidence still required

Intercepted tests cover exclusive placement, bad readback and sync, first
load, replacement between helpers, a fresh owner reopening generation one,
both slots, stale callbacks, cancellation and retirement faults. The fixed
C entry tests intercept process effects. On disposable OpenBSD, [#73](https://github.com/gonz0w/nomvium/issues/73)
still requires installed identity, loader, resource, socket and single-worker
qualification, guard coverage during boot, interruption at durable boundaries,
full-scale update and rollback tests, and independent allowed, blocked and
private DNS probes before and after real reboots. The original installer
and native profile issuers remain unavailable.
