# Exec-only entry and cooperating updater source contract

The maintainer approved this source direction on 2026-10-21. It does not qualify
an installed profile or authorize execution, security changes or deployment.
Both installed Go entrypoints and the native entry refuse without qualification.
The [runtime rebaseline](publisher-runtime-rebaseline.md) now sets complete
aggregate planning ceiling **805306367 bytes**, with separate smaller role and
serving/setup group budgets. Evidence/export ceilings stay unchanged. Entry's
existing134217727-byte individual guard remains stricter than the aggregate and
compatible with the96MiB P/M/helper role budgets; it is not raised.

## Fixed entry

The stable, non-setuid `/usr/local/libexec/nomvium-entry` accepts one fixed role:
`publisher`, `management`, `checkzone`, `nsd-control` or `unbound-control`.
Each maps to the existing fixed executable; P is
`/usr/local/libexec/nomvium-publisher`. No caller chooses an executable, limit,
environment, profile or lease FD. The bounded role arguments remain subject to
the existing P policy/command validation; entry parsing does not grant authority.
P/helpers require real and effective root IDs; M runs with the already-dropped
matching nonzero IDs. No setuid transition is performed by the entry.

P entry opens the permanent, pre-provisioned root-only empty single-link regular
`/var/db/nomvium-publication/install.lock` through protected held ancestry, takes
nonblocking SH, and retains that same inode on fd3 through P exec and kernel exit.
It checks installed image/dependency closure only after SH. P must bind the actual
entry/owner/profile lineage and mark fd3 CLOEXEC before any child; it never closes
or unlocks that lease on ordinary completion. Children inherit no installation
lease. M keeps its separate private protocol fd3; helpers have no fd3 interface.
The qualified P lifetime covers their installed-file exclusion; they do not open
or pretend to own the root-only lease. P crash leaves unknown children unresolved.

Entry applies and rereads soft/hard DATA, STACK and finite NOFILE before target
exec, lowering only; CORE is fixed to zero. The adopted
[child pledge contract](publisher-child-pledge.md) freezes exec-surviving role
promises and raw M fd3 behavior. Missing/nonfinite/out-of-envelope limits refuse. No numeric
production profile is issued here: separately bounded loader, mappings, thread
stacks, serving overlap and complete owner/P/M/helper peaks remain mandatory.
The stable entry's own pre-lock loader is outside the ordinary update closure.
Protected identities/digests and cooperative update exclusion must cover the
target pathname exec; a prior hash alone is not an execution-lineage proof.
There is no direct-target fallback after any entry failure.

## Cooperating updater

Ordinary update admission binds the exact old installed generation and actual
owner lifetime. It needs nonblocking EX on the same permanent inode, identity
rechecks and a qualified one-use complete nested-terminal capability, including
exclusion of new invocations. A parsed receipt, journal Clean, P exit, PID absence,
stop request or free lock cannot issue that capability. No production issuer is
provided before native qualification. Failed validation, close, mutation or exec
never reports success; uncertain lifetime/resource reservations remain retained.

The private update barrier may invoke only an already-bound cooperating updater
while EX remains held. This slice does not choose a release-bundle format or new
storage/IPC mechanism. The stable entry is excluded from ordinary replacement;
its replacement requires separately authorized cold maintenance excluding new
invocations. A crashed P with surviving/unknown children blocks ordinary updates
until separately authorized recovery proves closure. No recovery is performed.

## Frozen independent obligations

Before implementation: reject malformed role/argv/UID/FD/profile before effects;
SH precedes target inspection; retain exact lease through same-PID exec; M/helper
cannot inherit/unlock it; apply and verify both limits before exec; every failure
refuses with no direct-target fallback; updater needs same-inode EX plus exact
generation/lifetime and one-use qualified nested cleanup, never P-only facts;
ordinary updater cannot replace entry; installed entrypoints remain refusing.

Portable fixtures substitute limits/exec/credential effects. They test the actual
entry engine and connected Go launch routing, not native DNS or resource claims.
Native shell wait, entry/loader lineage, FD/limit semantics, crash/update races,
complete descendant cleanup and full bounded peak remain unqualified.
