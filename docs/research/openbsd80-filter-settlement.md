# OpenBSD 8.0 filtering settlement prerequisite

Read-only source assessment, 2026-10-23. Refs #70/#71/#72/#73. This does not
adopt a resolver build, patch, maintenance window or publication capability.
Draft219's installed filter entrypoints remain refusing.

## Exact source scope

The official OpenBSD CVS histories associate these revisions with `8.0_BASE`.
The seven fixed HTTPS checkout responses were retained without executing them.
Their bytes also match the previously retained 7.9 plus Unbound 1.26.1 source
patch; that comparison does not turn old native results into 8.0 qualification.

| File | CVS revision | SHA-256 |
| --- | --- | --- |
| configure.ac | 1.64 | e7c275b1aaebff529e75b0d25173b968f84f541a364e333f0430d99a8bb30eed |
| Makefile.bsd-wrapper | 1.20 | 1e700b70c35b99122ec2e0898612fa68e4f6132f1c534ac8b2a54458ab2ebff9 |
| daemon/remote.c | 1.47 | 518b948c74d7fb41b0cce741be0b8de024ecc802c3b0127ffca681d038137977 |
| daemon/worker.c | 1.47 | dfae24317133d5c4544cf24842fd634135596ddfbcb9d32eabf2939235ca3a30 |
| services/authzone.c | 1.34 | 649eff98967f210043cb7ff8b494d861d7ae544bebb11cc74468a47644b8cd45 |
| services/rpz.c | 1.1.1.18 | 37c8e8f111fd60cd0567040e1167b5bc44293e0972fb5e763c497d784a8a0633 |
| daemon/daemon.c | 1.31 | 23693b2baae43e7b01f8db882488af2c74a7051f80210efb754615c4e1abf164 |

The [configure history](https://cvsweb.openbsd.org/log/src/usr.sbin/unbound/configure.ac)
identifies the base version as 1.26.1; current HEAD is a different revision.
The [wrapper history](https://cvsweb.openbsd.org/log/src/usr.sbin/unbound/Makefile.bsd-wrapper)
also distinguishes the release wrapper from later HEAD changes. These are CVS
research inputs, not an authenticated release archive, complete tree/build pin,
installed binary association or checked target configuration. Native acceptance
still needs those identities and the target's applicable errata.

## What the ordinary commands establish

In [remote.c 1.47](https://cvsweb.openbsd.org/checkout/src/usr.sbin/unbound/daemon/remote.c?rev=1.47),
`do_auth_zone_reload` holds the selected zone's lock while reading the file.
In [authzone.c 1.34](https://cvsweb.openbsd.org/checkout/src/usr.sbin/unbound/services/authzone.c?rev=1.34),
`auth_zone_read_zonefile` clears current zone/RPZ data after opening the file and
before parsing its replacement. A parse failure therefore does not establish
preservation of active last-good filtering. ENOENT returns before clearing; that
specific behavior does not cover parse, allocation or other read failures.

The ordinary `flush_zone` expires matching cache entries. `flush_requestlist`
deletes the receiving worker's request mesh. In a nonthreaded multiworker build,
the distributor sends commands without waiting for their execution replies.
Neither a point query nor the ordinary control response alone supplies the
adopted complete worker/in-flight/cache settlement proof.

This is a source limitation, not a reproduced live filtering bypass. Locks
serialize direct lookups, threaded environments share data, and RPZ checks
precede message-cache use. Effective worker count, build conditionals, alias
paths and exact current profile still matter.

There is a separate complete-load limitation in the exact release source:
`az_insert_rr` stores an authoritative RR before building its RPZ trigger.
`rpz_insert_local_zones_trigger` can fail `local_zones_add_zone`, log and return
through a void helper. Its caller `rpz_insert_rr` then returns success. A zone
with the expected SOA and complete authoritative RR tree can therefore lack a
blocking entry in its active RPZ index after an allocation failure. Reload success,
the SOA serial, or ZONEMD over the RR tree cannot certify that index is complete.
This follows the source error path; no native allocation failure was injected.

## Smallest stock mitigation examined

Stock commands can load a disabled standby RPZ while keeping the old slot active,
then enable new before disabling old. Pinning one worker would avoid the
multiworker command-acknowledgment problem. Those steps preserve the old policy
on ordinary standby parse failure and avoid an intentional empty-policy interval.
They do not detect the missing-trigger case above or establish startup readiness.
The retained1.26.1 configuration-checker source also uses that permissive loader;
that checker file is not independently pinned to8.0 here. Checker success cannot
establish the later daemon's allocation outcome.

Two slots additionally change the fixed layout, durable slot/recovery contract,
worker profile and peak allocation. Their overlap temporarily blocks the union
of both policies, so a new exact exception may remain blocked until old retires.
This is a supported mechanism to investigate, not an adopted workaround that
preserves the current contract. No complete stock readiness boundary was found
in the reviewed control interface. A patch is not proved logically unavoidable
for every stock configuration; weakening failure guarantees or maintaining a
resolver correction remains an explicit product decision.

## Supported fast reload is a candidate, not an accepted provider

The release [wrapper](https://cvsweb.openbsd.org/checkout/src/usr.sbin/unbound/Makefile.bsd-wrapper?rev=1.20)
disables pthreads. In that build, `do_fast_reload` explicitly refuses the command.
Simply selecting it in the existing command adapter cannot close this gap.

Upstream source contains a threaded fast-reload path with detached construction,
worker acknowledgments, optional request-mesh deletion and retirement of old
data. A separately packaged threaded Unbound would be a different build profile;
it is not permission to change the base resolver or unwind. Old/new allocation
overlap, complete output/error/EOF handling and the cache policy would still need
review and native qualification under the unchanged runtime target.

There is a further concrete failure condition: `auth_zones_read_zones` clears a
zone after a failed zonefile load, continues, and reports success. Fast reload
calls that configuration path during detached construction. Detached construction
alone therefore does not prove an invalid/empty replacement cannot be published.
Rebuilding with pthreads alone is not an adequate implementation recommendation.

Completion handling also needs review: some acknowledgment helpers return after
an error without a checked error result, and the worker-acknowledgment read path
does not reject EOF before counting progress. The successful response cannot be
treated as a checked end-to-end completion guarantee merely from these helpers'
names. These are source observations, not injected native failure results.

## Remaining implementation boundary

The actual resolver adapter already owns protected current/next/previous files
and leaves uncertain native outcomes Pending. Its missing settlement provider
must establish enforcement and cleanup, rather than accepting an ordinary reply
or manufacturing a proof from these source hashes.

No stock mechanism preserving the complete adopted contract has been qualified
by this assessment. This does not prove that every stock configuration is
impossible. Before enabling a provider, choose and review a concrete path that
either preserves the guarantees with a bounded supported build/local correction,
or explicitly changes update availability guarantees for a stock restart path.
Restart also calls the same zone-loading path: it can continue after an RPZ load
failure. A stock restart route therefore requires a concrete fail-closed
readiness boundary that prevents client traffic until the complete intended
filter policy is established, in addition to an availability concession.
Successful startup or point queries alone cannot supply that proof. This
assessment has not identified such a qualified mechanism.
The optional maintenance-window weakening has not been approved. No patch or
weaker guarantee is adopted here; the existing refusal remains the correct state.
