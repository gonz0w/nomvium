# M3 feed-scale filtering requirements

F-01: ingest complete enrolled hosts/plain-domain sources; reject unsupported
syntax or incomplete input as a whole. Do not silently skip Adblock rules.
F-02: retain source identity, exact raw-byte digest/size and normalized provenance.
HTTPS provenance is observed by trusted updater F, not provider signing or P's
independent observation. Provider/F compromise can poison permitted public blocks.
F-03: P independently enforces current protected private/infrastructure names
and manual blocks/exceptions after actual F retirement. An exception removes an
exact trigger, never implicitly permits a whole alias chain. No wildcard holes.
F-04: keep DNSSEC validation for nonmatches. Matches are local-policy NXDOMAIN
with AD clear. No stale serving in the first filtered profile; upstream outages
can therefore cause SERVFAIL. Never silently bypass filtering or validation.
F-05: daily bounded nonoverlapping automatic updates keep last-good policy on
download/parse/validation failure and expose failure/freshness separately. A
separately enrolled nonsecret source capability grants only feed-derived resolver
changes; it grants no administrator/private DNS/manual-exception authority.
F-06: durable Pending precedes native effects; uncertainty blocks normal changes.
Rollback is a validated old policy republished as a new generation. No restored
local counter can detect unannounced VM rollback or live cloning.
F-07: bounded streaming processing, disk and role overlap must qualify under the
existing runtime and evidence ceilings. Do not claim capacity from text size.
F-08: supplied-name explanations distinguish intended policy from acknowledged
publication and actual observed DNS. No default raw client/query history.

Initial formats use exact names. Subtree/Adblock adapters, pauses, client-specific
policy and UI integration remain explicit later work, not silently implemented
by exact-name exceptions. The native daemon serves independently of management.

The [continuous disposable handoff experiment](../M2/bootweave-commissioning.md#continuous-disposable-handoff-experiment)
defines the separate lab outcome, design and acceptance checks for one
held installation through media-free guarded loading. Installed admission
and all production qualification requirements remain unchanged.

The [automatic guarded DNS experiment](../M2/bootweave-commissioning.md#automatic-guarded-dns-experiment)
adds default multi-user startup and two cold restarts to this isolated
profile, with independent console and kernel continuity checks.

The [persistent guarded DNS experiment](../M2/bootweave-commissioning.md#persistent-guarded-dns-experiment)
separates service lifetime from observation and bounds recovery and
availability measurements on the disposable target.

The [resolver crash experiment](../M2/bootweave-commissioning.md#resolver-crash-experiment)
requires a kernel-confirmed abrupt exit and a verified gap before
guarded replacement on each of three isolated boots.
