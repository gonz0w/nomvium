# Feed-scale filtering source

Status: source design adopted on2026-10-23 in trusted session reply
Sentinel_dc9c8032a5908191b7edb197628eb4c8 to
Sentinel_e34f52b6dfc48191ad999e525b9a407c. This approves implementation, not
feed downloads, scheduled jobs, DNS changes, credentials, live limits or deployment.
Refs #70/#71/#72/#73; none is closed by source checks.

Read the [PRD](PRD.md), [EDD](EDD.md) and [test design](TDD.md). The product
requires maintained feeds at their natural scale;128 names is a fixture, not a
product capacity. The first source path produces strict canonical feed runs,
trusted merged policy and deterministic RPZ. Publication uses a separate resolver
owner and enrollment, never the private-zone NSD grant. Installed activation
remains refused until exact native resource, cache and settlement gates qualify.

The [offline seed producer](OFFLINE-SEED.md) prepares the generation-one
catalog, manual rules and local provenance for a stock OpenBSD VM using the
existing nonroot updater. See [trusted setup, guarded loading and restart](stock-startup.md) for the protected consumer and its remaining native gates.

The [fixed updater composition](UPDATER-OWNERSHIP.md) now connects the actual
non-setuid entry role, private framed P/F channel, inherited write-only run files,
original-child wait/release, protected manual read, streamed compilation/readback
and identity-checked disposal of only this job's known-retired staging. The fixed
daily constructor opens and retains the real installation/store owners; it creates
no timer or service. Partial startup and unknown cleanup retain the same invocation.
Portable tests intercept all process/socket/limit/credential boundaries. No installed
qualification issuer or native resolver settlement implementation is supplied.

The retained-feed/manual compiler now operates on actual protected current files:
it streams one exact block/except/remove, rejects stale revisions or manual drift,
preserves suppressed feed names, seals held new files and hands real artifact
readers to the publisher boundary. Removing an exception restores its feed block;
removing a manual-only block cannot manufacture a feed entry. Existing effective-only
catalogs refuse this path. This is a production file/compiler connection, not yet
an authenticated installed manual workflow.

The separate fixed M source now authenticates one canonical manual operation,
binding bootstrap principal/reference, policy/incarnation, new/base generation,
catalog and manual hashes on its actual original-child private channel. P waits
for successful original M exit, Release and channel closure before compiling it.
Feed and M roles have different enrolled identities and cannot share grants.
The same Updating/Pending/Clean transaction preserves feed timestamps on manual
edits. `filter-publisher --manual` is the fixed source selection; both installed
P modes and installed M still refuse before effects.

The concrete resolver adapter now streams actual sealed files into fixed current/
next/previous catalog, manual and RPZ paths, checks the enrolled resolver config,
preserves exactly the immediately prior generation and readbacks every durable
step. Startup constructs that adapter after opening its actual root owner.
Uncertain install/settlement/cleanup keeps Pending. This adds no positive M
caller grant or native settlement issuer; actual all-worker/cache settlement,
resource/profile/loader and owned native command qualification remain absent.

The adopted resource ceiling remains805306367 runtime bytes.500k and1M effective
trigger workloads, and a512MiB workspace, are planning candidates. Native fit is
unknown. Complete selected-feed grammar/license/provenance, initial/followed/warm
aliases, DNSSEC, all-worker/in-flight cache settlement and resource/continuity/
crash/cleanup acceptance remain mandatory. Retained7.9 source is not8.0 evidence.

The [exact OpenBSD8.0 resolver source assessment](../../research/openbsd80-filter-settlement.md)
now identifies the release revisions and concrete RPZ reload/error/settlement
limitations. It does not supply a native settlement provider or adopt a new
resolver build, patch or update-availability contract.
