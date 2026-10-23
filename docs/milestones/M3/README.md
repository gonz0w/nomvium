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

The adopted resource ceiling remains805306367 runtime bytes.500k and1M effective
trigger workloads, and a512MiB workspace, are planning candidates. Native fit is
unknown. Complete selected-feed grammar/license/provenance, initial/followed/warm
aliases, DNSSEC, all-worker/in-flight cache settlement and resource/continuity/
crash/cleanup acceptance remain mandatory. Retained7.9 source is not8.0 evidence.
