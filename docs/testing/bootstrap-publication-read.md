# Guarded held publication reads

Part of the authorized M1 connected bootstrap research batch
[#177](https://github.com/gonz0w/nomvium/issues/177), supporting #55/#56/#57 and #22.
Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01/M1-09.
The [adopted integration packet](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md),
[completion owner](supervisor-completion.md) and
[C supervisor contract](../milestones/M1/C-SUPERVISOR-TDD.md) remain authoritative.
This implements no new envelope, encoder/parser, native entry or installed authority.
The [proposed completion transport](../milestones/M1/NATIVE-COMPLETION-TRANSPORT-TDD.md)
still requires explicit maintainer adoption before its wire contract is implemented.

## Reads and observations

One shared internal reader covers outer completion stdout/stderr, C history and
command streams, and their post-check comparisons. It reads the original observed
extent using at most 32 KiB per `ReadAt`, clipped to the existing per-file allowance
plus one reserved overflow byte. No descriptor offset moves. Output/error limits
remain 64 KiB; history keeps its existing 8,200,192-byte limit. No allocation, source,
job/process, compiler-attempt or aggregate export allowance increases.

The original context and separately sealed independent proof bracket each normal
metadata/read operation. This proof does not recursively hash the route inventory.
Exact byte counts are required; short, zero-progress, invalid or full-count-error
reads fail without retry. Both original I/O and simultaneous guard errors survive,
including full-count EOF. Valid returned prefixes remain raw failed evidence even
when the guard fails after reading. The already observed extent's overflow remains
an error alongside other failures. No failed read reaches a success checker.

Before/after held metadata requires the original regular inode, current private
0600 owner/group, exactly one link, read-write access and parent CLOEXEC flags.
The complete observed metadata, including change time, must remain unchanged over
the read. Initial empty size/change time is not required after legitimate output
writes. No path is opened or followed by this reader. Ordinary route checks and
independently authenticated namespace/source/profile facts remain separate.

## Once-only failure collection

Each C history/command stream retains its first observation and an attempted flag.
An attempted empty/partial/failed observation is never reread by cleanup collection.
Normal collection stops on its first failed stream. After the outer owner returns
from cleanup, failure-only collection independently attempts the remaining streams;
one refused stream does not discard safe evidence from another. A failure-only
refusal is also final. Later file repair, replacement, closure or successful data
cannot replace an earlier observation or erase the enclosing original failure.

A denial before any payload observation can leave the stream for that separately
authorized failure-only export. This export checks the original held private stream
around each read, even after ordinary namespace/context expiry; it does not use a
successful no-op guard or create a fresh timer/window. Missing, unsafe, multiply
linked, unlinked, read-only or closed streams are refused. A replaced namespace path
is never read. Valid observed empty data remains distinct from no observation.

Outer stdout/stderr retain their existing read-attempt facts and follow the same
reader/held checks. Intentional successful post-check comparisons are separate
validation reads; an unsuccessful first read cannot reach that comparison path.
Existing byte reservations still cover history and four stream overflow sentinels.
The trusted native producer must additionally count actual scalar/framing/copied
payload, as before; these local observations do not establish complete inventory.

## Limits and acceptance

The reader is cooperative: it cannot preempt a blocked syscall. Separate positive
sole-wait/group cleanup authority, native original clocks and independent VM teardown
remain required. Metadata sampling is limited by filesystem timestamp resolution
and changes after its last observation; no atomic snapshot, writer lock, compiler
success, native provenance or retained execution authority follows.

Ordinary/compile completion stays 10/40 seconds with separate 5/2-second cleanup.
Preparation120, compile188, guest1080, construction1700, VM1800, job32/process64,
source/poll and strict sub-128-MiB bounds remain unchanged. Original failed native
source audit/unsealed disk, Darwin EPERM/ownership and historical failed/skipped
receipts remain limiting. Host/model/race/fuzz and cross-build checks do not qualify
OpenBSD runtime behavior, native integration, DNS, load/soak, release or personal use.
No native campaign, failed-VM reuse, base/daemon patch, dependency/Action/paid sync,
service installation, live-system/network change, deployment or publication.
