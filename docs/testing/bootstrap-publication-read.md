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

## Candidate receipt 2026-10-18

Implementation `ff4613994b3285d2b35727a5b90df12cb789d40f`, tree
`1c0b05ac8603afd4280807a804e56d6c4f160754`, base
`80b81ddc2bfedec389ce0c95ed1cc22311013a97`; title
`fix(lab): guard publication reads and preserve first failures`. Contributor signature and
matching author DCO verified independently. One ten-file batch covers the shared
reader, both ownership-level consumers, once-only failure collection, tests/docs/
compatibility and evidence. GitHub owns live Draft/branch and remaining criteria;
no issue closes and no native gate changes from this component.

Clean implementation `make verify` passed repository/config/license/link/pin,
ShellCheck/Gitleaks, **384 Python tests**, Go fmt/vet/all tests, explicit-profile
auditor, exact profile-graph reproduction and configured cross-builds; log SHA256
`b76a18157ad5d375d03341df45a9e84e4a035f6f3ff0acab9238e719c81b9003`.
Relevant publication/completion/C-handoff/inventory race checks passed
**276 test/subtest cases**, zero failures/skips; log SHA256
`45a62114d15634b6138c3a10b091c01c104dc28aca153decd0096fa35dd25f56`.
New bounded `FuzzBootstrapPublicationRead` passed **203035 executions**,
ten seconds/two workers; log SHA256
`2c334450c6031633f06b3b44c1b7e8b5660bdfe08a3d11f5f0757e92c828d807`.
Fuzz inputs cap at 8192 bytes, output allowance at 4096, at most one payload read
and two guard checks; invalid/short/full-error/late cases cannot produce unchecked
success. Larger history/exact-cap/overflow/extreme int64 extents have deterministic
unit coverage. There is no new parser/wire syntax.

OpenBSD/amd64 test image cross-built with CGO disabled, never executed; SHA256
`41a29c91c45747842301abf9ef1a3b6dc279a2dd28e35b99d0f725ad2f42f13f`.
No OpenBSD C source changed, compiled or executed. Configured staticcheck remains
absent; no reviewed pin/install or passing claim. The unchanged Linux Getsid build
limitation remains as recorded in PR204; no fresh Linux build/runtime pass claimed.

Three merged-base regression leaves originally exported C failure streams with
unsafe mode, extra links or read-only access. Those original failures remain.
Initial integration also failed an old overflow-error string assertion and a
route-swap fixture that repeatedly replaced its own original link, leaving that
inode unlinked. The fixture now performs its intended single replacement, and a
separate unlinked-inode case proves export refusal. The shared overflow assertion
still requires both stream errors. No production private-file policy was weakened.
Subsequent integrated runtime tests and clean source-bound checks passed.

Actual private host files exercise full read-interval metadata, same-byte rewrite,
borrowed offsets, forbidden modes/link counts/access, refusal without repair and
independent safe-stream export. Injected ReaderAt results cover invalid counts,
short/no-progress, full-count errors/EOF, original I/O plus deadline, exact bounds
and overflow preservation. Snapshot tests close a previously observed failed/empty
history to prove later collection does not reread it; other safe streams remain
collectable without the expired ordinary guard. Existing actual host outer/model
inner tests retain strict cleanup and original failed observations.

This is host/model/race/fuzz/cross-build evidence only. No native provenance,
profile/clock/issuer/entry/main/transport, complete bootstrap qualification,
collector/UDP, DNS, stability or personal-use acceptance follows. Explicit transport
adoption was requested separately; the proposed wire contract remains unadopted/
unimplemented until an actual maintainer decision. Original failed native source
audit/unsealed disk, Darwin EPERM/ownership and all historical failed/skipped
receipts remain. No native campaign, failed-VM reuse, deadline/job/process/export
increase, base/daemon patch, dependency/Action/paid sync, service/live-system/network,
deployment or publication change.
