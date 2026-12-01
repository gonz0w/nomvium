# Native resolver Test Design

Status: Draft. Related: [PRD](PRD.md), [EDD](EDD.md).
Isolated research spike authorized on 2026-10-08; see [scope](README.md).
TDD means Test Design Document.

The initial [native harness](../../testing/native-lab.md) exercises a subset of
NATIVE-01, PROTOCOL-01 and APPLY-01: local A/AAAA/CNAME/PTR/NXDOMAIN, UDP/TCP over
IPv4/IPv6 loopback, invalid configuration rejection and observed reload/rollback.
It does not pass those full IDs: separate client networks, hostile candidates,
publication cuts and continuous-query measurements remain required.
The expanded slice adds offline signature/checksum/installed-patch verification,
native reboot receipts, valid/bogus/expired/future/unsigned/negative DNSSEC cases,
wrong-anchor rejection/restoration, a validator clock override, TCP fallback,
positive-cache retention during authority loss, bounded uncached failure and recovery.
These extend VALIDATE-01 and UPSTREAM-01 evidence without passing their entire scope.
System-clock changes, delegation rollover, slow peers, cache expiry, transport policy,
resource tests and appliance acknowledged-state reboot remain outstanding.
The [SCOPE-01 case matrix](NAMESPACE-ACL-TDD.md) defines the separate allowed/denied
client observations and default-upstream controls for private forward and reverse containment.
The [TLS-01 test design](TLS-FORWARDING-TDD.md) defines certificate fixture controls,
bounded native forwarding failures and independent plaintext observations.
Host regressions exercise patch/image verification, strict result parsing and supervisor
EOF/forced termination. Guest teardown and baseline integrity gate every result.

The service/continuity slice extends CONTINUITY-01, CRASH-01 and RESOURCE-01:
verify native `rc.d` selects the fixture login class, retain inherited launch FD
limits, align the temporary daemon user's login class, check effective UID and
daemon diagnostics, and query continuously across publication-worker
SIGKILL barriers, reload and restoration. Require at least eight completed samples
per phase and each IPv4/IPv6 UDP/TCP transport, contiguous client sequences, no
query errors, explicit disk-versus-answer postconditions and an unchanged resolver
PID. Sampling FD/RSS once per phase establishes observations, not transient peaks
or sustained capacity. Restore the original login configuration and remove the
fixture service/user; guest teardown remains mandatory. The eventual product controller
must repeat its own failure/recovery tests. Other reload paths, cache effects,
missed durable acknowledgement, rollback failure, separate client networks and
load/soak remain outstanding.

The update/cache slice extends CONTINUITY-01 and UPSTREAM-01 with runtime-additive
RRset checks, exact-RR/name removal, disk/runtime drift and validated publication.
Require an unchanged resolver PID and all four continuous client transports through
each update phase. With the authority stopped, record-only changes must retain the
primed authenticated answer; `reload_keep_cache` must retain positive, NXDOMAIN and
NODATA responses with AD. Ordinary reload must cause the primed positive query to
fail without AD or answer data. After authority recovery, valid responses must
validate and bogus data must fail closed. The host independently checks all retained
cache RCODE/AD/data and scoped runtime RRsets; missing/duplicate observations fail.
Thread/cache-size changes, key-cache guarantees, changed anchor semantics, cache
expiry, wildcard/CNAME collisions and atomic multi-record replacement remain untested.

The held-query slice targets the observed ordinary-reload TCP EOF. Require 64
ordered trials: baseline/status, ordinary reload, cache-preserving reload and
record-only addition, each with eight IPv4 TCP and eight IPv6 TCP queries. A unique
unsigned `flight.test` name and zero-TTL peer reply prevent a cache hit from passing
the pending barrier. The peer must receive that exact name/type before the native
operation; client completion before the barrier invalidates the fixture. Release
the reply only after successful control return; reloads also require an observed
new native service-start and healthy status before release. Retain all errors with no client
retry, and independently verify every successful raw reply. Missing, duplicate or
reordered trials/barriers, wrong upstream names, early successful replies and missing
cleanup/profile receipts invalidate characterization. Any retained client error
fails continuity even when characterization and recovery postconditions complete.
This is a deterministic interruption experiment, not a failure-rate or load estimate.

The private-authority slice extends APPLY-01, CRASH-01 and CONTINUITY-01 through
native NSD primary-zone publication with a fixed Unbound stub. Require every one
of 19 phases to retain at least eight samples for each of eight streams: direct NSD
and resolver paths, each using IPv4/IPv6 UDP/TCP. Verify raw response ID/question/data
and authority/recursion provenance independently. Any retained query error fails
this continuity slice; missing coverage or malformed evidence invalidates it.
Verify deterministic fixture contents/hashes and phase-specific published/served
serials and answers, including disk-versus-serving drift during controller death.
Candidate rejection must preserve the valid file. Native reload after deliberate
validator bypass unloads this malformed primary zone in the measured build: require
SERVFAIL without data on every direct/resolver transport, retain the native diagnostic
and missing SOA, and prove validated repair plus cache reconciliation restores service.
Retain every error and report validated-publication continuity separately from the
intentional outage/repair phase; the all-phase continuity result remains failed. All
post-publication observations need served serial and authoritative SOA postconditions,
not merely successful reload acknowledgement. Require no Unbound reload, unchanged
resolver PID/configuration, recovery and owned cleanup.

Separately retain primed positive/NXDOMAIN/NODATA, stale resolver and new authoritative
answers, then prove scoped cache flush reconciles all three. These are ordinary
unsigned cache semantics, not DNSSEC evidence. Missing cache/provenance data, forged
publication observations, altered corpus, missing native rejection or unexpected
resolver reinitialization fail host analysis. Low-rate loopback samples under TCG
cannot pass load/soak or guarantee in-flight NSD connection continuity. Wildcard/CNAME
collisions, multi-zone generations, failed rollback and appliance persistence remain
subsequent gates.

## Requirement traceability

The diagnostic extension compares matched fresh and fault/repair native arms through
17 phases each, with eight streams and at least eight queries per stream/phase.
Require complete observations even when a resolver reply is SERVFAIL; preserve every
failure and keep intentional fault/repair errors separate from later errors. Verify
the unchanged configuration/PID, retry/verbosity profile, published corpus hashes,
direct SOA/A generation and separately observed resolver answers. Missing phase data
or malformed raw evidence invalidates characterization. Retain bounded algorithm
logs, cache/infrastructure/statistics before/after flush interventions and raw IPv4
UDP PCAP with zero native capture drops. Host regressions must reject capture truncation,
non-loopback/nonfixture packets, wrong profiles, forged direct generations, missing
streams and discarded errors. Instrumentation overhead prevents performance acceptance;
failure diagnosis requires actual correlated logs/packets, not a passing rerun alone.

The logging matrix requires fresh verbosity 3/4/4/3 arms with all 17 phases and
eight streams, at least eight samples per phase/stream and an empty initial
infrastructure snapshot. Reject wrong verbosity, retry/timer/log-destination
receipts, missing/corrupt captures or restarted daemons. The 16 MiB native log gate
also applies during phase collection. Keep failed samples in latency distributions
and require query, snapshot and logged timeout checks for continuity. Host
regressions cover mismatched settings, failed transport retention and log bounds.
These are short sequential TCG observations, not a causal or performance gate.

Retrospective exchange regressions must distinguish descriptor generations, exclude
boundary lifetimes and repeated sends/wires, reject unsupported descriptor changes
and additional threads, and preserve signed capture offsets. Exact request/reply
bytes, capture identity and a single send/read in an observed closed UDP lifetime
are required. Retain source/artifact hashes separately from the original native
report; this host analysis does not rerun or expand the native qualification gate.

The proposed [UDP callback diagnostic](../../research/unbound-udp-timeouts.md)
requires native capability evidence before resolver instrumentation. Future tests
must distinguish initial-send, response and delay-close timer lifetimes, repeated
attempts, timer cancellation/firing and pointer/descriptor reuse. Reject identities
inferred solely from log proximity, missing callback completion, failed user-trace
emissions, truncated/oversized records, other PID/thread data and clock discontinuity.
Positive/silent/bad-reply cases must separately demonstrate accepted reply processing,
an actual pending-timer error and worker bad-header conversion. Missing parsed
responses and cached error repeats cannot become independent timer-firing evidence.
Verify stock/matched-build/probe-disabled/probe-enabled identities and intervention
order, unchanged native configuration/cache/query profiles and verified teardown.
Use bounded capability windows before a failure attempt; no reproduced failure means
the historical cause remains unresolved. No user-space diagnostic implementation or
native gate is added by this review. The subsequent [scoped probe Test Design](UDP-PROBE-TDD.md)
and [EDD](UDP-PROBE-EDD.md) define its record format, matched interventions and
behavioral rejection cases; those tests remain unimplemented/unrun.

The bounded syscall diagnostic preserves all 17 fresh phases while tracing only
the opening query/first-replacement interval of the owned resolver PID. Require
base tracing/decoding hashes, accepted byte bounds, successful decode and guard
receipts, exact PID, matched native options and the independent source/teardown
gates. Host regressions reject another PID, malformed or missing I/O, inconsistent
CALL/RET/FD/byte counts and midstream gaps. Boundary incomplete calls cannot prove
reads. Host regressions also retain GIO followed by error/RESTART/JUSTRETURN
without treating it as completed I/O, distinguish it from boundary calls, reject
malformed error returns and successful byte-count mismatches, and prevent failed
I/O from borrowing another lifetime's completed match. Failed writes/timer text
cannot satisfy completed-write or timer coverage. Reanalyze retained successful
native evidence unchanged; this host parser correction adds no new native gate.
Duplicate wire bytes on either side remain ambiguous, and negative clock
offsets remain observations. Require at least one uniquely captured completed
reply read, stderr write and logged UDP timer; retain all query/snapshot/timeouts
as continuity failures. Parser fuzzing stays bounded. Trace overhead and the
limited window prevent a causal or earlier-failure resolution claim.

The private-authority timing matrix requires all four short/bounded fresh/repaired
arms, all 17 phases and eight streams with at least eight samples per phase/stream.
Verify exact native retry/maximum-RTT/discard/initial-timeout profiles and a genuinely
empty infrastructure snapshot before priming. Preserve update/cache history; report
the final all-entry flush snapshot honestly if active queries repopulate it. Missing,
duplicate or forged reset/profile observations invalidate characterization. A zero-byte
UDP read with an error remains a transport failure. Later errors must prevent validated
update continuity, including failures after repair; intentional outage errors remain
in the overall failed result. Capture remains IPv4 UDP to NSD, with bounded drain,
zero native drops and the existing scope/byte checks. Combined timer changes and
sequential TCG arms cannot isolate an individual timer or erase earlier failures.

The retry matrix requires all 56 ordered trials per profile across the four fixed
retry/timeout combinations. Verify native options, unchanged configuration/PID,
matched service class, every control reset and per-trial resources. Independently
verify empty native infrastructure snapshots after every cold reset, rejecting
retained high-port entries even if the reset command acknowledged success. Independently
check raw client transaction/question/provenance, peer request/response preservation,
actual delayed writes and deliberate first/silent drops. Retain SERVFAIL and transport
errors without aborting complete characterization. An empty byte string from a
failed UDP read remains a transport failure, with no answer; it must not become a
successful DNS reply or satisfy the bounded-SERVFAIL gate. Match peer writes exactly to bounded
zero-drop loopback PCAP; retain unanswered and late requests. A responsive recovery
before flushing is an observation, while the following flushed recovery must be
reported separately. Meaningful Go socket tests cover late writes after resolver
failure and first-request loss; host regressions reject changed profiles, missing
trials, forged reset/delay/drop/wire evidence, capture disagreement and discarded errors.
Retain syscall/capture offsets without imposing an unestablished cross-clock skew
budget; check requested delays independently within peer and capture timestamps.
No timing/rate/continuity acceptance follows from a passing characterization receipt.

The UDP discard comparison requires both fresh 56-trial arms at five retries and
a 2000 ms maximum RTT, with exact native 1900/5000 ms discard and 376 ms initial
unknown-server timeout receipts. Check every UDP request against its raw probe
bytes and IPv4/IPv6 transport, and every captured reply against question, transaction,
client port and expected resolver provenance. Every reported raw UDP answer or
SERVFAIL requires an identical captured reply. Retain unanswered requests and any
captured reply accompanying a client transport failure without clearing that error.
Reject truncated/capped/dropped captures, non-loopback packets, IP fragments/IPv6
extension headers, unrelated DNS, duplicate/missing requests and wrong responses.
Use capture timestamps for capture exchange durations; no new cross-clock skew
acceptance is assumed. TCP raw probe results remain separate from UDP capture.

| Requirement | Test ID | Fixture and expected behavior | Gate |
|---|---|---|---|
| M1-01 | NATIVE-01 | Fresh guest receipts match actual OS/patch/architecture and binary digests; unsupported modules remain explicit. | Native |
| M1-02 | PROTOCOL-01 | Independent deterministic A/AAAA/alias/negative queries over IPv4/IPv6 UDP/TCP and truncated-answer TCP fallback match fixture data. | Native |
| M1-03 | VALIDATE-01 | Valid/bogus/unsigned fixtures, changed trust anchors and clock faults give expected validation results and diagnostics. | Native |
| M1-04 | SCOPE-01 | Authorized peers resolve; unauthorized/WAN peers cannot recurse; local forward/reverse misses never query external fixture peers. | Native |
| M1-05 | CONTINUITY-01 | Controller absence/kill/restart leaves the continuous query stream healthy; every available reload path has measured pause/cache behavior. | Native |
| M1-06 | APPLY-01 | Malformed/truncated/oversized and wrong-owner candidates fail before replacing the working generation. | Native |
| M1-06 | CRASH-01 | Each publication cut, lost acknowledgement and rollback failure yields identifiable actual state or explicit uncertainty; no invented success. | Native |
| M1-07 | UPSTREAM-01 | Slow/unavailable peers, negative caching, cached expiry and configured transport failures preserve the specified mode/validation policy. | Native |
| M1-07 | TLS-01 | Wrong name/CA, expiry, unavailable upstream and bootstrap-name cycle produce bounded failure without plaintext fallback when encrypted mode is selected. | Native if capability exists |
| M1-08 | CONTROL-01 | Unauthorized control callers, query floods, hostile names and diagnostic stalls cannot grant privileged operations. | Native |
| M1-08 | RESOURCE-01 | Full fixture disk, blocked log writes, FD/memory pressure and saturation are bounded or visibly fail; services recover after pressure removal. | Native |
| M1-08 | REBOOT-01 | Guest reboot/restart restores the acknowledged baseline; resolver-kill downtime is measured separately from controller death. | Native |
| M1-05, M1-08 | LOAD-01 | Fixed 500 QPS corpus for 30 minutes meets frozen latency/error/RSS budgets against the comparable baseline; peak reload resources retained. | Native profile |
| M1-09 | SOAK-01 | 24-hour baseline with scheduled reload/controller/upstream failures retains all samples and no unexplained attributable errors/leaks. | Native profile |
| M1-09 | CLEANUP-01 | Interrupt/failure/success teardown removes owned guests/peers/network resources and checks for residual processes. | Native harness |

## UPSTREAM-01 cache and routing controls

Run the following functional sequence separately in each supported mode on the
isolated topology. In recursive mode use fixture root, delegation and authority
servers with no outside routes. In conditional mode give the selected zone its
own upstream and use a separate observing peer for the default route. Record the
effective mode, trust anchors, transports, configured timeouts and retry limits.
For the expiry cases disable prefetch and serve-expired. Exclude other cached
answers and reusable denial proofs, including aggressive negative caching, that
could answer the post-expiry question. Freeze the query deadline
and observer drain before introducing a fault. Keep DNSSEC validation enabled.

| Case | Client and peer observations |
| --- | --- |
| Healthy routing | Use separate fresh names to confirm resolution through the selected route. In conditional mode exercise a name inside the zone and a name outside it. Record the full DNS questions at each expected peer and the answers at the client. |
| Slow and unavailable peers | Delay a response inside the admitted deadline, then in a separate cold case withhold responses beyond it. Exercise an unavailable peer separately. Record actual request, delay, retries, client answer or bounded failure, and the observer drain. In conditional mode keep the default peer healthy and show that the selected-zone question and its retries stay off the default route. In recursive mode check the fixture delegation path and observe any configured alternate egress. |
| Positive and negative cache | Prime separate signed positive, NXDOMAIN and NODATA names. Record the returned data, denial SOA, proofs and remaining TTLs. With the upstream unavailable, repeat within the conservative lifetime and again after expiry. Require the expected cached answer before expiry, bounded failure after expiry, and independent peer observations of refresh attempts. For a negative answer use the smaller of the SOA TTL and MINIMUM and account for proof/signature expiry. Distinguish an empty NOERROR answer from NXDOMAIN. |
| Recovery | Restore the selected peer and require successful resolution of a fresh signed control through the original path within the declared recovery bound. Check that the unrelated route still works and record teardown. |

Relate client and peer observations to the same case barriers. Use clock
uncertainty and integer-TTL rounding in both the warm and expired bounds. Retain
evidence of cache continuity, including eviction and restart observations. The
[SCOPE-01 timing check](NAMESPACE-ACL-TDD.md#check-the-timing-of-the-warm-refusal)
implements only the opening signed A lifetime check for its ACL matrix.
A missing positive control, an ambiguous interval or incomplete egress coverage
leaves the corresponding case inconclusive. Record unexpected fallback or stale
answers with the case that produced them. Use the separate
[TLS-01 design](TLS-FORWARDING-TDD.md) for encrypted forwarding failures.

## Evidence and exclusions

LOAD-01 and SOAK-01 use the [frozen qualification profile](QUALIFICATION-PROFILE.md)
and its [reference corpus and offline schedule](../../testing/m1-reference-corpus.md)
for the fixed questions, healthy answer oracle, offered-load accounting, matched
comparisons and fault-window rules. The [collector pilot](../../testing/m1-collector-pilot.md)
exercises offline bounds and estimates capture volume. The concrete environment and bounded runner
design require review before admission; neither profile documentation nor shorter
functional experiments pass these IDs.

Acceptance uses actual native daemons and independent clients. Synthetic parser
tests supplement native evidence but cannot replace protocol/lifecycle gates.
Record schema/candidate source/tree, selected OS/patch/build/modules, fixture
profile, test IDs, commands, corpus hash, timestamps, raw-result digests, observed
state, summary and cleanup result. Sanitize logs before sharing. Keep generated
credentials and query histories outside source control.

TLS capability missing means unsupported/deferred, not passed. A fixture proving
management absence cannot prove the later product helper survives its own crash.
Every implemented product boundary must repeat affected native cases. Public DNS,
feeds, DHCP reconciliation and UI acceptance remain later gates. M1 success does
not grant personal-use readiness or network cutover.

The NSD connection extension requires all 96 ordered trials and 192 control/recovery
observations. Independently check the warm response, partial TCP frame, request
IDs/questions, authoritative provenance, loopback endpoints and barrier chronology.
Native event receipts have second precision; use their time intervals without
inventing a cross-clock skew budget. Require the exact deterministic file/served
generations at each crash cut, 48 killed-and-reaped publisher receipts, 16 candidate
rejections, unchanged daemon config hashes/PIDs and one Unbound initialization.
Native configuration options may share a line: check the option/value and exact
file hash, rather than a layout convention. Every fresh connection must observe
recovery. Preserve held EOF/errors and old
generation answers separately; old answers must not be reported as current merely
because the connection survived. Host regressions reject altered corpus/provenance,
missing/reordered barriers, false cut receipts and invented recovery. Meaningful
stream tests prove the second request is incomplete until release, handle fragmented
replies and retain closure; fuzz the authoritative answer parser. This does not
qualify admitted full-query continuity, multi-zone atomicity or load/soak.

The next [proposed NSD TCP experiment](../../research/nsd-tcp-drain.md) requires
observed accepted socket lifetimes and complete server reads/response progress,
with subsecond acknowledged control barriers. Missing ownership, ambiguous ordering,
already-completed responses or failed I/O cannot satisfy unfinished-answer coverage.
Require that coverage for each prompt-release publication transport before evaluating
continuity. The source review adds no executed native test or passing gate.

The `--nsd-cap` capability requires both complete status-only exchanges, fixed
2,000-record authoritative AAAA RRsets and fresh SOA/A recovery, owned worker ancestry
before/after, unchanged config/zone hashes, trace guards/integrity and zero tracing
flags before attachment/after clearing. The host must match each complete query to
one observed accepted/closed socket lifetime. Legacy TCP sysctls may be unavailable
only with the exact unsupported-name diagnostic and either exit 1 with the explicit
unavailable value, or the observed OpenBSD exit 0 with an empty value. An empty value
alone, missing diagnostics and other failures reject the report. Actual client
receive buffers remain required; server socket buffer sizes remain unobserved.
The host must validate all returned records and each
displayed write fragment, and count successful write bytes across FD reuse. A write
spanning the barrier or unsuccessful emitted write makes progress ambiguous; a fully
queued response cannot qualify unfinished-answer coverage. Only explicit unfinished
coverage on both transports satisfies this narrow capability gate. Host regressions
exercise these distinctions and reject wrong PIDs/threads, missing lifetimes, forged
barriers, ownership, hashes, endpoints and bulk wire semantics. Stream tests send the
full query before the barrier, pause reads, handle fragmented frames and retain exact
partial bytes on failure; fuzz the bounded bulk parser and run race checks.

The `--nsd-drain` matrix requires exactly 48 ordered trials, both fixed generation
corpora and intended configuration hashes, before/after disk and served SOA/A state,
native rejection/status receipts, actual client buffer sizes, one owned worker/thread
per trace, accept/request/response/closure coverage and independent fresh TCP answers.
Reject missing, duplicate, reordered or overlapping trials, incorrect endpoint/ID,
forged ownership/trace/clock/disk receipts and missing decoder/guard outcomes. Each
trace is attached before the client connects and cleared before the fresh TCP query.
If the worker exits with an accepted socket open, require its recorded terminal
`exit(0)` and native absence; report process exit, never invent a close return.

Characterization completeness, prompt publication admission, prompt baseline/rejection
continuity, prompt publication continuity and fresh recovery are independent results.
Every prompt publication repetition on both transports must prove a processed query
with unfinished answer before qualifying its continuity. Delayed errors remain errors
in their own count even if prompt continuity passes. Validate all records and the old
generation on complete held answers; partial answers retain exact bytes, complete
record counts and any unmatched post-barrier displayed bytes, without RRset success.
Include behavioral/regression cases for delayed EOF with successful recovery,
already-completed writes, barrier-spanning/failed writes, implicit process closure,
missing request/close evidence, descriptor duplication and native disk/served drift.
Stream tests for the shared bulk exchange and independent fresh query must preserve
partial bytes; run bounded parser fuzz and race checks before native execution.

The record-collision extension requires exact hashes/content of eighteen public
candidates/generations, twelve native validation results, all 21 state/resource
observations and three killed-and-reaped publisher receipts. Require at least eight
sentinel samples in every phase and all eight streams; retain every error and
verify raw successful replies independently. The sentinel permits either known
address through a transition; it is a health check rather than an atomic-generation
assertion. All 432 typed observations must match question, RCODE, authority/recursion
flags, answer counts, exact RRset/type/target and current negative SOA generation.
An existing wildcard child with only AAAA must return A NODATA, while an unknown
name below an existing empty branch must return NXDOMAIN. Accepted conflicts fail
the native conflict-rejection gate; acceptance of the other diagnostic candidates
is recorded without authorizing publication. Reject missing coverage, discarded
errors, changed corpus, incorrect disk-versus-serving cuts, false exit receipts and
resolver reinitialization/configuration drift. Scope excludes DNSSEC mutation,
multi-zone atomicity, durable rollback, TTL normalization policy and load/soak.

The standalone user-trace capability requires one owned unprivileged process and
one observed thread, three exact USER payloads in order, matching successful
`utrace` calls/returns, traced successful pledge reassertion and completed stdin/
stdout handshakes. All five emissions must succeed with increasing monotonic
timestamps; pre-attachment/post-clear markers must be absent from the trace.
Require unchanged binary size/hash across the post-clear emission, zero tracing
flags, successful child reaping, source/compiler/executable/tool provenance and
empty compiler/decoder/guard diagnostics. Reject missing, duplicated, truncated,
reordered or mislabeled markers, backward clocks, wrong PID/thread ownership,
failed returns and incomplete marker syscalls. Initial/terminal poll boundaries
may be recorded separately; they cannot supply marker or I/O coverage. Behavioral
host regressions and bounded parser mutations precede the signed clean native run.
This gate covers standalone instrumentation only; it cannot resolve the historical
SERVFAILs, prove matched Unbound builds or qualify M1 stability.

The proposed [private Unbound build capability](../../research/unbound-build-lineage.md)
requires native installed-key matching and manifest/patch signature verification,
exact pinned input lengths/digests and the reconstructed source inventory. Before
implementing an extractor/builder, add rejection cases for tampered/truncated inputs,
missing/duplicate/traversing members, special files, unsafe modes/ownership, unexpected
patch targets, partial/fuzzy/offset patching and altered post-patch hashes. Define
finite extraction, compilation, log/artifact and command budgets in that implementation
design; retain failed diagnostics before host rejection and verify owned-path cleanup.

Separate authenticated-source/build identity from stock/rebuilt functional results.
Require exact native command/environment and tool/config/library/header receipts,
built/active feature distinctions and unchanged fixture configuration/confinement.
Use the existing 27 independent protocol/security expectations on fresh stock and
rebuilt states; a successful compilation cannot replace them. Missing identities,
unexpected confinement or feature/library differences remain failed or unresolved
without weakening controls. Execute only from signed clean frozen sources under
the disposable supervisor and verify teardown. This source review adds no native
build, new behavioral test or passing qualification gate.

For `--unbound-source-cap`, behavioral tests must reject unsafe/absolute/traversing
and duplicate names, symlinks/hardlinks/devices, parent-file conflicts, unsafe modes/
owners, truncation and size/member/decompression bounds; no rejected archive may
overwrite an existing file or write outside its private destination. Patch tests
reject absent/foreign/duplicate/mismatched targets and symlinked target ancestors.
Tree checks reject missing, added, altered and mode-drifted files. Bounded Go parser
fuzzing and race checks precede the signed frozen native run. Host receipt regressions
reject missing/duplicate signatures/results, changed pins/tool/hash/lengths, bad patch
diagnostics, wrong inventories and false cleanup. Native installed-key matching,
signature/checksum checks, exact release/patched tree receipts, bounded operations,
unchanged stock resolver executable and owned-directory/VM teardown must all pass
independently.
The existing 27 stock protocol/security cases still apply; this slice neither builds
nor executes a reconstructed resolver and cannot qualify stock/rebuilt equivalence.

For `--unbound-build-cap`, add host behavioral regressions for log/disk/member
bounds, private object links, retained command failures/deadlines and cleanup of
compiler descendants. Reject missing/duplicate build results, stale stock/source
identities, changed wrapper flags/options/object location, missing generated files,
altered runtime libraries/features and incomplete header/rule/static inventories.
The native clean signed run must independently pass the existing authenticated
source gate, private compile/process-group cleanup, generated build/tool/input/
library identities, unchanged source/stock executables and owned-path/VM teardown.
Retain failed logs and reports before rejection. The existing 27 cases still test
stock Unbound only. Rebuilt functional tests, active modules, daemon confinement,
historical failure causes and personal-use acceptance remain subsequent gates.

For `--unbound-serving-cap`, require all 11 protocol and 16 security/failure cases
independently on both fresh arms, in addition to the unchanged initial stock baseline
and authenticated compilation gate. Reject missing/borrowed stock results, absent
raw answers, mismatched binary/corpus/configuration/class/limit identities and missing
post-serving source checks. Independently check retained raw DNS status, AD, resolver
provenance and exact A/TXT data or empty negative/failure answers; verify all short
protocol transports/types and reload/rollback values. Native dig assertions still
supply each case's expected transport and validation behavior.

Before/after process receipts must establish owned parent/PID, real/effective/saved
IDs, supplementary groups, active modules, process-state/flags, tracing and actual
pledge promises without inferring daemon confinement from helper programs. Retain the
baseline's empty chroot/pledge explicitly; production confinement is unqualified.
Host regressions reject saved root/group privileges, unexpected chroot/pledge/tracing,
changed modules, altered responses and incomplete child/path/group cleanup. Go
behavioral tests reject serving file/link/socket bounds and show successful command
status cannot conceal a serving guard failure; run race checks and bounded writer
fuzzing before the signed frozen native run. Four fixture states and repeated reloads
are functional comparisons, not byte reproducibility, interrupted-query continuity,
rate/soak acceptance, resolver instrumentation or historical-failure resolution.

A behavioral copy regression starts under the build's `077` mask, demonstrates the
unreadable-for-other-UID root-copy mode, then verifies the selected DNS fixture mask
keeps a rollback copy readable. Reject wrong configuration modes and inherited `077`
receipts. Separate local authoritative NXDOMAIN from recursive signed-stub results
in raw-answer checks; require AA only for the local negative fixture. Keep the first
failed stock rollback report unchanged; later fixes cannot supply its missing case
or retrospectively qualify either comparison arm.


Host DNS provenance parsing must select the exact DNS-header flags line, distinguishing
it from EDNS DO flags. Realistic dig regressions reject missing/duplicate DNS headers
and false AD borrowed from EDNS. A host-only correction may separately verify complete
immutable native evidence with execution/analysis identities and unchanged native
inputs; retain the original failed report and artifacts without promotion. Such
reanalysis adds no new native run or production/stability acceptance.

## Unsigned-child characterization slice

The [scoped Test Design](DNSSEC-UNSIGNED-TDD.md) extends M1-03, M1-07,
M1-09 and VALIDATE-01 evidence for [#52](https://github.com/gonz0w/nomvium/issues/52).
It requires independent authority/control observations, three fresh resolver states
per guest, bounded raw collection and explicit non-reproduction/unknown cause when
appropriate. The [native receipts](../../testing/native-lab.md#unsigned-child-dnssec-characterization)
preserve the original failure and separate characterization from broader acceptance.
