# Native resolver qualification milestone

Live outcome and dependency tracking: [stable roadmap index](../github-roadmap-index.md)
and [canonical workflow](../../engineering/github-workflow.md). This packet and
its receipts remain authoritative for design and evidence, not live task status.

Status: Implementing an authorized isolated research spike; full qualification pending.
Related: [PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md),
[frozen qualification profile](QUALIFICATION-PROFILE.md).

The first implementation milestone answers whether the selected OpenBSD resolver
can supply predictable private DNS while management is absent and changes fail.
Start with a disposable lab and native capability receipts. Do not begin with a
dashboard or live-network deployment.

## Work sequence

The [SC-E01 charged envelope and one-use diagnostic consumer](SINGLE-C-ENVELOPE-TDD.md)
implements the first closed job-1 preparation component under #177. Its source-only
adoption does not adopt positive native entry: the complete SINGLE-C/1 manifest,
real enclosing B, native authority and full original-failure journal remain missing.
[Portable component and toolchain evidence](../../testing/single-c-envelope.md)
keeps those limits and the original vulnerability finding explicit.

The connected [native bootstrap implementation](../../testing/native-bootstrap-runtime.md),
[#177](https://github.com/gonz0w/nomvium/issues/177), follows maintainer adoption
of the complete integration packet in PR176. Caller/clock/history/credential and
registry work stays in the same implementation branch/PR through real installed
input authority, native wiring and qualification. Internal steps are not PRs.
The batch remains incomplete; host/model checks do not satisfy its native criteria.

The [adopted completion transport amendment](NATIVE-COMPLETION-TRANSPORT-TDD.md)
covers C publication, the Go reader and failure semantics under #177.
[PR #206's portable transport evidence](../../testing/c-completion-transport.md)
covers encoding, parsing, comparison and refusal. Positive memory admission
and connected native qualification remain open.

The [complete native-bootstrap integration packet](NATIVE-BOOTSTRAP-INTEGRATION-TDD.md),
[#175](https://github.com/gonz0w/nomvium/issues/175), reviews installed source/tool
authentication, fixed image/entry/caller/credential/clock contracts and full native
qualification as one batch, with host source review and corrected portable job/
process accounting. PR176 completes that design review boundary; actual native
wiring and qualification remain in #177.

The consolidated [bootstrap admission coordinator](../../testing/bootstrap-artifact-admission.md),
[#173](https://github.com/gonz0w/nomvium/issues/173), implements the reviewed complete
quarantine/replay/probe admission policy with shared artifact/inventory/behavioral
checks. It remains unwired; native authentication, qualification and execution
still require their independent prerequisites.

The coherent [C supervisor capability](../../testing/c-supervisor-capability.md),
[#171](https://github.com/gonz0w/nomvium/issues/171), implements the reviewed owner,
fixed native source/registry, history/summary and Go handoff in one batch with
shared tests/evidence. Native source is unwired/uncompiled; installed authentication
and complete bootstrap/constructor admission remain separate.

The [C supervisor lifecycle/evidence contract](C-SUPERVISOR-TDD.md),
[#169](https://github.com/gonz0w/nomvium/issues/169), scopes the next coherent C
launch/poll/guard/cleanup/history/handoff bundle. Registration/credential findings,
private history framing/capacity and native tests are proposals for review;
no C implementation or installed admission is supplied.

The consolidated [supervisor completion owner](../../testing/supervisor-completion.md)
under [#167](https://github.com/gonz0w/nomvium/issues/167) supplies fixed ordinary/
compile completion profiles, held output checks and strict separate outer cleanup
with shared tests/evidence. Native C/helper/authentication/bootstrap admission
remains unfinished.

The consolidated [fixed bootstrap caller](../../testing/bootstrap-fixed-caller.md)
under [#163](https://github.com/gonz0w/nomvium/issues/163) connects sealed self-child
modes, held route guards, preparation reservation and event ownership with shared
behavioral/host tests. The next consolidated
[diagnostic inventory #165](https://github.com/gonz0w/nomvium/issues/165) adds trusted
preflight before queue allocation and ordered attempted/skipped/raw failure facts
without retry. Copied owner facts and raw widths must be internally consistent
before the inventory advances; this does not authenticate native records.
Native qualification and compiler admission remain open.

The [bootstrap event ownership prerequisite](../../testing/bootstrap-event-owner.md)
under [#161](https://github.com/gonz0w/nomvium/issues/161) follows merged #159/#131.
It supplies an unwired separate Go owner, strict queue source and portable/model/
Darwin self-child evidence. Native bindings/caller/compiler/admission stay separate.

The [compiler bootstrap ownership packet](NATIVE-COMPILER-BOOTSTRAP-TDD.md)
under [#159](https://github.com/gonz0w/nomvium/issues/159) follows merged #157/#139.
It proposes a separate pre-exec Go owner, quarantined builds and qualified
full-status replay. No native implementation, execution or admission is supplied.

The [fixed command terminal adapters](../../testing/command-terminal-adapters.md)
under [#157](https://github.com/gonz0w/nomvium/issues/157) follow merged #155/#149.
Shared typed mapping uses synthetic raw backends; OpenBSD-only syscall source is
unwired and native-uncompiled. Actual guards/full helper/bootstrap stay separate.

The [command terminal cleanup step](../../testing/command-terminal-engine.md)
under [#155](https://github.com/gonz0w/nomvium/issues/155) follows merged #145/#149.
Shared C sequencing has synthetic callback evidence and actual owned host fixture
checks; native adapters/guards/full helper/bootstrap qualification remain separate.

The [stopped-profile meaning review](../../research/native-stopped-profile-meanings.md)
under [#153](https://github.com/gonz0w/nomvium/issues/153) follows merged #151.
It scopes reference-source meanings and future installed/native agreement before
an inert meaning exporter or profile adapter. No native result or mask is adopted.

The [inert resource ABI prerequisite](../../testing/resource-abi-producer.md)
under [#151](https://github.com/gonz0w/nomvium/issues/151) follows merged #149.
Native-only rlim_t/NOFILE/struct/sentinel source and shared lossless C/Go codec use
synthetic portable facts; installed/native agreement and owners remain separate.

The [inert wait/signal ABI prerequisite](../../testing/wait-abi-producer.md)
under [#149](https://github.com/gonz0w/nomvium/issues/149) follows merged #147.
Native-only typedef/siginfo/constant/macro source and shared C/Go codec use synthetic
portable facts; resource ABI, installed/native agreement and owners remain separate.

The [inert metadata ABI producer prerequisite](../../testing/metadata-abi-producer.md)
under [#147](https://github.com/gonz0w/nomvium/issues/147) follows merged #145.
Native-only layout/typedef/selector source and shared C/Go codecs have explicitly
synthetic portable checks; full installed/native ABI/helper ownership stays separate.

The [command-child ownership receipt prerequisite](../../testing/command-ownership-records.md)
under [#145](https://github.com/gonz0w/nomvium/issues/145) follows merged #143.
Pure syntax/diagnostic and completed-command value checks use explicitly synthetic
facts; actual native ownership/ABI/bootstrap/constructor qualification stays separate.

The [fixed native metadata producer prerequisite](../../testing/native-metadata-producer.md)
under [#143](https://github.com/gonz0w/nomvium/issues/143) follows merged #141.
Native-only read source/shared C formatting have explicitly synthetic portable
checks; native compilation/ABI/read/helper ownership/constructor remain separate.

The [native metadata record prerequisite](../../testing/native-stop-metadata.md)
under [#141](https://github.com/gonz0w/nomvium/issues/141) follows merged #139.
Bounded private syntax and separate profile-value checks use explicit synthetic
facts; no native helper/ABI/ownership/constructor result is supplied.

The [native constructor/guard implementation packet](NATIVE-STOP-CONSTRUCTOR-TDD.md)
under [#139](https://github.com/gonz0w/nomvium/issues/139) follows merged #137. The
pinned userland empty-group formatter finding requires independent kernel metadata
and separately reviewed helper ownership. This packet fixes guards/bounds and
adds no implementation/native result; full resource-profile acceptance stays open.

The [synthetic stopped-child C producer prerequisite](../../testing/native-stop-producer.md)
under [#137](https://github.com/gonz0w/nomvium/issues/137) follows merged #135. Fixed
native-only source and shared engine have portable actual-host-child sequencing
tests; native compilation/constructor/input/FD/process/trace qualification remain
separate. No native result or full resource-profile acceptance is supplied.

The [synthetic stopped-child record prerequisite](../../testing/native-stop-records.md)
scopes [#135](https://github.com/gonz0w/nomvium/issues/135): exact bounded syntax,
lossless values and read errors using independently supplied ABI facts. This
portable reader adds no native producer/constructor/trace admission or result.

The [native stopped-child capability Test Design](NATIVE-STOP-CAPABILITY-TDD.md)
scopes [#133](https://github.com/gonz0w/nomvium/issues/133): reviewed synthetic
OpenBSD stop/attach/read and cleanup before resolver integration. This packet adds
no implementation or native result; later implementation and execution have
separate bounded issues.

The [owned stopped-child lifecycle prerequisite](../../testing/owned-stop-supervisor.md)
scopes [#131](https://github.com/gonz0w/nomvium/issues/131): internal single-owner
stop/resume and pre-reap cleanup with real disposable host-child evidence. Native
stop/attach/read capability, resource observer/caller integration and actual limit
measurements remain separate reviewed outcomes.

The [complete post-start resource-profile Test Design](NATIVE-RESOURCE-PROFILE-TDD.md)
scopes [#129](https://github.com/gonz0w/nomvium/issues/129): all soft/hard limits
inside matched private observer variants at worker entry/exit, with a fixed owned
stop/attach/resume boundary and separate unmodified controls. This packet supplies
no implementation or native result; complete #55/#22 acceptance stays open.

The [fresh fixed failure qualification](../../testing/native-failure-qualification.md)
scopes [#127](https://github.com/gonz0w/nomvium/issues/127): two independently
admitted fresh failed runs, then a third fresh unchanged ten-control repeat.
Its candidate-specific receipts retain actual failed originals, separate strict
admissions and the subsequent unchanged normal repeat. Complete post-start resource
limits and broader #55/#22 acceptance remain separate.

The [native failure caller/admission component](../../testing/native-failure-integration.md)
scopes [#125](https://github.com/gonz0w/nomvium/issues/125). Fixed callers retain
nonzero originals and separately validate complete failure postconditions. Portable
checks add no native result; the separate fresh native sequence is recorded in #127.

The [portable failure collector prerequisite](../../testing/native-failure-collector.md)
scopes [#123](https://github.com/gonz0w/nomvium/issues/123): fixed owned triggers,
actual wait signal status and failed raw/stderr/full decoder capture. Host tests
use synthetic native metadata/helpers. Caller/export/admission integration is
scoped separately in #125; the fresh native sequence is recorded in #127.

The [native startup failure Test Design](NATIVE-CONTROL-FAILURE-TDD.md) scopes
[design #121](https://github.com/gonz0w/nomvium/issues/121): fixed post-attachment
child interruption and sampled raw-guard rejection, separate failed-run admission
and a subsequent fresh clean repeat. The merged packet supplies no native result.
Complete post-start resource limits remain a separate #55 slice.

The [native traced no-query component](../../testing/traced-startup-controls.md)
scopes [#119](https://github.com/gonz0w/nomvium/issues/119): owned lifecycle
integration and two candidate-specific traced off/on controls. Fixed native failures
and the subsequent clean repeat have separate #127 receipts; complete post-start
resource limits remain #55 and broader gates stay open.

The [owned startup trace collector prerequisite](../../testing/startup-trace-collector.md)
scopes [#117](https://github.com/gonz0w/nomvium/issues/117): adapter implementation
and portable behavioral evidence only. Native integration and two traced no-query
controls are recorded separately in #119; packet/capability acceptance remains #56/#57.

The [untraced startup component](../../testing/untraced-startup-controls.md)
scopes [#115](https://github.com/gonz0w/nomvium/issues/115): eight no-query
mode/startup/shutdown arms only. Traced collection and fixed native failures have
separate #119/#127 receipts; serving/capability acceptance remains #56/#57.

The [portable no-query summary/write checker](../../testing/startup-summary-checker.md)
scopes [#113](https://github.com/gonz0w/nomvium/issues/113) as a CONTROL-02
prerequisite: canonical zero counters and one completed stderr write in a supplied
trace. Native collection, startup controls and acceptance remain #55.

The [matched native diagnostic compilation fixture](../../testing/diagnostic-native-build.md)
scopes [#111](https://github.com/gonz0w/nomvium/issues/111) as BUILD-01/BUILD-02.
Its [candidate-native compilation receipt](../../testing/diagnostic-native-build.md)
passed both complete builds; startup/summary controls stay in #55.

The [native build/control Test Design](NATIVE-BUILD-CONTROL-TDD.md) and
[full-tree source audit](../../research/unbound-probe-build-readiness.md) scope
[#109](https://github.com/gonz0w/nomvium/issues/109) as the implementation review
packet for two matched native builds and bounded no-query startup/shutdown controls.
The packet supplies no native execution result; #55 retains that acceptance.

The [reply lookup Test Design](REPLY-LOOKUP-TDD.md) scopes
[#103](https://github.com/gonz0w/nomvium/issues/103): receive identity and actual
error/short/unmatched/wrong-point/accepted branch, with original cancellation,
threshold and callback cleanup. [Portable evidence](../../testing/reply-lookup-placement.md)
retains service freeing and callback retry; full native and packet acceptance remain open.

The [send boundary Test Design](SEND-BOUNDARY-TDD.md) scopes
[#101](https://github.com/gonz0w/nomvium/issues/101): selected ID, socket generation,
requested remaining bytes and actual Boolean result. Its
[portable evidence](../../testing/send-boundary-placement.md) preserves original
selection/send/counter/timer/queue cleanup; native syscall/packet/reply and full
placement/build acceptance remain open.

The [socket binding Test Design](SOCKET-BINDING-TDD.md) scopes
[#99](https://github.com/gonz0w/nomvium/issues/99): actual FD/generation, shared
use, last-use close and shutdown. Its [portable evidence](../../testing/socket-binding-placement.md)
does not qualify native syscalls, send/reply/action or broader gates.

The [response/delay timer Test Design](RESPONSE-TIMER-TDD.md) scopes
[#97](https://github.com/gonz0w/nomvium/issues/97): copied pending timer ancestry,
duration/role/generation and saved expiry/delay returns. Its
[portable source evidence](../../testing/response-timer-placement.md) does not
qualify event timing, full native resolver controls or broader gates.

The [pending lifetime Test Design](PENDING-LIFETIME-TDD.md) scopes
[#95](https://github.com/gonz0w/nomvium/issues/95) as the earlier portable component:
fresh pending IDs/attempts, queued failure and copied-ancestry retirement. Its
[source-placement evidence](../../testing/pending-lifetime-placement.md) does not
qualify response/delay timers, complete native resolver controls or broader gates.

The [native emitter Test Design](EMITTER-NATIVE-TDD.md) separates
[#89](https://github.com/gonz0w/nomvium/issues/89) default-hook core qualification
from #55's six-target resolver placement and matched build controls. A standalone
core result does not establish resolver or broader milestone acceptance.

1. Review the proposed test profile/budgets and record approved spike scope.
2. Create isolated OpenBSD and client/authority fixtures; verify teardown ownership.
3. Capture exact release/patch/build/modules and test ordinary protocol behavior.
4. Exercise validation, upstream failure, configuration rejection, reload/cache,
   process termination and reboot, measuring query continuity independently.
5. Characterize publication interruption and recovery; compare base authority
   against private zone/update needs before adopting native mechanisms.
6. Record findings, limits and accepted ADRs; draft M2 around observed behavior.

On 2026-10-08, the maintainer's "ok lets continue" authorized proceeding with the
isolated M1 qualification work described in this packet. The first slice selects
a restricted QEMU snapshot and base Unbound functional experiments. See the
[lab guide](../../testing/native-lab.md). This authorization does not approve
proposed performance budgets, product privilege transport or a live deployment.

The full PRD/EDD/TDD remain review baselines. The publication model and production
privilege boundary require further evidence and adoption before M2 implementation.

The expanded clean native repeat passed 49 postconditions but failed continuity:
one TCP query received EOF during ordinary reload. See the
[retained finding](../../testing/native-lab.md). The subsequent clean held-query
experiment completed 64 trials: both ordinary and cache-preserving reload interrupted
all 16 held TCP queries per method; baseline and record-only additions had zero
errors. The overall continuity gate remains failed. The private authority comparison
then demonstrated malformed-zone unloading and validated repair, but its clean repeat
retained 25 unexpected resolver SERVFAIL replies during a subsequent valid update
while direct NSD queries remained healthy. Characterization stopped before all phases
completed. A subsequent bounded diagnostic comparison completed both 17-phase arms:
1,943 fresh queries had zero errors, and 1,923 fault/repair queries retained 126
SERVFAIL replies confined to the deliberate outage. Valid updates after repair had
zero errors in this repeat. The earlier, more verbose fresh diagnostic run retained
460 resolver SERVFAIL replies despite matched NSD packet exchanges; a malformed
reload is not required for that disagreement. Error caching amplified three native
timeout decisions, whose cause remains unresolved. A passing short repeat does not
erase these failures. The subsequent four-profile delay/loss matrix collected all
224 trials and 192 cold resets. Separate host analysis retains 108 SERVFAIL replies
and eight UDP timeouts; the original report's empty-UDP-wire rejection remains.
Combining five retries with a 2000 ms maximum RTT recovered first-request loss on
every transport, but delayed/silent UDP queries exhausted their 12-second deadlines
while TCP completed. The next matched 112-trial comparison recorded the actual
1900 ms discard/376 ms initial timeout and captured all eight default-arm UDP
requests without replies. Changing only the discard deadline to a bounded 5000 ms
removed transport errors, answered all delay/loss trials and returned bounded
SERVFAIL for every silent-peer trial. This supports reply-deadline behavior in the
controlled fixture; expected silent/cache errors remain in the overall failed report.
The subsequent four-arm private-authority comparison completed 68 phases and 5,638
queries with explicit timer receipts and verified initial cold infrastructure.
Short and bounded profiles both had zero valid-update/post-repair errors; 184
SERVFAIL replies stayed within injected outage intervals. All 2,236 captured pairs
matched without native drops. This short repeat demonstrates no longer-profile
advantage and does not explain or clear the earlier 25/460 unexpected SERVFAIL
findings. Next obtain bounded correlated failure/timer evidence with controlled
instrumentation effects and extend the subsequent held NSD connection results to
admitted queries and publication collisions/recovery before choosing the backend.
No production retry profile is adopted. See the
[diagnostic evidence and limits](../../testing/native-lab.md#limits-and-next-evidence).
The subsequent 96-trial NSD partial-frame connection experiment retained 64 EOFs
in every reload-bearing trial and zero errors in 32 status/rejection trials. All
96 fresh recovery connections and 192 state observations passed; 48 publisher
cuts and 16 rejections were retained. The original host configuration-layout failure
remains alongside separate analysis after a host-only parser correction. This keeps
connection continuity failed and does not test complete queries already admitted
by NSD. The subsequent record-collision/replacement slice completed all 21 phases
with 3,851 continuous queries/zero errors, 432 typed observations and three publisher
cut recoveries. Address/CNAME and wildcard transitions matched native expectations.
The checker rejected nine candidates, but accepted duplicates, mixed TTLs with a
warning and a CNAME cycle without a warning; classifications never changed the live
zone. Native acceptance alone does not define semantic validation policy. Admitted-query
behavior, earlier timeout decisions, semantic policy and durable/concurrent recovery
remain unqualified before selecting the M2 backend/apply model. Cache retention
alone cannot select an uninterrupted publication mechanism.


The matched logging comparison completed fresh verbosity 3/4/4/3 arms: all 68
phases, 12,362 queries, 272 snapshots and 5,107 matched capture pairs had zero
query/snapshot errors or logged upstream timeouts. Higher verbosity coincided
with more log output per query and higher resolver median exchange times in both
pair orders; direct NSD timing and observation windows also changed. This does
not isolate file-write overhead and did not reproduce or resolve the earlier
25/460 SERVFAIL failures. See the [logging results and limits](../../testing/native-lab.md#matched-logging-comparison).


The bounded syscall capability repeat completed all 17 fresh phases, 3,081 queries
and 68 snapshots with zero errors or logged upstream timeouts. Thirty-three exact
unique captured replies matched completed owned-resolver reads during the opening
2.972-second trace, alongside 33 timer logs and 3,780 stderr writes. A first failed
custom-file clear remains with partial binary evidence; explicit owned-file clearing
passed on repeat. This establishes a tracing/correlation capability and does not
explain the original failures or qualify load, callback ordering or logging cause.
See the [trace findings](../../testing/native-lab.md#bounded-resolver-syscall-tracing).

Subsequent host-only analysis matched all 33 unique outgoing queries and incoming
replies within observed closed UDP socket lifetimes, distinguishing descriptor
reuse. Send entry to completed read ranged from 695 to 24,169 microseconds in
this successful traced window. Original native artifacts and analysis remain
unchanged. Timer identity, callback completion and earlier failure causes remain
unresolved; no native run or qualification gate was added. See the
[retrospective findings](../../testing/native-lab.md#retrospective-socket-exchange-analysis).

The first owned-NSD-worker TCP capability collected two complete 2,000-record
answers over IPv4/IPv6. Separate host-only analysis verifies complete request reads
with 32,744 of 56,034 response bytes written before each acknowledged pause barrier,
then complete answers after release. Original native reports remain failed, including
the checker rejection of unsupported TCP sysctl receipts; the correction leaves those
settings unavailable. All four attempts and verified teardown remain recorded. This
establishes narrow status-only admission/instrumentation coverage; the proposed
48-trial publication experiment was subsequently completed as described below;
backend adoption and personal-use stability gates remain pending. See the
[capability findings](../../testing/native-lab.md#owned-nsd-tcp-capability-findings).

The subsequent processed-query publication matrix collected all 48 fresh-instance
status/publication/rejection trials across TCP IPv4/IPv6 and prompt/five-second
delayed reads. Separate host analysis verifies unfinished response progress at
every control barrier, zero held/fresh query errors, complete old-generation
answers and correct publication generations. The original overall report remains
failed for rejected-candidate diagnostic wording; a signed host-only correction
and separate source-bound analysis preserve it. All eight delayed publications
finish server writes before read release, so this does not establish sustained
blocked-write survival or a drain deadline. Earlier EOF/SERVFAIL findings,
concurrency, load/soak and backend adoption remain unresolved. See the
[results and limits](../../testing/native-lab.md#nsd-publication-and-drain-research).

The subsequent [Unbound UDP source review](../../research/unbound-udp-timeouts.md)
distinguishes socket delivery, pending-query match, timer firing and iterator error
paths. Retrospective log observations retain the three historical timeout/callback/
error-cache sequences without uniquely joining timer/socket lifetimes or explaining
cause. The proposed next diagnostic first qualifies native user-space tracing and
matched build lineage, then tests explicit reply/timeout/error identities within
bounded fixture windows. This is a design/research step; no new native run, runtime
fix, production timeout policy or M1 acceptance is added.

The subsequent standalone user-trace capability passed on a clean signed patched
OpenBSD 7.9 guest. All three confined C fixture markers matched successful syscall
returns, with complete handshake/output I/O, successful pledge reassertion and
verified trace clearing/reaping/VM teardown. All 27 protocol/security baseline cases
passed. This qualifies standalone instrumentation; matched Unbound build lineage,
resolver callback identities and the historical failures remain subsequent work.
See the [source-bound findings](../../testing/native-lab.md#standalone-confined-user-trace-capability).

The next [OpenBSD source/build-lineage review](../../research/unbound-build-lineage.md)
pins the signed release archive and patch 023. Host reconstruction applies all 256
file changes without fuzz/offsets; the ten reviewed timeout files and daemon entrypoint
match pinned upstream copies. The patch embedded in the tested binary syspatch and
three stock binary hashes match prior native receipts. This narrows source lineage
without qualifying a rebuilt resolver. Native installed-key authentication, private
uninstrumented compilation and separate stock/rebuilt behavior comparison precede
resolver probes. No new native execution or stability acceptance is added.

The subsequent [native source-preparation capability](../../testing/native-lab.md#native-unbound-source-preparation-capability)
passed installed-key authentication, both signature/tamper checks, bounded private
extraction and all 256 native patch targets. Complete release/patched source and mode
digests matched; the release tree, stock resolver and host source/image remained
unchanged. All 27 stock protocol/security cases and independent VM teardown passed.
An interrupted shared-checkout attempt remains failed alongside the isolated repeat.
This qualifies source preparation only; private native compilation, stock/rebuilt
behavior, resolver probes, historical failure cause and stability acceptance remain.

The subsequent [private native compilation capability](../../testing/native-lab.md#private-unbound-compilation-capability)
passed on a clean signed patched OpenBSD 7.9 AMD64 guest. Base clang/LLD 19.1.7
and the unchanged wrapper/shipped configure built all five private binaries. Source/
stock identities and supplied build inputs were unchanged; built features and
resolved resolver/tool library hashes matched stock. All 27 stock cases and owned
command/path/VM teardown passed. The earlier failed receipt-check attempt and
interrupted repeat remain retained. Rebuilt serving, active modules and actual daemon
confinement require the next independent fresh-state 27-case comparison; byte
reproducibility, resolver probes, historical failure cause and stability remain open.

The subsequent [stock/rebuilt serving comparison](../../testing/native-lab.md#private-stockrebuilt-serving-comparison)
collected all 54 comparison cases and 58 retained independent answers on clean signed
patched OpenBSD. Separate signed host-only analysis after distinguishing DNS-header
flags from EDNS verifies source/build identity, matched corpus/configuration/modes,
active modules, reduced real/effective/saved IDs/groups and cleanup. The first stock
rollback failure under the inherited build umask and the second original host-parser
failure remain unchanged. Observed empty chroot/pledge describe the direct-launch
fixture; production confinement, byte reproducibility, probes, earlier EOF/SERVFAIL,
load/soak and stability acceptance remain open. This supplies the narrow functional
control required before separately designed instrumentation; no production patch or
backend decision is adopted.

The next [UDP probe capability packet](UDP-PROBE-EDD.md), with its
[Test Design](UDP-PROBE-TDD.md), scopes generation-safe records for timer dispatch,
reply matching and worker error conversion, including actual library returns and
callback retirement. Forty fresh synthetic trials separate source-patch, probe and
tracing interventions; 108 independent protocol/security cases remain separate.
This is draft research design only. Implementation/native evidence and subsequent
iterator/error-cache/publication diagnosis remain pending; no historical failure,
production patch, M1 acceptance or stability gate is cleared.

The first probe implementation slice adds the [portable Go record decoder](../../../tools/udp-probe-record/record.go)
and bounded lifetime checker, with behavioral rejection/concurrency regressions and
parser fuzz targets. It distinguishes response expiry from worker conversion in
synthetic records, keeps retired ancestry and saved callback returns explicit, and
rejects stale arms, missing emissions and FD/identity reuse. No native source patch,
emitter, trace/packet authentication adapter or forty-trial matrix is implemented
by this slice; full probe coverage and the existing failed findings remain pending.

The first [actual serviced-query source placement](SERVICE-PROBE-TDD.md) supplies
a partial six-target patch with independent pre/post identities. Portable checks
cover fixed wire-question selection, service retirement through the shared
destructor, copied interested-callback returns, worker outcomes and bounded
startup/post-cleanup summary wiring. The original public source preimages remain
unchanged. Pending/timer/socket/reply/action placements, native diagnostic builds,
authenticated collection and the matched matrix remain open; this partial patch
cannot qualify full lifetime coverage or resolve historical failures.

The [initial timer placement](INITIAL-TIMER-TDD.md) extends that cumulative patch
with actual add/delete returns, initial arm generations, non-timeout rejection and
saved dispatch/query callback frames. Portable actual-source fixtures cover deletion,
reuse and diagnostic faults; response/delay timers, pending/socket/reply/action
placements and native resolver qualification remain separate.

The subsequent [full-kdump envelope checker](../../../tools/udp-probe-record/trace.go)
requires exact expected process/thread/case/digest, owned CALL/USER/successful RET
pairs, bounded complete payloads and a terminal normal-exit CALL before checking
the ledger and supplied summary. Synthetic regressions preserve failed I/O and
partial displays without promoting them to completed packet reads; missing emissions
or shutdown return no partial evidence. Collector/raw-trace/summary authentication,
packet correlation, native emitter and capability execution remain pending. This
portable slice adds no resolver patch or native support/stability claim.

The subsequent [isolated C emitter core](../../../tools/native/udp-probe-emitter.h)
implements explicit byte encoding, once-only mode selection, bounded IDs/generations,
copied callback frames, errno preservation and sticky diagnostic faults. Injected
host regressions independently check payload bytes, disabled paths, counter/time/
trace failures and callback returns after original storage retirement. Native source
placement, actual OpenBSD compilation/emission, startup/summary wiring, collector
authentication and the matched matrix remain pending. No resolver executable or
OpenBSD source tree is changed by this core slice.

The next [in-memory research patch checker](../../../tools/research-patch/check.go)
requires the exact six designed targets and independent reviewed patch/pre/post
hashes, with exact unified hunk positions and complete output agreement. Synthetic
rejection/budget/immutability tests, concurrency and bounded fuzz checks precede
native writes. No filesystem adapter or diagnostic patch is supplied: installed-key
authentication, owned source-copy/symlink/hardlink checks, native placement and
capability execution remain pending. Historical failed evidence remains unchanged.

The [owned source-copy adapter](../../../tools/research-patch/copy.go) now validates
complete selected-source content/modes, ownership, single links and bounded directory
enumeration before creating a separate candidate. Portable filesystem regressions
retain partial failures, reject redirected writes, and detect original content,
inode, modification-time and namespace drift even with identical replacement bytes.
Completion requires full candidate and original postconditions. Synthetic native
filesystem execution is recorded below; official source/unchanged-build integration
and actual diagnostic patch placements remain pending; no installed resolver or native source tree is changed.


A bounded native synthetic copy capability now runs the adapter's filesystem suite
under `022` and `077` in a disposable patched OpenBSD guest. It requires 106 reviewed
test nodes, executable/stock identity, ownership, resource and teardown receipts.
The [2026-10-10 native evidence](../../testing/native-lab.md#native-copy-capability-evidence)
passed that gate and 27 stock DNS cases, with both earlier failed reports retained.
Official-source copying, diagnostic placement,
native probe execution and M1/personal-use acceptance remain pending.

The [authenticated official-copy Test Design](OFFICIAL-COPY-TDD.md) extends the
source/authentication and unchanged private-build controls into a separate owned
comment-only candidate, with bounded native rejection/interruption cases and
complete original/tool/cleanup checks. The [fresh native repeat](../../testing/official-source-copy.md) passed the 27 stock
cases, all 12 copy nodes, full original/build/tool postconditions and independently
verified cleanup after two fixture setup errors were corrected. The first native
report remains failed. Actual probe placements and broader gates stay open.

The [service callback/action placement](SERVICE-CALLBACK-TDD.md) extends the
cumulative diagnostic with saved serviced-UDP frames, retry/EDNS/TCP decisions and
worker pending ancestry. Portable actual-body checks retain error conversion,
multiple callbacks, buffer restoration and service freeing before copied returns.
Full composition, native matched compilation/execution, collector and matrix gates
remain open; [candidate evidence](../../testing/service-callback-placement.md) is
scoped to this component.

The [portable composition Test Design](PROBE-COMPOSITION-TDD.md) joins the unchanged
placements across four actual-body fixture flows and the existing Go lifetime
checker. [Candidate evidence](../../testing/probe-composition.md) keeps modeled
interfaces, failed working checks and remaining native/collector/matrix gates explicit.
