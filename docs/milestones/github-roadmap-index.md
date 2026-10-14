# GitHub roadmap index

The connected native bootstrap implementation is
[#177](https://github.com/gonz0w/nomvium/issues/177), following reviewed #175.
Its [implementation/evidence](../testing/native-bootstrap-runtime.md) stays in one
branch and review batch through connected installed authority and native
qualification. Supporting caller/clock/history/fixture work is internal; no
helper PRs or native acceptance are inferred from portable checks.

The [complete native bootstrap integration review](M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md),
[#175](https://github.com/gonz0w/nomvium/issues/175), follows merged #173/#169/#159.
One batch combines the missing fixed-entry/input/credential/clock/Test Design,
reproducible host source audit and portable job/process correction. It is the
explicit review boundary before native wiring, not a native acceptance result.

The consolidated [bootstrap artifact admission coordinator](../testing/bootstrap-artifact-admission.md),
[#173](https://github.com/gonz0w/nomvium/issues/173), follows merged #171/#159/#157.
One outcome/PR covers stage order, quarantine/replay, held artifacts, reservations,
failed/skipped inventories and shared tests/evidence. Native authentication and
execution remain under open #55/#22; internal steps are not separate trackers.

The C supervisor implementation is
[#171](https://github.com/gonz0w/nomvium/issues/171), following merged #169/#159/#157.
Its [authoritative contract/evidence](../testing/c-supervisor-capability.md) batches
owner/launch/poll/guards/cleanup/history/native source/Go handoff and tests together.
Installed/native/bootstrap acceptance remains under open #55/#22; internal steps
are checklists rather than new helper issues.

The C supervisor contract review is
[#169](https://github.com/gonz0w/nomvium/issues/169), following merged #167/#159/#157.
Its [authoritative packet](M1/C-SUPERVISOR-TDD.md) keeps launch, polling, guards,
history/cleanup and Go handoff in one upcoming implementation batch. Proposed
private history capacity is not native/runtime acceptance; broader gates stay #55/#22.

The consolidated supervisor completion owner is
[#167](https://github.com/gonz0w/nomvium/issues/167), following merged #165/#159.
Its [contract/evidence](../testing/supervisor-completion.md) covers fixed profiles,
held outputs, separate outer cleanup and shared tests. Native helper/bootstrap
qualification remains #55.

The consolidated bootstrap diagnostic inventory is
[#165](https://github.com/gonz0w/nomvium/issues/165), following merged #163/#161.
Its [authoritative contract/evidence](../testing/bootstrap-fixed-caller.md) keeps
preflight, sequencing, typed failure records and shared tests in one review batch;
installed native qualification and compiler admission remain #55.

The consolidated fixed bootstrap caller is
[#163](https://github.com/gonz0w/nomvium/issues/163), under its
[contract/evidence](../testing/bootstrap-fixed-caller.md). Native qualification
and compiler admission remain [#55](https://github.com/gonz0w/nomvium/issues/55).

The outgoing UDP reply lookup component is
[#103](https://github.com/gonz0w/nomvium/issues/103), under the
[scoped Test Design](M1/REPLY-LOOKUP-TDD.md). Complete placement/native controls
remain [#55](https://github.com/gonz0w/nomvium/issues/55).

The outgoing UDP send boundary component is
[#101](https://github.com/gonz0w/nomvium/issues/101), under the
[scoped Test Design](M1/SEND-BOUNDARY-TDD.md). Complete placement/native controls
remain [#55](https://github.com/gonz0w/nomvium/issues/55).

The outgoing UDP socket binding component is
[#99](https://github.com/gonz0w/nomvium/issues/99), under the
[scoped Test Design](M1/SOCKET-BINDING-TDD.md). Complete placement/native controls
remain [#55](https://github.com/gonz0w/nomvium/issues/55).

The pending response/delay timer component is
[#97](https://github.com/gonz0w/nomvium/issues/97), under the
[scoped Test Design](M1/RESPONSE-TIMER-TDD.md). Complete placement/native controls
remain [#55](https://github.com/gonz0w/nomvium/issues/55).

The pending UDP lifetime/attempt component is
[#95](https://github.com/gonz0w/nomvium/issues/95), under the
[scoped Test Design](M1/PENDING-LIFETIME-TDD.md). Complete placements/native controls
remain [#55](https://github.com/gonz0w/nomvium/issues/55).

Live task status, priority and dependencies are owned by the
[shared private Nomvium Project](https://github.com/users/gonz0w/projects/3).
Use the [canonical workflow](../engineering/github-workflow.md) for pickup,
manual triage, native relationships and PR references. This is a stable link
index, not a second status checklist or delivery schedule.

Today `gonz0w/nomvium` owns the project’s research, management, console, adapters
and acceptance. Related Nomvium repositories will share this Project if a
reviewed architecture decision introduces them; no repository split is assumed.
Arxwall owns its existing DHCP producer and ecosystem integration work.

## Capability and release phases

The [roadmap](ROADMAP.md) retains M0–M5 and Later. All milestones have no delivery
date. Each coordinating gate requires candidate-specific evidence and explicit
maintainer acceptance; component merges and task percentages cannot accept it.

| Phase | Capability | Repository milestone | Coordinating gate |
|---|---|---|---|
| M0 | Repository foundation and design baseline | [Milestone 1](https://github.com/gonz0w/nomvium/milestone/1) | [#21](https://github.com/gonz0w/nomvium/issues/21) |
| M1 | Native resolver and recovery qualification | [Milestone 2](https://github.com/gonz0w/nomvium/milestone/2) | [#22](https://github.com/gonz0w/nomvium/issues/22) |
| M2 | Private DNS management | [Milestone 3](https://github.com/gonz0w/nomvium/milestone/3) | [#23](https://github.com/gonz0w/nomvium/issues/23) |
| M3 | Filtering and resolution policy | [Milestone 4](https://github.com/gonz0w/nomvium/milestone/4) | [#24](https://github.com/gonz0w/nomvium/issues/24) |
| M4 | DHCP integration | [Milestone 5](https://github.com/gonz0w/nomvium/milestone/5) | [#25](https://github.com/gonz0w/nomvium/issues/25) |
| M5 | Stability and personal-use candidate | [Milestone 6](https://github.com/gonz0w/nomvium/milestone/6) | [#26](https://github.com/gonz0w/nomvium/issues/26) |
| Later | Public authoritative management | [Milestone 7](https://github.com/gonz0w/nomvium/milestone/7) | [#27](https://github.com/gonz0w/nomvium/issues/27) |

Specifications, contracts, ADRs, Test Designs and receipts remain authoritative
in Git. Start with the [product PRD](../product/PRD.md),
[architecture](../architecture/baseline.md), [M1 packet](M1/README.md),
[compatibility matrix](../compatibility/matrix.md),
[native lab evidence](../testing/native-lab.md),
[DHCP integration design](../integrations/dhcp.md) and
[personal-use stability gate](../testing/stability-gate.md).
Private LAN/VPN DNS comes first; public authoritative hosting stays deferred.

## Bounded outcome links

These links include historical component evidence and unfinished acceptance.
Read each issue’s live state, criteria and native blockers. Completed research
can retain failures and unknown causes; it is not a broader qualification pass.
Broad future planning is split into reviewed implementation slices at pickup.

### M0

- [#28: establish repository tooling and private signed review](https://github.com/gonz0w/nomvium/issues/28)
- [#29: establish Nomvium repository and module identity](https://github.com/gonz0w/nomvium/issues/29)
- [#30: adopt issue-driven roadmap and shared Project](https://github.com/gonz0w/nomvium/issues/30)

### M1

- [#31: establish isolated native functional and DNSSEC research fixtures](https://github.com/gonz0w/nomvium/issues/31)
- [#32: characterize resolver publication cache and controller failure](https://github.com/gonz0w/nomvium/issues/32)
- [#33: characterize NSD partial-request TCP publication recovery](https://github.com/gonz0w/nomvium/issues/33)
- [#34: characterize record collisions and replacement recovery](https://github.com/gonz0w/nomvium/issues/34)
- [#35: retain failed syscall I/O without false completion](https://github.com/gonz0w/nomvium/issues/35)
- [#36: review NSD retirement and admitted-query evidence limits](https://github.com/gonz0w/nomvium/issues/36)
- [#37: qualify owned NSD worker response progress](https://github.com/gonz0w/nomvium/issues/37)
- [#38: characterize processed-query publication and draining](https://github.com/gonz0w/nomvium/issues/38)
- [#39: review UDP timeout reply and worker error paths](https://github.com/gonz0w/nomvium/issues/39)
- [#40: qualify standalone confined native user tracing](https://github.com/gonz0w/nomvium/issues/40)
- [#41: pin Unbound source and native build lineage](https://github.com/gonz0w/nomvium/issues/41)
- [#42: qualify native authenticated Unbound source preparation](https://github.com/gonz0w/nomvium/issues/42)
- [#43: qualify private native uninstrumented Unbound compilation](https://github.com/gonz0w/nomvium/issues/43)
- [#44: independently compare stock and privately rebuilt serving](https://github.com/gonz0w/nomvium/issues/44)
- [#45: record bounded UDP probe research design](https://github.com/gonz0w/nomvium/issues/45)
- [#46: validate portable probe records and object lifetimes](https://github.com/gonz0w/nomvium/issues/46)
- [#47: validate scoped full-kdump trace envelopes](https://github.com/gonz0w/nomvium/issues/47)
- [#48: implement isolated portable UDP emitter core](https://github.com/gonz0w/nomvium/issues/48)
- [#49: reject inexact six-target diagnostic patches](https://github.com/gonz0w/nomvium/issues/49)
- [#50: implement bounded separate owned research-tree copying](https://github.com/gonz0w/nomvium/issues/50)
- [#51: qualify synthetic owned-copy tests on OpenBSD](https://github.com/gonz0w/nomvium/issues/51)
- [#52: characterize retained unsigned-child DNSSEC SERVFAIL](https://github.com/gonz0w/nomvium/issues/52)
- [#53: review and freeze native qualification profiles and budgets](https://github.com/gonz0w/nomvium/issues/53)
- [#54: integrate authenticated official source with private owned copying](https://github.com/gonz0w/nomvium/issues/54)
- [#55: place six bounded probes and compile matched native controls](https://github.com/gonz0w/nomvium/issues/55)
- [#109: specify native diagnostic resolver build and startup controls](https://github.com/gonz0w/nomvium/issues/109)
  supplies the [implementation Test Design](M1/NATIVE-BUILD-CONTROL-TDD.md) and
  full-tree audit; native execution remains #55, with collector/matrix #56/#57.
- [#111: qualify matched native diagnostic resolver compilation](https://github.com/gonz0w/nomvium/issues/111)
  supplies BUILD-01/BUILD-02; startup/summary controls and serving/capability gates
  remain separate. Read its candidate-specific evidence before inferring support.
- [#113: validate no-query startup summary and completed stderr write](https://github.com/gonz0w/nomvium/issues/113)
  supplies the [portable CONTROL-02 prerequisite](../testing/startup-summary-checker.md).
  Native capture, startup/shutdown and control acceptance remain #55.
- [#117: implement bounded owned startup trace collection](https://github.com/gonz0w/nomvium/issues/117)
  supplies the [collector adapter prerequisite](../testing/startup-trace-collector.md);
  native integration/two traced controls remain #55.
- [#115: qualify untraced no-query resolver startup controls](https://github.com/gonz0w/nomvium/issues/115)
  supplies the [eight-arm component](../testing/untraced-startup-controls.md);
  traced/native-failure and full capability acceptance remain separate.
- [#89: qualify native UDP emitter default hooks](https://github.com/gonz0w/nomvium/issues/89)
  supplies the standalone native core prerequisite for #55; resolver placement
  and matched resolver controls remain in #55.
- [#91: place serviced-query and worker probe foundations](https://github.com/gonz0w/nomvium/issues/91)
  supplies the first actual partial source patch; pending/timer/socket/reply/action
  placements and matched native controls remain in #55.
- [#93: place initial timer lifecycle and saved dispatch probes](https://github.com/gonz0w/nomvium/issues/93)
  extends #91 with initial timer/library/callback records; response/delay timers,
  pending/socket/reply/action placement and native controls remain in #55.
- [#105: place serviced UDP callback and action probes](https://github.com/gonz0w/nomvium/issues/105)
  extends #103 with saved callback frames, retry/fallback decisions and worker
  ancestry; full composition, native controls and collector/matrix remain in #55.
- [#107: compose portable UDP probe flows and lifetime checks](https://github.com/gonz0w/nomvium/issues/107)
  joins #105 to decoder/ledger checks for four modeled flows; native matched build
  controls, collection and the capability matrix retain separate gates.
- [#56: authenticate collector traces summaries and packet correlation](https://github.com/gonz0w/nomvium/issues/56)
- [#57: complete the native matched UDP probe capability matrix](https://github.com/gonz0w/nomvium/issues/57)
- [#58: complete native protocol validation namespace and upstream acceptance](https://github.com/gonz0w/nomvium/issues/58)
- [#59: qualify serving continuity and uncertain native publication](https://github.com/gonz0w/nomvium/issues/59)
- [#60: qualify native control reboot and resource-pressure recovery](https://github.com/gonz0w/nomvium/issues/60)
- [#61: complete reviewed native reference load and 24-hour soak](https://github.com/gonz0w/nomvium/issues/61)
- [#62: adopt qualified resolver authority and apply boundaries](https://github.com/gonz0w/nomvium/issues/62)

### M2

- [#63: review private-management PRD EDD and Test Design](https://github.com/gonz0w/nomvium/issues/63)
- [#64: provide typed private forward/reverse records and ownership](https://github.com/gonz0w/nomvium/issues/64)
- [#65: provide durable publication intent drift and recovery](https://github.com/gonz0w/nomvium/issues/65)
- [#66: provide authenticated shared CLI and management contracts](https://github.com/gonz0w/nomvium/issues/66)
- [#67: deliver the private-management BSD Classic shell](https://github.com/gonz0w/nomvium/issues/67)
- [#68: review bounded observation and dashboard planning](https://github.com/gonz0w/nomvium/issues/68)
- [#69: complete management browser accessibility and independence acceptance](https://github.com/gonz0w/nomvium/issues/69)

### M3

- [#70: review filtering and resolution-policy design](https://github.com/gonz0w/nomvium/issues/70)
- [#71: ingest and publish bounded provenance-bearing policy feeds](https://github.com/gonz0w/nomvium/issues/71)
- [#72: provide explainable scoped filtering exceptions and pauses](https://github.com/gonz0w/nomvium/issues/72)
- [#73: qualify native filtering and resolution-policy failure behavior](https://github.com/gonz0w/nomvium/issues/73)

### M4

- [#74: review producer consumer namespace and lease lifecycle contracts](https://github.com/gonz0w/nomvium/issues/74)
- [#75: consume the qualified EdgeWall DHCP contract](https://github.com/gonz0w/nomvium/issues/75)
- [#76: reconcile source-owned forward reverse records through expiry and reuse](https://github.com/gonz0w/nomvium/issues/76)
- [#77: qualify a bounded OpenBSD dhcpd export adapter](https://github.com/gonz0w/nomvium/issues/77)
- [#78: review one additional DHCP provider capability at a time](https://github.com/gonz0w/nomvium/issues/78)
- [#79: complete independent DHCP lifecycle and publication acceptance](https://github.com/gonz0w/nomvium/issues/79)

### M5

- [#80: freeze the combined private release qualification candidate](https://github.com/gonz0w/nomvium/issues/80)
- [#81: qualify protected export restore and upgrade rollback](https://github.com/gonz0w/nomvium/issues/81)
- [#82: qualify combined native abuse pressure and failure isolation](https://github.com/gonz0w/nomvium/issues/82)
- [#83: complete the candidate combined seven-day stability soak](https://github.com/gonz0w/nomvium/issues/83)
- [#84: complete manual usability and explicit private candidate acceptance](https://github.com/gonz0w/nomvium/issues/84)

### Later

The coordinating gate above defers detailed work until a separate request and reviewed public-hosting design.

## Cross-repository coordination

Nomvium’s EdgeWall consumer outcome is a native sub-issue of the M4 gate and is
natively blocked by existing
[Arxwall DHCPv4 producer #49](https://github.com/gonz0w/arxwall-core/issues/49) and
[ecosystem integration #70](https://github.com/gonz0w/arxwall-core/issues/70), plus
the Nomvium contract review. Their Arxwall acceptance parents are retained. This
does not import firewall requirements or duplicate producer work.

The initial migration records bounded component provenance in issue bodies.
Original failed native runs, separately corrected analyses and skipped/unmeasured
capabilities remain in Git evidence. Open PR candidates require merge and scoped
review before component closure. Native DNSSEC/continuity, browser, DHCP,
performance/soak and release gates remain independent of fixture completion.

## Native traced startup component

[#119](https://github.com/gonz0w/nomvium/issues/119) owns the two traced off/on
no-query startup controls and their [Git contract/receipts](../testing/traced-startup-controls.md).
Fixed native failures and the subsequent normal repeat are recorded separately in
[#127](https://github.com/gonz0w/nomvium/issues/127). Parent
[#55](https://github.com/gonz0w/nomvium/issues/55) retains complete post-start resource
limits. Packet/capability and broad
qualification remain [#56/#57/#22](https://github.com/gonz0w/nomvium/issues/22).

## Native startup failure design

[#121](https://github.com/gonz0w/nomvium/issues/121) owns the merged scoped
[interruption/guard Test Design](M1/NATIVE-CONTROL-FAILURE-TDD.md): fixed failure
triggers, original failed evidence, independent cleanup admission and a fresh
normal-control repeat. Parent [#55](https://github.com/gonz0w/nomvium/issues/55)
tracks the separate #127 execution and complete post-start resource profile. Read the
live issue for review state and native blockers; design completion adds no native pass.

## Portable startup failure collector prerequisite

[#123](https://github.com/gonz0w/nomvium/issues/123) owns fixed post-attachment
owned interruption/raw rejection, actual wait signal status and failed
raw/stderr/full decoder retention. Its [contract and portable receipt](../testing/native-failure-collector.md)
use real disposable host children with synthetic OpenBSD metadata/helpers.
Native caller/export/failure-admission analysis is scoped in
[#125](https://github.com/gonz0w/nomvium/issues/125); the three fresh runs and separate
admission have [#127](https://github.com/gonz0w/nomvium/issues/127) receipts under #55;
complete resource limits, packet/capability and broader stability gates stay open.


## Native startup failure caller and independent admission

[#125](https://github.com/gonz0w/nomvium/issues/125) owns fixed native failure
choices, original nonzero outcomes, full bounded exports and separate strict
failed-run admission. Its [contract and portable receipt](../testing/native-failure-integration.md)
add no native execution result. Parent [#55](https://github.com/gonz0w/nomvium/issues/55)
tracks the separate #127 fresh failure/normal sequence and the complete
resource-limit slice; broader gates and historical failures remain open.


## Fresh fixed startup failure qualification

[#127](https://github.com/gonz0w/nomvium/issues/127) owns two fresh native failure
runs and a subsequent third fresh normal ten-arm repeat under the reviewed packet.
Its [frozen sequence and candidate receipts](../testing/native-failure-qualification.md)
preserve failed originals and separate admission. Parent #55 retains complete
post-start resource limits and broader control acceptance; #22/#56/#57 remain open.

## Complete post-start resource-profile design

[#129](https://github.com/gonz0w/nomvium/issues/129) owns the
[scoped observer/control Test Design](M1/NATIVE-RESOURCE-PROFILE-TDD.md) under #55.
It reviews complete soft/hard in-process observations, exact reduced-worker
placement, matched private observer variants, owned stop/attach/resume, independent
rejections and fresh native qualification. Design completion adds no implementation,
resource measurement or CONTROL-03/M1 pass. Read the live issue for review state
and subsequent bounded implementation/capability/qualification outcomes.

## Owned stopped-child lifecycle prerequisite

[#131](https://github.com/gonz0w/nomvium/issues/131) owns the internal single-wait-owner
[contract and portable evidence](../testing/owned-stop-supervisor.md), following
reviewed #129 resource-profile design. Real host children exercise stop/resume,
authorization and pre-reap cleanup; no native CLI, resource snapshot or resolver
measurement is supplied. Native synthetic capability, fixed caller/collector and
observer qualification remain later bounded #55 outcomes. Read the live issue for
review state; complete CONTROL-03/#22 and stability gates remain open.

## Native stopped-child capability design

[#133](https://github.com/gonz0w/nomvium/issues/133) owns the
[synthetic stop/attach/read Test Design](M1/NATIVE-STOP-CAPABILITY-TDD.md) after
merged portable #131. It reviews installed input/wait identity, a reduced one-thread
C child, authenticated post-resume reads/writes and separate failure/cleanup
evidence. Native implementation and fresh execution are later bounded #55 slices;
this packet establishes no native or resource-profile acceptance. Read the live
issue for review state and subsequent dependencies.

## Synthetic stopped-child record prerequisite

[#135](https://github.com/gonz0w/nomvium/issues/135) owns the internal
[record contract and portable evidence](../testing/native-stop-records.md) after
reviewed #133. Exact bounded records retain identities, read failures and lossless
values/sentinel aliases. Parser success supplies no native authentication. C probe,
constructor/input/FD/process guards, trace envelope and fresh native qualification
remain later bounded #55 outcomes; read the live issue for status and dependencies.

## Synthetic stopped-child C producer prerequisite

[#137](https://github.com/gonz0w/nomvium/issues/137) owns the
[fixed C source/shared engine and portable evidence](../testing/native-stop-producer.md)
after merged #135. Host children exercise actual stop/write/terminal sequencing with
synthetic confinement/ABI/read callbacks. Native compilation/execution, constructor/
input/process/thread/FD guards and full trace/qualification remain later #55 slices.
Read the live issue for status/dependencies; broad acceptance stays open.

## Native stopped-child constructor and guard design

[#139](https://github.com/gonz0w/nomvium/issues/139) owns the
[source audit and implementation packet](M1/NATIVE-STOP-CONSTRUCTOR-TDD.md) after
merged #137. It resolves the unsafe empty-group display assumption and reviews
independent kernel metadata, helper wait ownership, installed inputs/ABI, namespace/
process/FD guards and enclosing bounds. Implementation and native qualification
remain subsequent bounded #55 outcomes; the live issue supplies review/dependencies.

## Native stopped-child metadata record prerequisite

[#141](https://github.com/gonz0w/nomvium/issues/141) owns the
[bounded metadata reader and separate profile-value checks](../testing/native-stop-metadata.md)
after merged #139. It preserves groups, all six IDs and independent flag families
with synthetic portable evidence only. Native metadata/ABI/helper ownership and
constructor qualification remain later #55 slices; consult the live issue for status.

## Fixed native stopped-child metadata producer prerequisite

[#143](https://github.com/gonz0w/nomvium/issues/143) owns the
[native read source/shared C record engine](../testing/native-metadata-producer.md)
after merged #141. Owned host fixtures supply synthetic metadata and portable
read/format/write checks only. Native compilation/read/ABI/helper ownership and
constructor qualification remain later #55 outcomes; the live issue owns status.

## Command-child ownership receipt prerequisite

[#145](https://github.com/gonz0w/nomvium/issues/145) owns the
[bounded private reader and completed-command value checks](../testing/command-ownership-records.md)
after merged #143. Synthetic portable observations preserve failed/pending/foreign
waits, full signed exits and independent cleanup probes. Actual native ownership,
ABI/producer/bootstrap/constructor qualification remain later #55 outcomes;
consult the live issue for review state and dependencies.

## Inert metadata ABI producer prerequisite

[#147](https://github.com/gonz0w/nomvium/issues/147) owns the
[fixed source/shared C formatter/Go reader](../testing/metadata-abi-producer.md)
after merged #145. Portable geometry/selectors/typedef facts are explicitly
synthetic. Actual native source is uncompiled/unexecuted; installed/full ABI,
independent helper owners/bootstrap and constructor qualification remain later
#55 outcomes. Consult the live issue for status and dependencies.

## Inert wait and signal ABI producer prerequisite

[#149](https://github.com/gonz0w/nomvium/issues/149) owns the
[fixed native source/shared C formatter/Go reader](../testing/wait-abi-producer.md)
under #55, following merged metadata ABI #147 and command receipt #145.
Compiled typedef/siginfo/constants/local macro samples are separate from resource
ABI/sentinels, installed kernel/actual Go agreement, helper ownership/bootstrap,
constructor and complete native qualification. Portable facts are synthetic.

## Inert resource ABI producer prerequisite

[#151](https://github.com/gonz0w/nomvium/issues/151) owns the
[fixed native source/shared C formatter/Go reader](../testing/resource-abi-producer.md)
under #55 after merged wait/signal ABI #149 and metadata ABI #147. Full unsigned64
sentinel values, including aliases, and compiled resource layout remain separate
from native input/kernel/read agreement, state/profile meanings, helper ownership/
bootstrap, constructor and full native acceptance. Portable facts are synthetic.

## Native stopped-profile meaning review

[#153](https://github.com/gonz0w/nomvium/issues/153) owns the bounded
[source/design packet](../research/native-stopped-profile-meanings.md), under #55
after merged #151/#147. Reference state/thread/process/extra/pledge/trace findings
constrain future admission; installed profile masks, exact presentation, inert
exporter, owners/bootstrap and native qualification remain separate. Live status
and dependencies remain in GitHub.

## Command terminal cleanup step prerequisite

[#155](https://github.com/gonz0w/nomvium/issues/155) owns the bounded
[shared-C sequencing component](../testing/command-terminal-engine.md), under #55
following merged #145/#149. Synthetic callback facts and actual host harness cleanup
remain distinct; native adapters, reservation/guards/deadlines, complete helper and
bootstrap/constructor qualification stay separate. Live tracking remains in GitHub.

## Fixed command terminal adapter prerequisite

[#157](https://github.com/gonz0w/nomvium/issues/157) owns the bounded
[native source/shared mapping component](../testing/command-terminal-adapters.md),
under #55 following merged #155/#149. Synthetic raw vectors and actual host fixture
cleanup are distinct from uncompiled/unexecuted native source. Installed ABI/ownership/
guards/deadlines, full helpers/bootstrap and native acceptance remain separate.

[#159](https://github.com/gonz0w/nomvium/issues/159) owns the bounded
[compiler bootstrap ownership design](M1/NATIVE-COMPILER-BOOTSTRAP-TDD.md) under
#55 following merged #157/#139. Source review and the proposed quarantined
preparation/replay plan do not implement or qualify an owner. Native execution,
full-status compiler replay/artifact admission and broader gates remain separate.

[#161](https://github.com/gonz0w/nomvium/issues/161) owns the bounded
[bootstrap event ownership prerequisite](../testing/bootstrap-event-owner.md) under
#55 following merged #159/#131. Typed evidence, unwired native queue source and
portable/model/Darwin self-child checks supply no installed OpenBSD owner/Exec/
compiler qualification or artifact/constructor admission. Broader gates stay open.
