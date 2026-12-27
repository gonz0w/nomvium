# Nomvium

[Agent Temper project policy and routing](PROJECT.md) index the pinned method
and existing contribution, verification and authority rules.

[Advisory suite standards](docs/standards/README.md) pin shared development guidance;
existing project review and acceptance gates retain authority.

Private DNS management, resolving, ad blocking, and DNS security on OpenBSD.
Go supplies management and operator tools; server-rendered HTML5, project-owned
CSS, and HTMX supply the console. Independent native DNS daemons serve queries.

The product is a preconfigured DNS/filtering appliance for VMs and qualified
small devices, including Raspberry Pi candidates: useful list-scale ad/malware
blocking, local authoritative DNS, caching and DNS diagnostics. A publisher
component alone does not meet that goal. Initial amd64 work does not restrict
the product to amd64; board-specific OpenBSD support and appliance qualification
remain distinct.

Project identity: **nomvium**. One private repository:
[gonz0w/nomvium](https://github.com/gonz0w/nomvium). Go module:
`github.com/gonz0w/nomvium`. No public release is configured. License: BSD-3-Clause.

The maintainer confirmed private LAN/VPN scope on 2026-10-08. Public authoritative
hosting is deferred. Private authoritative forward/reverse zones remain in scope.
Personal deployment requires demonstrated native stability and explicit acceptance;
starting development does not authorize live network cutover.

Live work follows the [release execution order](https://github.com/users/gonz0w/projects/3/views/6) in the
[shared private Project](https://github.com/users/gonz0w/projects/3),
[stable issue/milestone index](docs/milestones/github-roadmap-index.md) and
[canonical GitHub workflow](docs/engineering/github-workflow.md). Specifications
and candidate evidence remain authoritative in Git.

The scoped [private record model](docs/milestones/M2/README.md) adds bounded
A/AAAA/PTR draft validation and provenance-preserving structural constraints.
Its [manual-change preview](docs/milestones/M2/manual-preview-PRD.md) retains full
before/after changes, unchanged external context and both supplied-draft revisions.
The [manual-admission policy](docs/milestones/M2/manual-admission-PRD.md) compares
a separately authenticated principal, assigned zones and exact revisions against
a fixed trusted snapshot, including permission on both sides of record moves.
It returns review data only; live identity/current-authority and apply remain separate.
The [administrator core](docs/milestones/M2/admin-core-contract.md) implements
model-A fixed-verifier authentication and bounded process-local browser/CLI-class
sessions. The [protected bootstrap](docs/milestones/M2/admin-bootstrap-contract.md)
adds fixed-path verifier loading and a one-attempt shared Manager source API.
The [A-HTTP protocol](docs/milestones/M2/admin-http-contract.md) adds in-memory
browser/CLI-class login, prelogin, status and logout handlers sharing that Manager.
The [operator review source](docs/testing/operator-review.md) now supplies explicit
manual-only initial enrollment, protected startup/application composition, a local
offline CLI and browser/CLI record routes. Actual provisioning, listener/server
identity and native publication remain unavailable.
The [intended-state owner semantics](docs/milestones/M2/owner-state-semantics.md)
are adopted: one serialized durable owner, review-only integration first and
pending native failure blocking normal changes until recovery. The concrete
[checkpoint/cold-recovery direction](docs/milestones/M2/owner-backend-proposal.md)
is adopted for scoped source work. Its [pure checkpoint codec and staged startup](docs/testing/owner-checkpoint.md)
preserve unbound intent data. The [connected private owner review source](docs/testing/owner-review.md)
adds fixed-file policy/checkpoint binding, exclusive lifetime, atomic startup
generation commitment and same-Manager current-intent/candidate review. The
source constructors and offline CLI bind an explicit root-held initial catalog;
qualified published provenance can subsequently bind the current catalog. Native storage/activation, network endpoint
identity and publication remain unqualified; no positive native bridge exists.
The [first apply/query recommendation](docs/milestones/M2/publisher-apply-query-proposal.md)
records one-shot privileged publication against the existing NSD/Unbound candidate
path, approved for source implementation in [P-SOURCE/1](docs/milestones/M2/publisher-source-contract.md).
The [connected publisher transaction source](docs/testing/publisher-source.md)
now connects authenticated durable intent, root replay reservation, zone rendering,
raw query checks and completion sealing. The fixed adapter source adds zone-file
installation, inherited management launch and owned command/query sequencing.
The [appliance-local NSD completion source](research/nsd-completion/README.md)
adds exact captured-buffer parsing, generation-bound retirement/readiness and a
connected bounded publisher begin/status path. Installed P/M entrypoints refuse
before effects; positive profile/resource/channel and native NSD completion
qualification remain unavailable. Serving, publication and native namespace
authority remain unavailable.
The [private installed child composition](docs/milestones/M2/publisher-management-composition.md)
connects singleton Bootstrap and raw inherited fd3 to the existing Busy-bound
authenticated stream. It does not enable either installed entrypoint.
The [typed publisher completion](docs/milestones/M2/publisher-outcome-source.md)
distinguishes sealed Applied from verified NoApply and binds final output to the
exact durable frame after cleanup. It does not prove P exit or enable publishing.

The [Bootweave appliance requirements](docs/milestones/M2/bootweave-appliance-requirements.md) now target prospective OpenBSD 8.0, minimal setup and required logging/monitoring. Installer integration, complete product features and native qualification remain separate work; 7.9 evidence is retained at its original scope.

The [OpenBSD VM startup path](docs/milestones/M3/stock-startup.md) checks a local seed, guards resolver loading and reopens the acknowledged filter policy on restart. Installed activation remains held.

The adopted [feed-scale filtering source](docs/milestones/M3/README.md) connects
strict hosts/domain ingestion, provenance-bearing bounded sorted runs and P's
independent private-name/manual-exception enforcement to deterministic RPZ
generation. Its separate resolver owner commits update generations before F
launch and Pending intent before native effects, preserving last-good state on
known pre-effect rejection. HTTPS fetch source is isolated from P's linkage.
Portable tests exercise the actual compiler at 500k synthetic names and intercept
network/native boundaries. The installed filter publisher refuses; production F
launch/FD limits, actual resolver installation/cache settlement, scheduled service
and native full-feed resource/continuity qualification remain incomplete.

## Run a filtered DNS resolver

[Start a foreground Unbound resolver](tools/filter-preview/README.md#serve-dns)
on `127.0.0.1:15553`. Try the isolated example zone first or select public
recursion with [automatically refreshed blocklists](tools/filter-preview/README.md#automatic-blocklist-updates).
The command leaves system DNS unchanged.

## Try the filter preview

With the pinned Go toolchain, start an offline session from the checkout.

```sh
sh tools/go.sh run ./tools/filter-preview
```

Enter `pixel.example` to see which lists block it. Try `except pixel.example`,
then `check pixel.example ads.example` to see whether the supplied alias path
still has a block. Enter `remove pixel.example` to undo the exception.
[Load local lists and try other commands](tools/filter-preview/README.md).
No DNS requests, service changes or saved edits occur.

## Current status

The [M1 native qualification work](docs/milestones/M1/README.md) determines
which DNS operations can be supported on OpenBSD. Scoped management and
filtering source exists. The installed paths still refuse activation. Native
serving, recovery, performance and personal-use acceptance remain open.

Read the [product requirements](docs/product/PRD.md),
[architecture](docs/architecture/baseline.md),
[roadmap](docs/milestones/ROADMAP.md), and
[first milestone packet](docs/milestones/M1/README.md).
The [stability gate](docs/testing/stability-gate.md) governs personal-use readiness.

## Development

```sh
make tools go-toolchain hooks
make verify
```

Python 3.14.7 and Go 1.27.5 are checksum-pinned development tools. The
[security repair](docs/engineering/go-1.27.5-security-review.md) records official
provenance and keeps native qualification separate. Bootstrap
installs checksum-pinned development tools into ignored `.tools/`. Development-only
fixtures cover toolchain smoke checks, synthetic signed zones,
bounded native queries, confined user tracing, authenticated source preparation,
private uninstrumented builds, synthetic native filesystem-copy cases and scoped
matched diagnostic compilation admission (startup/serving remain separate),
portable UDP probe/patch/copy checks, a [no-query summary/write checker](docs/testing/startup-summary-checker.md),
a scoped [untraced startup driver](docs/testing/untraced-startup-controls.md),
a [startup trace collector prerequisite](docs/testing/startup-trace-collector.md)
with portable evidence, a [command-child ownership receipt reader](docs/testing/command-ownership-records.md)
with synthetic portable checks, a [command terminal cleanup step](docs/testing/command-terminal-engine.md)
with synthetic guarded sequencing and separately owned host fixtures, [fixed terminal adapters](docs/testing/command-terminal-adapters.md)
with unwired native source and synthetic mapping checks, a
[compiler bootstrap ownership design](docs/milestones/M1/NATIVE-COMPILER-BOOTSTRAP-TDD.md)
with a proposed quarantined preparation/replay sequence, the reviewed
[C supervisor lifecycle/evidence contract](docs/milestones/M1/C-SUPERVISOR-TDD.md)
and an unwired [C-supervisor capability](docs/testing/c-supervisor-capability.md)
with shared C model/Go handoff/parser evidence and native-only source, plus the
internal [bootstrap admission coordinator](docs/testing/bootstrap-artifact-admission.md)
with ordered quarantine/replay policy and synthetic stages over held host files,
a [complete native bootstrap integration review](docs/milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
with public release-source audit and corrected portable job/process counters, an
[incomplete connected native bootstrap batch](docs/testing/native-bootstrap-runtime.md)
with C/Go caller/clock/history/registry regressions awaiting real installed/native
wiring and qualification, and an unwired
[fixed bootstrap qualification caller](docs/testing/bootstrap-fixed-caller.md)
with sealed self-child source, guarded routes/reservation and portable/host evidence, an unwired
[bootstrap event ownership prerequisite](docs/testing/bootstrap-event-owner.md)
with portable ordering/guard tests and actual Darwin self-child evidence, an unwired
[supervisor completion owner](docs/testing/supervisor-completion.md) with fixed
ordinary/compile profiles, held output checks and separate outer/inner evidence,
an [inert metadata ABI prerequisite](docs/testing/metadata-abi-producer.md)
with unwired native source and synthetic portable checks, an [inert wait/signal ABI prerequisite](docs/testing/wait-abi-producer.md)
with synthetic portable checks and separate native qualification, an [inert resource ABI prerequisite](docs/testing/resource-abi-producer.md)
with lossless sentinel/geometry checks and separate native qualification, a
[stopped-profile meaning review](docs/research/native-stopped-profile-meanings.md)
that scopes flag/presentation semantics before installed/native admission, a scoped [native traced startup integration](docs/testing/traced-startup-controls.md),
[portable failure collector prerequisites](docs/testing/native-failure-collector.md),
a [fixed native failure caller and separate admission](docs/testing/native-failure-integration.md)
with portable evidence,
and a separately scoped native default-hook
emitter driver. The driver exercises synthetic core lifetimes, not Unbound probe
placement or native resolver acceptance.
They do not install an operator service or adopt production daemon patches.

The [native lab guide](docs/testing/native-lab.md) retains exact candidate receipts,
original failed runs and separate corrected analyses. The
[compatibility matrix](docs/compatibility/matrix.md) records observed capabilities
and limitations. Live component work, native qualification blockers and review
candidates are tracked in the [roadmap index](docs/milestones/github-roadmap-index.md)
and Project; do not infer continuity or production readiness from completed fixtures.

An OpenBSD cross-build establishes
build wiring, not working DNS or native support. See the
[development guide](docs/engineering/development.md) and
[foundation status](docs/milestones/M0/status.md).
The development-only [native lab](docs/testing/native-lab.md) starts M1 functional
experiments in a disposable OpenBSD guest; it cannot establish personal-use readiness.

## Design entry points

- [Security and trust boundaries](docs/security/threat-model.md)
- [DNS backend research](docs/research/dns-services.md)
- [EdgeWall and other DHCP sources](docs/integrations/dhcp.md)
- [BSD Classic UI baseline](docs/ui/baseline.md)
- [Draft dashboard roadmap and acceptance planning](docs/ui/dashboard-roadmap.md)
- [Compatibility and evidence](docs/compatibility/matrix.md)
- [Accepted scope decision](docs/adr/0001-private-scope-and-stability.md)
- [Contribution and review](CONTRIBUTING.md)
