# Dependency policy

Prefer OpenBSD base, Go standard library, a focused library, then an independently
managed native service with a clear boundary. Each dependency needs purpose,
owner, selected version/build, license and notices, OpenBSD evidence, transitive
cost, security maintenance, update plan and removal path. Significant changes
require an accepted ADR. Avoid frameworks introduced for anticipated future work.

Go/Python, ShellCheck, Gitleaks and PyYAML are development tooling. Pins derive from
the inspected EdgeWall foundation, with upstream artifact URLs and SHA-256 hashes.
No runtime Python/Node, database, broker, CDN or container infrastructure is
required by this foundation. HTMX must be locally served with reviewed version,
asset digest and license before UI implementation. Go has no external modules.

uPlot is selected for future dashboard time series in the
[dashboard roadmap](../ui/dashboard-roadmap.md); no assets or runtime dependency
are introduced by that plan. Implementation needs a reviewed exact JS/CSS build,
digests/provenance, owner, transitive cost, update/removal plan and applicable
accepted dependency ADR. Retain its MIT copyright/permission notices with locally
served pinned assets. Use a small project-owned adapter and HTML/CSS or bounded
server-generated SVG outside its scope; no second chart engine, frontend framework,
SPA, UI kit, animation library or runtime Node/CDN requirement. Shared BSD Classic
visual conventions do not require a shared code package.

Unbound is the resolver candidate; NSD/BIND/Knot authoritative alternatives remain
under review. Base daemons are supplied by the selected OS: native evidence records
patch level, binary digest, build options and available modules. Documentation
for a newer upstream version does not establish support in an OpenBSD build.
Feed licenses, format capabilities, source authentication and redistribution
need independent review; a feed is untrusted policy input, not privileged config.

The [partial UDP service research patch](../testing/service-probe-placement.md)
targets the pinned OpenBSD 7.9/official patch 023 Unbound sources. Original upstream
BSD notices remain in each source file; new research code uses BSD-3-Clause. Only
the small reviewable diff and identity manifest are retained, with no vendored
source tree, additional native build file or new runtime dependency. Cam owns this
isolated diagnostic; source updates require new pre/post review and affected
qualification. Removing the research diff restores the unchanged private-build
control. No patch to an installed base daemon or product patch policy is adopted.

The [cumulative initial timer research patch](../testing/initial-timer-placement.md)
also retains a bounded public timer/callback source excerpt as a portable test input,
with the original NLnet Labs BSD notice. It is independently bound to the pinned
postimages by the generator check and is never supplied to a native build. The
original service-only artifact and standalone core receipts remain unchanged.

The [pending-lifetime cumulative research patch](../testing/pending-lifetime-placement.md)
adds a bounded public pending constructor/destructor excerpt under the retained
NLnet Labs BSD notice, with trailing whitespace normalization for portable tests.
It is independently bound to original preimages and cumulative postimages, never
used as a native build input. Earlier partial artifacts/core remain unchanged.

The [response/delay timer cumulative research patch](../testing/response-timer-placement.md)
extends the bounded portable excerpt with response and delay callbacks. Both
original NLnet Labs BSD notices remain, with only trailing whitespace normalized.
Its generator independently binds the excerpt to cumulative postimages. It is
never a native build input and adds no runtime dependency; earlier artifacts and
receipts remain unchanged.

The [socket binding cumulative research patch](../testing/socket-binding-placement.md)
retains bounded public port structures and selection/last-use/full shutdown bodies,
with the original NLnet Labs BSD notice and trailing-whitespace normalization only.
The generator binds these portable excerpts to independent cumulative postimages;
they never become native build inputs. No new dependency; earlier artifacts/core
and candidate receipts remain unchanged.

The [send boundary cumulative research patch](../testing/send-boundary-placement.md)
extends the same private, unapplied resolver diagnostic artifact. Independent pins,
source excerpts and portable hooks add no runtime dependency or upstream software
patch adoption. Removal restores unchanged private-build source control; native
build/packet/full graph acceptance and historical failures remain open.

The [reply lookup cumulative research patch](../testing/reply-lookup-placement.md)
extends the same private, unapplied diagnostic artifact with copied receive metadata.
It adds no runtime dependency or upstream patch adoption. Independent identities,
BSD source excerpts and portable fixtures remain review evidence; removal restores
unchanged private-build source control. Native matched controls remain open.

The [service callback/action cumulative research patch](../testing/service-callback-placement.md)
adds saved diagnostic frames and decision records to the same unapplied private
artifact. Public callback/status excerpts retain NLnet Labs BSD notices, bound to
reviewed postimages and used only in portable tests. No runtime dependency or
product patch policy is adopted. Native matched controls and previous failed
evidence retain their independent gates and candidates.

The [portable composition harness](../testing/probe-composition.md) adds bounded
BSD source excerpts and development-only C/Go/Python checks around the unchanged
research artifact. It introduces no runtime dependency or product patch adoption.
Its generator binds excerpts to the existing patch/postimages; removal leaves the
private-build control and earlier candidate receipts intact.
