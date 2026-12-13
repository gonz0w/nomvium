# Nomvium dashboard roadmap

Status: Draft planning for [#68](https://github.com/gonz0w/nomvium/issues/68).
Owner: Cam. Original draft 2026-10-10, reconciled 2026-12-13.
uPlot is selected by the maintainer's dashboard-roadmap request. This records
that choice without approving assets, collection, product implementation or
deployment. Scoped PRD/EDD/Test Design acceptance and applicable ADRs precede
each build slice under the [document lifecycle](../process/document-lifecycle.md).

## Ownership, scope and evidence baseline

This file is the canonical dashboard plan in Nomvium's established `docs/ui/`
location. The [README design entry points](../../README.md#design-entry-points)
are the documentation index; the [development roadmap](../milestones/ROADMAP.md)
owns milestone sequencing. Nomvium currently has one repository, not separate
Core/Console/Conformance repositories. Preserve the architectural responsibilities:
management owns authorized facts and state, the console consumes management
contracts, and independent tests establish conformance. No sibling repository or
shared code package becomes the owner of Nomvium's data or qualification.

The shared BSD Classic language across Horvium NAS, Nomvium DNS, Arxwall and
Aervium is a visual convention. The locally [recorded sibling standards](../research/sibling-standards.md)
are the adopted reference, not evidence of current sibling APIs or support.
DNS navigation follows LAN/VPN resolution, private forward/reverse authority,
filtering and DHCP names. Public authoritative hosting remains deferred.

The following inspected documents constrain this plan:

- [Agent instructions](../../AGENTS.md), [contributing](../../CONTRIBUTING.md),
  [product PRD](../product/PRD.md) and [architecture](../architecture/baseline.md).
- [UI baseline](baseline.md), [dependency policy](../engineering/dependency-policy.md)
  and [security boundaries](../security/threat-model.md).
- [M1 scope](../milestones/M1/README.md), [PRD](../milestones/M1/PRD.md),
  [EDD](../milestones/M1/EDD.md) and [Test Design](../milestones/M1/TDD.md).
- [DHCP proposal](../integrations/dhcp.md), [compatibility evidence](../compatibility/matrix.md)
  and [personal-use stability gate](../testing/stability-gate.md).

OpenBSD is the runtime target. M1 is an isolated native research spike whose full
qualification remains pending. Its continuity failures and unresolved causes
remain evidence even when a later short repeat passes. M1 explicitly excludes
a product dashboard. The scoped [M2 management](../milestones/M2/README.md)
and [M3 filtering](../milestones/M3/README.md) decisions cover parts of the
source. Neither qualifies a dashboard observation contract. This roadmap adds no native support,
performance, recovery or personal-use acceptance claim.

## What data is actually available

Here, public means a documented, authorized consumer-facing management contract;
it does not mean an Internet-accessible or unauthenticated interface. Qualified
means accepted semantics with independent contract and relevant native evidence.

| Evidence or data | Available through qualified public management contracts today | Future dependency and limitation |
|---|---|---|
| Scope, qualification status and retained findings | None; available as repository documents only | Keep readiness in documentation today. A product status view needs M2 contracts; do not manufacture a live health tile from a document. |
| Native query outcomes, durations, statistics, PID/FD/RSS samples, traces and publication observations | None; bounded M1 fixture artifacts are private component/research evidence | Adopt a specific observation source, permissions, units, reset behavior and sampling contract before exposing aggregates. Lab samples are not an appliance time series or service-level measurement. |
| Desired, published, acknowledged and currently observed state; drift | None; architecture describes intent and M1 explores selected native behavior | M1 backend/apply adoption followed by M2 state, authorization and freshness contracts. Command acknowledgement does not establish current serving state. |
| Zones, record ownership, provenance, validation and import/export | None | M2 typed record/namespace contracts and independent validation. No assumed record types, split views or atomic multi-zone publication. |
| Query/RCODE/validation totals, cache outcomes, latency and history | None | Scoped aggregate observation and bounded history design; identify measurement vantage and denominator. No collector, retention store or histogram exists as a product feature. |
| Filtering matches, exceptions, pauses and feed generations | None | M3 policy/explanation and feed contracts with native cache/signed-name evidence. NXDOMAIN or SERVFAIL alone cannot identify a block or DNSSEC failure. |
| Source freshness, leases, expiry, collision and forward/reverse reconciliation | None | M4 producer/consumer agreement and provider conformance. The EdgeWall proposal is not an API; TTL is not authoritative expiry. |
| Client/network/upstream attribution and optional query history | None | Qualified identity path, permitted dimensions and privacy/retention decisions. NAT, shared resolvers, overlapping addresses and IP reuse prevent inferred identity. Detailed history remains optional. |
| Apply/audit/source events and resource pressure | None | M2 event authority and later observation capabilities; M3/M4 add their own events. Audit and optional query history have independent retention. Resource gauges require qualified sources, not shell access from a page. |

There is therefore no current-data product chart to implement. The useful output
today is this plan plus the existing compatibility/readiness documents. The first
recommended future dashboard is a bounded current-state attention view after M2
contracts are approved and qualified. It needs no time-series history. Add the
first uPlot panel only when a separately accepted aggregate/history contract can
answer a real resolution question. Static mock values and M1 artifacts must never
appear as live product observations.

## Operator dashboard set

All rows below are proposed views, not available features. Use existing proposed
navigation from the UI baseline; do not create a parallel analytics application.
The evidence table above is the availability authority for every view.

| View and question | Supporting evidence and main visualization | Useful detail and deliberate action | Earliest dependency |
|---|---|---|---|
| **DASH-V01 — Overview: What needs attention, and how current is that assessment?** | Separate management, resolver, private authority, filtering and source observations with timestamps/coverage. A precise status table and desired/published/observed generation comparison come first; later aligned history panels may show observation age and verified error counts. Avoid a combined green health score. | Follow the affected service, zone, policy or source to its evidence and pending change. Link validation/review/recovery workflows only after their authority and postconditions exist. No one-click retry from a chart. | M2 status/publication contract; filtering and source rows require M3/M4 and otherwise say unavailable or not configured. |
| **DASH-V02 — Resolution: What changed in answers or observed query timing within this scope?** | Bounded query rate, distinct RCODE/transport outcomes, validation classifications and measured duration distributions. uPlot small multiples separate counts/rates from duration; blue/teal paired series compare like scopes or equal-duration intervals. | Locate the authorized listener/network or qualified upstream dimension accounting for a change. Inspect exact bucket counts, coverage, lookup observations and related configuration events. Link an approved lookup diagnostic; history or policy changes require their own contracts. | M2 plus accepted aggregate/history observation design; DNSSEC and forwarding claims require applicable M1/native qualification. |
| **DASH-V03 — Zones and Records: Which private namespace is pending, drifting or uncertain?** | Exact per-zone desired/published/observed identities, typed validation results, provenance and observation time. HTML tables are primary; bounded project-owned SVG can compare record ownership totals when qualified. uPlot fits later counts over time, not a generation ordinal drawn as performance. | Zone → record/RRset → validation/publication observations. Keep direct authority and resolver/cache answers distinct. Link qualified edit/import/export and reviewed apply workflows, never infer repair from matching one answer. | M2 backend, record, apply/drift/recovery and namespace authorization contracts. |
| **DASH-V04 — Filtering: Which policy explains the changed result?** | Known rule-match counts, explicit policy outcomes, exception/pause state and accepted/rejected/stale feed evidence. uPlot shows qualified outcome rates; a categorical HTML/SVG comparison locates scoped rules/feeds. Blocks are policy outcomes, not automatically service errors. | Policy/rule or feed → exact match explanation and generation, including aliases/signed names/cache limits. Link approved exception, pause or feed-review workflows with scope and confirmation. No causal inference from coincident feed update and failures. | M3 contracts and native filtering semantics; aggregate attribution/history may need additional accepted work. |
| **DASH-V05 — Clients / DHCP Names: Which source-owned names need reconciliation or expiry attention?** | Authenticated source revision/incarnation, last complete snapshot, lease expiry, worker observation and forward/reverse publication state. Tables show ownership/collision details; later uPlot panels compare qualified reconciliation lag and expired-name counts. | Source/network → lease identity → record provenance and collision/expiry evidence. Link approved source/resync or naming review; DNS does not edit DHCP reservations. Never equate MAC/IP with an authenticated person or merge history across address reuse. | M4 versioned source/consumer contracts and native expiry/restart/disconnect evidence. IPv6/SLAAC gaps stay visible. |
| **DASH-V06 — Activity / System: What exact observation or change occurred, and were declared limits reached?** | Bounded authorized audit/validation/apply/source events with generation, outcome and time. HTML event list; optional SVG interval markers or aligned uPlot resource panels only for qualified CPU/RSS/FD/log/queue measurements. | Event → immutable outcome/detail and related resource. Preserve rejected, interrupted and uncertain outcomes. Link existing review/recovery details; no automated restart, flush or bypass. Resource pressure and coincident errors are correlated observations until investigated. | M2 bounded events; M3/M4 contribute events; each resource observation needs an accepted contract and native overhead/pressure evidence. |

Within every view, apply the same data story:

1. **Orient:** Above the main visualization, give a short factual summary naming
   scope, interval, evidence generation, last observation, coverage and attention
   items. Distinguish observation, uncertainty and interpretation in words.
2. **Compare:** State the comparison interval and denominator; use equal-duration,
   compatible scopes and aggregation. Show incomplete overlap explicitly.
3. **Locate:** Rank a bounded set of authorized resources with stable identity;
   show the remainder and unclassified coverage separately. Ranking is not a
   claim that the resource caused the change.
4. **Explain:** Offer exact interval tables, raw authorized observations when
   available, and independently identified related events. A summary cannot
   substitute for retained evidence or invent query-level attribution.
5. **Act deliberately:** Link only available authorized workflows. Carry context
   as a starting point for review, revalidate current authority/state there, and
   require that workflow's intent, validation and postconditions.

Synthetic wording example, not observed evidence: "For the selected LAN listener,
24 of 1,200 observed replies were SERVFAIL from 14:00–14:10 UTC; two one-minute
intervals are unavailable. A publication event is recorded at 14:04 UTC. Its
relationship to the replies is unconfirmed." Do not rewrite this as an outage,
DNSSEC failure or successful recovery without the required evidence.

## BSD Classic visual grammar

Use system sans-serif text and monospace DNS names, addresses, record types,
identifiers and exact technical values. Neutral page/panel surfaces, fine rules
and restrained warm red branding match the UI baseline. Keep the factual summary,
legend, controls and exact table in project-owned semantic HTML, not a canvas.
Avoid decorative gauges, 3D, animation, misleading dual axes and spline smoothing.

There are no implemented CSS tokens in this foundation. The future UI EDD must
map the following semantic roles to project-owned light/dark tokens; this plan
does not introduce token names, theme code or a shared package:

| Role | Meaning and non-color cue |
|---|---|
| Neutral surfaces, rules, text and focus | Readable hierarchy and visible keyboard focus in both themes. |
| Warm red brand | Identity/accent; keep separate from error semantics. |
| Blue / teal measurement pair | Ordinary comparable measurements, named in legend and direct text; solid/dashed strokes and distinct symbols supplement color. |
| Amber attention | Stale, partial, pending or uncertain evidence with explicit state text; not a verified failure. |
| Red error | Verified error with classification/evidence; absence of data does not turn red by itself. |
| Gray unavailable context | Missing capability/interval or unknown state, labeled explicitly; not zero or a healthy baseline. |
| Separate categorical resource palette | Stable resource colors distinct from status semantics, supplemented by names, symbols and stroke patterns. A category color is never its health. |

Assign series identity by stable metric/resource identity, not response position
or rank. Keep mappings through refresh, sorting and time changes. Limit the
visible categorical comparison, explain grouping, and keep an explicit remainder
with its membership/count where authorized. Align time axes and plot widths for
small multiples; use the same y scale for comparable metrics or visibly declare
different scales. Place duration, query rate and resource size on separate panels.

Label axes and tables with units, interval boundaries, timezone, aggregation,
sample count and coverage. Use linear scales by default, zero baselines for
counts/bars, and visibly identify a clipped/nonzero range when justified. Declare
any accepted log scale and its unavailable/zero handling. Draw observed samples
or bucket summaries without suggesting observations between gaps. A threshold
needs an accepted operational meaning; no invented normal band, forecast,
availability percentage or recovery confidence. Honor reduced motion, narrow
screens and zoom without hiding the evidence or units.

## Drill-down and refresh behavior

Carry the authorized resource identity (including network/source incarnation where
relevant), selected interval, comparison interval, aggregation and evidence
generation from dashboard to interval table to resource/event detail and back.
Breadcrumbs name the resource and time context. A keyboard-operable HTML form
sets resource and explicit start/end/timezone; links, reset and full-page detail
provide the same result without JS. Keep bounded interval choices understandable.

For aligned charts of the same evidence/time scope, synchronize cursors and
interval selection. Pointer selection only fills the same form or opens the same
authorized detail; it has no privileged authority. Keyboard users can select an
interval or inspect exact rows without traversing thousands of canvas points.
Provide a visible reset, clear focus and a text interval readout. Reset restores
the declared default scope/range, without silently acquiring newer evidence.

Keep a loaded comparison/table/detail bound to one evidence generation. An
unavailable historical generation produces an explicit expired-evidence state
with its prior identity and a deliberate option to load current evidence; never
substitute current facts into the old view. Components from different generation
or capture windows must be labeled separately and cannot imply a coherent atomic
snapshot across native daemons.

Live mode preserves chosen resources, series visibility, focused row and scroll
position. Refresh replaces a complete accepted panel/table generation together;
show last successful observation and update failure independently. Selecting a
historical range, zooming/choosing an interval or opening details pauses automatic
time movement. A visible resume-live control is deliberate. Pause background
refresh in hidden pages; stop it on navigation/fragment disposal. No pointer hover
or live cursor movement triggers a server query. Announce meaningful state changes
accessibly without announcing every sample.

## Data semantics and privacy requirements

Go validates permissions, typed resource/time inputs, finite query limits,
aggregation and provenance before generating HTML or chart data. These are future
contract semantics, not a wire schema. Carry evidence identity, source/incarnation,
observation and generation times, requested and covered interval, units, bucket
width, count/denominator, completeness, reset/gap markers and classification
authority in the eventual approved contract. Set a per-source stale threshold and
clock-skew policy in that EDD; a browser refresh time is not observation time.

- Preserve exact integers and identifiers in tables and authorized exports.
  Decimal strings or equivalent lossless server output are required for values
  beyond JavaScript's safe integer range. Chart coordinates may be bounded,
  explicitly scaled approximations; never reconstruct an exact export from them.
  Keep resource IDs, publication generations and zone serials opaque to chart
  arithmetic. Escaped untrusted DNS/DHCP/feed text cannot become HTML or JS.
- Missing intervals are gaps; measured zero is a separate value. Show stale,
  partial, truncated, expired and unavailable data explicitly with coverage.
  No line bridges a gap or a counter-reset boundary. Retained expired evidence,
  when permitted, remains labeled expired and is never presented as current.
- Derive rates only from compatible monotonically increasing counter samples
  within one source incarnation and known elapsed time. Restart, wrap, reset,
  negative delta or clock discontinuity splits the series; do not invent a zero
  rate, a negative query rate or an unsupported wrap correction.
- Sum disjoint qualified interval counts; do not sum overlapping snapshots or
  treat resolver requests, retries and upstream exchanges as the same denominator.
  Cache/validation/block ratios need explicit applicable populations and a known,
  nonzero denominator. No-data ratios are unavailable. Unclassified outcomes stay
  separate; policy blocks, NXDOMAIN, SERVFAIL and transport failure are distinct.
- Latency specifies client/resolver/upstream vantage, start/end definition,
  successes, errors/timeouts, sample population and bucket method. Percentiles
  require raw samples or compatible histograms; never average percentiles.
  Keep timeout/error counts beside success latency so failed queries do not
  disappear. M1 tracing timings do not establish product p95 performance.
- Downsample on the server with documented count/rate and duration semantics,
  preserving gaps, resets, coverage and extrema where meaningful. Coarse buckets
  are labeled; the exact table describes those buckets, not invented raw points.
  Comparisons use compatible evidence and describe insufficient coverage rather
  than extrapolating missing activity. If a prior interval is aligned by elapsed
  offset, label its actual start/end and retain that original interval in detail
  links. The EDD must fix bucket-boundary/timezone conventions, including DST,
  so adjacent intervals cannot count an observation twice.
- Historical counts require retained observations, not present inventory replay.
  Desired/published/observed state and direct authority/resolver-cache evidence
  remain distinct. A matching generation or restored response does not prove
  uninterrupted service, expiry containment or complete recovery.
- Aggregate metrics are the default direction. Optional detailed query history,
  per-client dimensions and exports need explicit access, retention/deletion and
  privacy decisions. Exact values do not override authorization or expose hidden
  categories through totals. Deny unauthorized chart/table/detail/export scopes
  consistently. Protect sensitive responses from shared caching under the accepted
  security design; no real histories or client inventories enter fixtures/commits.
- DHCP lifecycle uses authenticated source authority and lease expiry, not TTL.
  Do not reassign prior history/policy to a reused IP, assume a shared forwarder
  identifies its clients, or claim DHCP accounts for all IPv6 addresses. Query
  names and coincident audit events are untrusted context, not causal evidence.

## Lightweight integration direction

Independent native daemons continue serving DNS. Dashboard reads consume qualified
management contracts. HTTP handlers, templates and console adapters never invoke
native commands, read privileged files/control sockets or add browser-driven
collection. A bounded independent observation path, if approved later, must obey
the architecture's privilege, lifecycle, resource and recovery boundaries. Choose
its source and transport in the responsible EDD, not in this plan.

uPlot enhances approved numeric time series with canvas rendering. Its upstream
[README](https://github.com/leeoniya/uPlot#readme) describes gaps, cursor sync,
selection/zoom and styles; parsing/aggregation remain outside its core. These
capabilities are implementation references inspected 2026-10-10, not Nomvium
acceptance or upstream benchmark promises. Project-owned HTML/CSS and bounded
server-generated SVG cover discrete state, category comparisons and event markers
outside uPlot's scope. Add no other chart engine, SPA, frontend framework, UI kit
or animation library. Shared visual conventions require no shared code package.

At implementation, select and review an exact uPlot release/build and record
upstream provenance, JS/CSS digests, owner, transitive cost, security/update plan
and removal path under the dependency policy and applicable dependency ADR.
Retain the [MIT license and copyright/permission notices](https://github.com/leeoniya/uPlot/blob/master/LICENSE)
with locally served pinned assets. Do the same reviewed pinning for HTMX. No
runtime CDN, Node/Python runtime, bundler service, database or broker is implied.

A small project-owned adapter should map resolved CSS theme roles, initialize
each eligible chart once, bind its HTML controls and resize within finite bounds.
Before HTMX replacement, destroy instances and disconnect observers, listeners,
cursor synchronization memberships and timers/requests owned by the fragment.
Reinitialize once after swap; handle history navigation, resize, theme changes,
empty data and failed loads without multiplying instances or losing focus/context.
On an adapter/asset failure, the summary, form, table and full-page links still
work. No JS calculations become authorization or canonical evidence.

Apply the existing authentication, permitted Host, same-origin and mutation-CSRF
requirements equally to full pages, fragments, data and exports. No product CSP
has been implemented yet: establish it in the UI/security EDD, preserve any policy
in force at build pickup, and qualify the selected uPlot/HTMX build without
weakening it for inline handlers, eval, external asset origins or arbitrary style
exceptions. Authentication/CSP constraints need real-browser tests before claims.

## Phased build pickup and proposed budgets

These slices follow the existing milestones; they do not create an approved new
milestone or change M1 research scope. Each packet must explicitly adopt the
relevant DASH requirements and test IDs below, freeze measured/reviewed limits,
and record acceptance date/source. An accepted library choice alone is insufficient.

| Slice | Work pickup and prerequisite | Acceptance target |
|---|---|---|
| **P0 — Plan now** | Save/link this document, update UI/dependency/compatibility planning. | Documentation checks; no assets, collectors, product code or new support evidence. |
| **P1 — M2 attention snapshot (recommended first build)** | After M1 backend/apply decisions and approved M2 PRD/EDD/Test Design, qualify read-only service/publication/freshness facts and namespace authorization. Build DASH-V01 plus zone detail using HTML first. | Exact current state, explicit unknown/unavailable rows, bounded snapshot/table, generation-preserving full-page/HTMX parity. No history or artificial chart. Actions link only implemented approved workflows. |
| **P2 — First uPlot resolution panel** | Extend the responsible M2 packet with an approved bounded aggregate/history observation contract and dependency ADR as applicable; qualify counter/latency semantics and source overhead first. | One resolution question: observed reply rate and classified error counts in aligned panels with exact interval table. Duration comparisons wait for a qualified population/histogram. Meet DASH correctness, lifecycle, browser and native isolation gates. |
| **P3 — Private-zone/activity detail** | M2 qualified records, audit and apply/drift/recovery evidence; retain only approved bounded history. | DASH-V03/V06 explain generations, uncertainties and authorized detail; no cross-daemon atomicity or complete-recovery inference. Resource panels wait for qualified sources. |
| **P4 — Filtering explanations** | Approved M3 packet with native rule/feed/cache/DNSSEC and identity evidence. | DASH-V04 separates blocks from protocol/validation/transport errors and preserves policy scope/generation. |
| **P5 — DHCP lifecycle and candidate qualification** | Approved M4 packet and producer/provider conformance, then M5 combined stability packet. | DASH-V05 exposes expiry/collision/source gaps honestly; native independence, pressure/recovery/soak and usability precede personal-use acceptance. |

Proposed conservative starting limits follow. They are acceptance targets for
future packets, not measured results, wire/config fields or permission to introduce
history storage. Increase them only with recorded design review and evidence.

| Budget | Proposed target and overload behavior |
|---|---|
| P1 current snapshot | At most 64 KiB decoded data; 50 exact table rows per page; bound the authorized query before rendering. No retained time series required. |
| Chart payload/page | At most 256 KiB decoded serialized data per chart and 1 MiB total chart data per page, excluding pinned assets; enforce pre-render bounds even when compression is used. |
| Points and series | At most 1,440 time buckets and six measurement series per chart, four charts per page (8,640 values/chart, 34,560/page). Missing cells count toward bounds. Coarsen explicitly or reject an overbroad range; no silent truncation. |
| Comparison/categories | At most eight named resources in a categorical panel plus a labeled remainder; at most 64 authorized resource/metric combinations in the initial retained aggregate scope. Explain excluded/unclassified coverage and refuse unsupported attribution. |
| Server-generated SVG | At most 64 KiB serialized markup and 200 graphical elements per panel, within the four-chart/page limit. Bound category/event input before rendering; group excess events visibly or use paginated HTML. No embedded scripts or untrusted markup. |
| Initial history/retention | Proposed 24-hour maximum aggregate lookback, 60-second buckets, 20 MiB total retained aggregate data per managed host including metadata. Eviction/expiry is visible. No default detailed query retention; audit retention is a separate decision. Storage mechanism and outage retention remain undecided. |
| Observation/refresh cadence | Propose no more than one qualified aggregate observation per source per 60 seconds; live page refresh no faster than 30 seconds and only when visible. Deduplicate compatible reads server-side; refresh cannot manufacture fresh evidence. No background historic polling or cursor-triggered requests. |
| Go query/concurrency | At most two in-flight dashboard reads per authenticated session and eight per management instance; 2-second operation deadline, p95 bounded aggregate query target <=500 ms, <=8 MiB additional memory per read. Cancellation/bounds return an explicit unavailable/limited result and reap owned work. |
| Browser memory/lifecycle | <=32 MiB additional dashboard memory at declared page/viewport/device-pixel ratio. After 100 mount/swap/resize/theme/dispose cycles, no retained charts/listeners/observers/timers and <=5 MiB retained heap growth after comparable settling; account for canvas memory separately from JS heap. |
| Interaction | At reference hardware, chart initialization/update p95 <=200 ms, cursor/interval feedback p95 <=50 ms and keyboard/form local feedback p95 <=100 ms. Full-page/data waits show loading/failure; measure them separately, including cold assets. |
| Native serving overhead | Use the approved native reference load, matched baseline/candidate and independent DNS clients. Target <=10% p95 cached/local latency regression and zero dashboard-attributable unexpected errors/timeouts; measure CPU/RSS/FD/log growth and pressure recovery. The [frozen M1 profile](../milestones/M1/QUALIFICATION-PROFILE.md) specifies 500 QPS. Dashboard overhead still needs separate measurements. |

The implementation packet must identify reference browser versions/OS, hardware,
viewport and pixel ratio, management/native host resources, corpus, concurrency,
durations and measurement method. Authorization and bounds apply before reads and
large allocations. Retention/cadence/dimension ceilings need an explicit worst-case
calculation including metadata, simultaneous generations and cancellation. Reject
or visibly reduce scope when limits conflict; never shed evidence invisibly.

## Stable requirements and future test traceability

These IDs are planning requirements, not executed tests. Preserve them when copied
into scoped packets; do not repurpose an ID for a different assertion. Each test
records candidate/tree/base, contract/asset versions, synthetic corpus, browser or
native identities, command/result, retained failure evidence and limitations.

| Requirement | Future test ID | Acceptance assertion and evidence |
|---|---|---|
| DASH-01 — qualified evidence boundary | DASH-T01 | Contract tests reject unsupported metrics and private fixture substitution; all six views expose unavailable capabilities. Readiness cannot be derived from a document as live health. |
| DASH-02 — exact values and identities | DASH-T02 | Values at/above 2^53, maximum supported counters, opaque generations/serials and long permitted names remain exact in HTML/export and stable through sort/refresh. Plot approximations never alter originals. |
| DASH-03 — gaps, resets and freshness | DASH-T03 | Synthetic zero/missing/stale/partial/expired/reset/wrap/restart/clock-jump vectors yield distinct labels and broken series; rate derivation and failed-refresh timestamps match independent expected values. |
| DASH-04 — aggregation and coverage | DASH-T04 | Independent count/rate/ratio/histogram oracles verify denominators, uneven intervals, failures/timeouts, downsampling and partial overlap. Reject averaged percentiles, unknown ratios and silently discarded failures. |
| DASH-05 — context and generation parity | DASH-T05 | Full-page, HTMX, chart selection, interval table, breadcrumbs/back/reset and detail preserve resource/time/generation. Expired generations never silently load current data; historical inspection remains paused until deliberate resume. |
| DASH-06 — authorization and privacy | DASH-T06 | Unauthorized direct full-page/fragment/data/detail/export access, forged identity/range/generation and hidden-category totals are denied consistently. Test scope changes, shared-cache protection and IP/source incarnation reuse without history leakage. |
| DASH-07 — deliberate action and independence | DASH-T07 | Read/cursor/refresh paths invoke no native command or mutation. Context links reach only qualified workflows, which recheck authority/state; publication uncertainty and concurrent generations remain visible. |
| DASH-08 — keyboard/no-JS/accessibility | DASH-T08 | Manual keyboard and screen-reader walkthrough plus JS-disabled browser tests complete scope/interval/reset/drill-down/export tasks, preserve focus and expose summary/table/loading/error states. Verify 200% zoom, narrow layout, text contrast >=4.5:1 (large text >=3:1), meaningful graphics/focus >=3:1, and reduced motion. |
| DASH-09 — themes and series identity | DASH-T09 | Real-browser light/dark/forced-colors checks verify readable axes, status/category distinction and text/stroke/symbol redundancy. Sorting, refresh, resizing and theme changes retain series identity, compatible scales and readable units. |
| DASH-10 — HTMX lifecycle | DASH-T10 | Run 100 repeated mount/swap/history-navigation/resize/theme/dispose cycles with cursor sync and paused/live views. Instrument chart/listener/observer/timer/request counts and canvas/heap retention; no duplicate updates or abandoned sync members, within budgets. |
| DASH-11 — browser, assets and CSP | DASH-T11 | Record actual Chromium, Firefox and WebKit/Safari versions/host OS; exercise pointer/keyboard/touch, asset/JS failure, authentication, full-page/fragment and accepted CSP without violations or policy relaxation. Host browser evidence does not qualify OpenBSD runtime. |
| DASH-12 — bounded performance | DASH-T12 | At declared cold/warm profiles, max points/series/categories, concurrency and slow/cancelled requests meet payload/cadence/memory/interaction limits. Oversized/range/cardinality requests fail or visibly coarsen before large allocations; measure server and browser separately. |
| DASH-13 — native isolation and pressure | DASH-T13 | Disposable qualified OpenBSD networks compare DNS with/without dashboard load, management kill/restart, stalled reads and full log/disk/resource pressure. Preserve every independent query outcome and teardown receipt; repeat applicable M1 continuity/security and M5 combined gates. Cross-builds are insufficient. |
| DASH-14 — provenance and explanation | DASH-T14 | Synthetic direct-authority/resolver disagreement, block/NXDOMAIN/SERVFAIL/validation/transport cases and coincident events retain vantage/generation and uncertainty. No unsupported health, causation, forecast or recovery claims. |
| DASH-15 — hostile inputs and parser bounds | DASH-T15 | Escaped DNS/DHCP/feed labels, malformed/oversized observations and unsupported numeric/time values cannot execute markup or bypass authorization/budgets. Run scoped Go race tests and bounded parser fuzzing under the accepted Test Design, recording duration/seed and all failures. |
| DASH-16 — filtering/DHCP conformance | DASH-T16 | M3/M4 native fixtures verify matching-rule and signed/cache semantics, feed rejection, source outage/resync/replay/collision/expiry/worker restart and IP reuse. Forward/reverse partial publication and unknown IPv6 attribution remain visible; TTL alone cannot pass expiry. |

Native qualification records actual OpenBSD release/patch/architecture, daemon
build/digests/modules, observation permissions and resource costs. Browser tests
qualify their named browser profiles; native tests qualify their named runtime
profile. Neither substitutes for the other or for M5 stability/maintainer acceptance.

## Decisions to resolve at build pickup

These are dependencies for future scoped design, not permission questions blocking
this documentation task:

- M1 backend/apply adoption and the M2 status/publication contract: which independent
  facts can establish freshness, drift, uncertainty and current serving evidence?
- Approved aggregate vantage/classifications, counter reset/incarnation semantics,
  duration population, stale/clock-skew thresholds and attribution dimensions;
  determine what the native build actually exposes before selecting a panel.
- Aggregate history mechanism and privacy/cardinality/eviction limits; accept or
  revise the proposed budgets with measured overhead. Decide detailed history and
  audit retention independently rather than adding a database for dashboard needs.
- Exact uPlot/HTMX asset pins, provenance/notices, applicable dependency ADR,
  project theme-role mapping, CSP/authentication policy and adapter lifecycle design.
- M3 policy explanation and M4 EdgeWall/provider agreements, especially shared
  forwarder identity, namespace ownership and expiry containment.
- Browser/accessibility reference profiles and native load/pressure/soak profile;
  record packet acceptance before implementation and compatibility evidence only
  after actual tests. Personal deployment still needs explicit maintainer acceptance.
