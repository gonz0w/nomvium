# BSD Classic UI baseline

Follow the inspected NAS and FWS BSD Classic direction: readable modern sans-serif
type, monospace DNS names/addresses/record types, neutral surfaces, restrained
warm red branding, fine rules, precise tables and subtly rounded controls.
Use labels/icons as well as color, accessible light/dark appearances and responsive
layouts. Host identity, effective service health and source freshness stay visible.
Show the evidence time, scope and uncertainty behind those states; unavailable
observations are not healthy service. No product status contract is qualified yet.

Go renders full semantic HTML5 pages. Forms and links work without JavaScript;
HTMX progressively updates fragments, dependent fields and status. Pin and serve
assets locally. Use project CSS for focus/hover/loading/error/empty/success states.
Honor reduced motion and preserve focus/stable rows during refresh. No SPA,
client-state framework, UI kit or animation library.

Proposed navigation: Overview, Zones and Records, Clients, Filtering, Resolution,
Activity, System. Lists expose ownership, origin, effective state and freshness.
Details show relationships and relevant events. Distinguish policy blocks from
NXDOMAIN, validation failures, upstream outages and stale observations. Provide
a lookup diagnostic explaining the evaluated network policy and selected rule.

First use selects listener/network scope, local namespace and resolution mode,
tests the candidate, then optionally connects DHCP and filtering. Network cutover
is a separate reviewed operation. Show effective versus pending configuration,
affected records/networks, validation and rollback. Advanced DNS options remain
available without becoming mandatory setup fields. Avoid cloud tenant/region UI.

## Dashboard direction

The [dashboard roadmap](dashboard-roadmap.md) defines operator questions, evidence
prerequisites, drill-down, proposed budgets and future acceptance IDs. uPlot is
selected for numeric time series; project-owned HTML/CSS and bounded server-generated
SVG cover other views. This is planning, not permission to install assets or collect
metrics. Start with exact semantic tables when qualified data has no useful history.

Put a factual scope/time/freshness/coverage summary above a visualization. Distinguish
desired, published and observed state; link exact interval/resource/event detail
without silently changing evidence generation. HTML forms, links, reset and full-page
equivalents preserve keyboard/no-JS parity. Historical inspection pauses automatic
movement; refresh preserves selections and focus.

Map chart roles to future project-owned light/dark CSS tokens: blue/teal for ordinary
paired measurements, amber for attention, red for verified errors and gray for
unavailable context. Warm red branding is separate from error meaning. Resource
comparisons use a separate stable categorical palette; names, stroke patterns,
symbols and text supplement color. Align small multiples and label units, scales,
intervals, aggregation and coverage. No decorative gauges, 3D, misleading dual axes,
gap interpolation or smoothing that invents behavior. Theme/focus/reduced-motion
and repeated HTMX chart cleanup require actual browser evidence at implementation.
