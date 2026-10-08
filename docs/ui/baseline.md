# BSD Classic UI baseline

Follow the inspected NAS and FWS BSD Classic direction: readable modern sans-serif
type, monospace DNS names/addresses/record types, neutral surfaces, restrained
warm red branding, fine rules, precise tables and subtly rounded controls.
Use labels/icons as well as color, accessible light/dark appearances and responsive
layouts. Host identity, effective service health and source freshness stay visible.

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
