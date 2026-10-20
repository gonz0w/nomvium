# M2 administrator authentication and session requirements

Status: **Model A adopted for scoped source work, 2026-10-20; runtime unqualified.**
The [credential custody decision](admin-access-decision.md) records the selected
model and its custody/recovery consequences; [A-CORE/1](admin-core-contract.md) scopes the first component. Refs #63/#66 and DNS-03/DNS-07/DNS-08/DNS-09/DNS-10.

An operator can sign in to private Nomvium management using the selected local
administrator credential, review complete manual record changes from the CLI or
BSD Classic browser, end that session and recover access through the selected
local custody model. Invalid authentication must never be mistaken for an empty
catalog, successful review or healthy native DNS. DNS serving remains independent.

| ID | Required observable behavior |
|---|---|
| A-IDENTITY | Exactly one configured administrator identity is established by the selected verifier, not by a submitted username/principal, cookie presence, IP/MAC, loopback, claimed provenance or appliance-peer status. Browser/full-page/fragment and CLI callers receive the same principal and operation/zone policy. |
| A-CUSTODY | Enrollment, verifier custody, replacement, loss and suspected compromise have an explicit local recovery path. Missing/insecure configuration refuses management authentication without generating a fallback credential or accepting an OS/peer/suite token. No secrets enter URLs, argv, environment variables, logs or exported evidence. |
| A-SESSION | Fresh unpredictable sessions resist fixation, have bounded idle/absolute lifetime and capacity, and are revoked by logout, selected credential/policy replacement, management restart or invalid clock state. CLI and browser channels cannot reuse each other's session class. |
| A-REQUEST | Exact configured management authority, same-origin/CSRF browser checks, explicit nonambient CLI credentials, bounded parsing/deadlines/concurrency and no cross-origin sharing protect every relevant representation. Fragment headers affect representation only. |
| A-ABUSE | One global finite login budget and bounded active work prevent unbounded per-client storage or a login flood from consuming authenticated-session capacity. Errors contain fixed classes without secret or submitted-content echo. Capacity refusal cannot evict a healthy unrelated session. |
| A-SCOPE | Authenticate first, then obtain the active owner's trusted principal/assignment/current view. Call existing R-M03 with the exact expected stamp and candidate revision. Both changed record zones require permission, external records remain exact, and absent current authority refuses review. |
| A-EFFECT | Authentication and a successful R-M03 review grant no native publication capability. Any future effect independently revalidates active owner, principal, operation, scopes, exact revisions and native caller authority at its serialized boundary. HTTP/templates never run native commands. |
| A-UX | The browser works with keyboard and no JavaScript, shows clear signed-out/expired/busy/unavailable states, preserves light/dark/reduced-motion behavior, and never renders secrets. CLI secret input uses protected input rather than flags, shell history or environment variables; output is bounded and redacted. |
| A-EVIDENCE | Source, browser, native authentication/file/peer/confinement, recovery and resource evidence have separate exact candidate boundaries. The strict process maximum remains 134217727 bytes. Source caps do not establish RSS or M1/M2 acceptance. |

The [EDD](admin-access-EDD.md) specifies the selected A profile.
[A-CORE/1](admin-core-contract.md) freezes its first bounded source component.
B remains an unselected alternative requiring its own native verifier subdesign.
No HTTP routes, public wire schema, runtime account, listener, actual credential,
persistent session store, DNS publication or deployment is created by this packet.

Private LAN/VPN A/AAAA/PTR and explicit existing zones remain the source subset.
No additional record type, zone administration, DHCP writer, public-authoritative
service, Aervium dependency, privilege bypass or permission to exceed a cap follows.
