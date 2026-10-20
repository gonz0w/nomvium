# M2 administrator authentication and session Test Design

Status: **Proposed with conditional option A, not executed, 2026-10-20.**
Traceability: [PRD](admin-access-PRD.md), [EDD](admin-access-EDD.md),
[credential custody choice](admin-access-decision.md). No source acceptance yet.

Before Go implementation, adopt A or B and independently freeze its exact core
interface and expected vectors. Public, deliberately non-authorizing byte arrays
and synthetic clocks/verifier results may supply deterministic component cases.
Never commit generated fixture credentials, real secrets, private keys, operator
inventories or anything enrolled in a live service. Implementation tests consume
retained literal outcomes; Go code must not calculate its own expected oracle.

| Requirement | Required behavior and refusal evidence |
|---|---|
| A-IDENTITY | A valid selected verifier result maps only to the configured administrator. Wrong secret, wrong case/encoding/length, a submitted principal, authenticated=true, cookie presence, loopback, peer certificate and spoofed forwarded identity never authenticate. Verify both CLI and browser use that same configured principal. |
| A-CUSTODY | Option A verifier domain and fixed digest have independently computed literal vectors. Missing/insecure/extra/malformed/substituted configuration fails; original credential is never returned, stored in session rows or echoed. Restored old verifier may re-enable its old secret; distinguish this unprotected rollback from old-session invalidation and require fresh-secret recovery instructions. Option B instead needs native account/helper positive and wrong-account/locked/removed/helper-failure tests before claiming real authentication. |
| A-SESSION | Deterministic entropy vectors cover distinct session/CSRF/class/epoch, collision exhaustion, entropy error, table full, replacement at capacity, fixation, exact logout, restart, credential/mapping replacement and old-config recovery. No failure inserts a session or evicts a different healthy one. Session, map and exported authenticated-context storage is detached. |
| A-REQUEST | Exact Host, numeric authority and configured Origin; foreign/null/duplicate origins; missing mutation origin; full pages and HTMX fragments; duplicate cookies/headers, mixed channels, cross-class replay, absolute/noncanonical paths, unknown fields, wrong content type, query-secret attempts and arbitrary redirect targets. Invalid envelopes cannot reach the verifier or R-M03. CLI never obtains authority by merely omitting Origin. |
| A-ABUSE | Exact token/body/header/session/concurrency/rate boundaries and cap+1; 32 outer connections and header/idle bounds; class slots acquired before body allocation; refused bodies are not implicitly drained; release every connection/class reservation on cancellation/error. Prove separate login/authenticated work capacity only within the shared outer capacity, not universal flood availability. Cover zero/new/refill/capped bucket, clock rollback/unavailable, full-table expired reclaim/replacement and no attacker-keyed maps or timers per session. |
| A-SCOPE | An authenticated client cannot choose principal/zones/current catalog. Missing or revoked owner view refuses. Replay the existing independent R-M03 cases for both channels, including stale same-content/different-epoch requests, out-of-scope moves, external modification and unchanged protected context. Accepted bytes remain exactly the existing R-M02 review. |
| A-EFFECT | Every authentication and review path has zero native/process/file-publication effects. No session/context/review can be passed as an apply token. A missing future publication owner remains unavailable, never a successful stub. Record that native peer/confinement and durable-effect checks have not run. |
| A-UX | In-memory HTTP handler fixtures plus separate manual browser qualification cover no-JS login/logout, keyboard labels/errors/focus, expiration while a form is open, light/dark/reduced-motion and safe output escaping. Secrets never appear in page source after sign-in, URLs, errors, logs, CLI argv/environment or exported receipts. |
| A-EVIDENCE | Exact source/tree/base, original failed runs, full owned cleanup receipts, signed contributor commits/DCO and canonical audit. Portable allocation bounds are not RSS, native authentication or personal-use acceptance. |

Browser sessions expire exactly at 20-minute idle and eight-hour absolute boundaries; test one
tick before/at/after, and ensure ordinary polling cannot extend the absolute
deadline. Failed CSRF/body/scope checks do not refresh idle time. A prelogin token
fails at five minutes, after restart, on nonce/MAC/CSRF mismatch and on malformed
integer/canonical encoding. It creates no authenticated context by itself.

For CLI, cover one foreground invocation's 30-second original budget, a single
operation, class-CLI absolute 30-second server expiry, no renewal/cache/handoff or
secret/token output, cancellation, and lost sign-in/sign-out acknowledgement.
Uncertain revocation stays uncertain until expiry; no blind retry manufactures a
successful session/operation. Check that a failed-delivery cleanup cannot revoke
a replacement or unrelated row.

Test simultaneous login/logout/read/replacement, table capacity and scope
replacement with deterministic barriers and race detection. Check the complete
session lifecycle around response admission: logout/replacement/expiry before
the final locked row check denies the response and never recreates the row;
logout after response admission does not retroactively retract it or refresh a
missing row. No body/output I/O occurs while holding the session mutex. Check the
call graph and maximum retention of configuration, decoded credentials, table,
request bodies, drafts, response bytes, locks and bounded active work. Bound
temporary parsing/allocation before use; do not infer safety from a small sample.
The process maximum stays 134217727 bytes, with actual native/lifetime/RSS proof
separate from the source component's logical limits.

After a model is adopted and source exists, independently review source and
literal vectors; run clean-candidate `make verify`, relevant contract/handler
tests, race, focused static/advisory checks and three-second single-worker fuzz
targets with explicit input caps through the owned portable runner. Bind actual
SDK/scanner/runner hashes and isolated caches. Keep failed attempts separately;
do not create or use real credentials to make a source check pass.

File/caller/peer/confinement, real listener/tunnel, actual provisioning/recovery,
browser, native security/resource and combined M2 acceptance need separate
disposable fixtures and authorization. No native campaign is part of this design
PR. Option B additionally needs its complete native verifier/helper test packet.

This proposal can pass document/link/secret-hygiene and independent design review
while remaining unadopted. Those checks do not validate a verifier implementation,
authenticate an operator, qualify a publication path or authorize deployment.
