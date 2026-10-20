# M2 administrator authentication and session design

Status: **Option A adopted for scoped source work, 2026-10-20; runtime unqualified.**
Read the [decision](admin-access-decision.md), [PRD](admin-access-PRD.md) and
[Test Design](admin-access-TDD.md). This is one coherent authentication/session
capability; helper implementation is not a separate product outcome.
[A-CORE/1](admin-core-contract.md) freezes the first internal source interface.
The later [A-HTTP/1](admin-http-contract.md) contract adopts the finite
authentication-only routes, closed wire forms and in-memory handler boundaries;
this broader design does not add record/current-owner routes.

## Trusted configuration and recommended credential model

A future separately qualified trusted local setup operation provisions one
independent 32-byte secret using Go `crypto/rand`. Its human-transfer form is
exactly 43 ASCII characters of strict unpadded URL-safe base64, decoding to exactly
32 bytes and re-encoding identically. It is not a user-chosen password: do not
trim, case-fold, repair, pad or normalize it. No sample or generated credential is
retained in this packet. The server compares a domain-separated SHA-256 verifier
of the raw 32 bytes (`nomvium-admin-secret-v1\n` followed by those bytes), with a
constant-time fixed-width comparison. It does not retain the submitted secret
after the bounded operation or claim guaranteed erasure of Go/runtime copies.

The operator keeps the secret in protected personal custody. The appliance
retains only its verifier, one fixed administrator identifier and an explicit
reference to the currently authorized zone policy. The identifier uses existing
R-M03 syntax; no identity is supplied by the login request. Credential authority
and zone authority are separate. A management configuration cannot grant native
zone rights: the publication owner's independently held policy is authoritative.

The [A-BOOT/1 source loader](admin-bootstrap-contract.md) uses an explicit private directory and fixed file, not
a request path: directory mode 0700 and regular single-link file mode 0600, both
owned by the dedicated management UID. Open with no symlink traversal, compare
held inode/ownership/type/mode/link facts and bound the entire configuration to
4096 bytes; missing, extra, malformed, substituted or unsafe configuration fails
closed. Its exact format, fixed protected path and shared startup API are in
A-BOOT/1; setup/provisioning remains a separately qualified operation. Host root can
replace that state. The management UID is not a protection boundary against a
compromised management process; independent native authorization is still required.

Read configuration once at startup. There is no in-process credential or policy
reload and no remote enrollment/rotation/recovery operation in this first profile.
The bounded verifier/session core may be tested with public non-authorizing
synthetic inputs under A-CORE/1; that does not qualify real file/provisioning
authority. No actual account, path, secret or persistent access is provisioned now.

## Credential lifecycle and session invalidation

Initial local provisioning must finish before any management sign-in is enabled.
Missing configuration never creates an automatic credential. The operator's local
recovery action stops management, replaces the secret/verifier or administrator
mapping, and restarts management. Lost-secret recovery has the same path; it
neither requires the lost secret nor bypasses host administrative authority.
Changing zone assignments likewise requires replacing the trusted active policy
and restarting this management instance. DNS serving continues independently.

Every new management instance creates a fresh random 32-byte in-memory auth epoch;
all sessions, prelogin state and CSRF values are process-local and nonpersistent.
Credential or mapping replacement therefore invalidates every old session. A
previous process's cookie/header can never be looked up in the new session table.
Recovery instructions require a newly provisioned secret rather than restoration
of an old verifier. This is an operator obligation: the startup-only loader has
no durable revocation history and cannot detect restoration of an old verifier.
Such a restoration can re-enable the old secret. A fresh process epoch revokes
old sessions, not that credential. Automatic credential anti-rollback needs a
separate durable design; it is not claimed here. This policy does not choose
publication generation allocation or crash recovery.

Logout revokes its exact session. No session survives service restart, and no
long-lived CLI API key or remember-me path exists. Suspected compromise uses the
same local replace/restart recovery; a browser cannot remotely mint a replacement
credential or elevate privilege. Revocation of native permissions must also be
enforced independently by the future publication owner; keeping an old management
process or already-computed review alive cannot restore those permissions.

## Shared verifier and distinct browser/CLI channels

One authentication core maps a successful configured credential verification to
the configured administrator. Its private authenticated context is created only
after verification or a valid session lookup, and binds principal, process epoch
and session class. Request bodies, route parameters and headers cannot supply a
replacement principal or assignment list. A caller-supplied authenticated Boolean
is never a substitute. Exact typed source interfaces are frozen in A-CORE/1 for this selected model; they name no
speculative future RPC.

Both clients exchange the login secret for a short-lived opaque session. Browser
sign-in is a bounded same-origin form with a prelogin cookie and matching CSRF
value. CLI sign-in is an explicitly separate non-cookie operation with strict
JSON input; no Cookie or Origin header is accepted on that channel. Route wiring
must select the channel explicitly; user-agent, missing Origin or a request flag
cannot convert a browser operation into the CLI path. The actual routes and
closed request schemas require the adapter review before its implementation.

Authenticated browser requests use only one session cookie; authenticated CLI
requests use only one explicit authorization header. Reject duplicate fields,
duplicate cookies/headers, a credential in a query, or any mixed cookie/header
channel. Store the class with the session and refuse use in the other class.
Cookies and headers are never forwarded to a native helper. Initial CLI access is
one foreground invocation: protected standard input or no-echo terminal input
feeds sign-in, the class-CLI session stays only in that process, one explicit
bounded review operation runs, then sign-out is attempted within the original
30-second invocation budget. Each HTTP operation also respects its ten-second
bound and the remaining invocation budget. No cross-process handoff, credential
or session cache, token output, argv/environment storage or background refresh is
provided. An unattended or reusable CLI credential requires a new custody design.

CLI sessions expire absolutely 30 seconds after issuance and are never renewed.
Lost sign-in acknowledgement means a server session may exist until that expiry;
lost sign-out acknowledgement means revocation is uncertain, not proven. Report
that fixed bounded outcome without a token and do not blindly retry sign-in or
the requested operation. Detectable failed delivery may revoke its exact newly
issued session; it cannot remove a different or replaced row. Browser issuance
likewise never claims that an unacknowledged session was delivered or revoked.

This initial management profile uses the existing loopback-only HTTP plus an
operator-managed tunnel direction. The service validates a configured canonical
numeric loopback authority (127.0.0.1 or [::1], explicit port); it does not derive
trusted authority from Host, Forwarded or X-Forwarded headers. A browser must use
that exact authority. Host rejection happens before body parsing or authentication.
An actual listener/tunnel operation is not part of source qualification here.

All browser mutations, including login/logout/review, require one exact configured
Origin plus CSRF. Reads reject any supplied foreign/opaque/duplicate Origin;
ordinary absent Origin on reads remains valid after session authentication. No
CORS sharing or arbitrary redirect target is provided. Reject absolute-form or
noncanonical paths, unsupported methods/content types and unexpected fields.
HTMX changes representation only; no session, scope or CSRF exemption follows.

Browser cookies have HttpOnly, SameSite=Strict, Path=/, no Domain and no persistent
Max-Age. Secure is false only for this explicit loopback HTTP development profile;
HTTPS requires Secure, and remote management needs its own adopted TLS/access
design. Prelogin state expires after five minutes, binds one browser nonce to the
current process epoch with HMAC-SHA-256, and accepts only an exact matching CSRF
value. A successful sign-in clears it and rotates any presented same-class session.
No cross-process, forward-proxy, HTTPS-downgrade or shared suite login is inferred.

## Finite session and abuse behavior

| Resource | Proposed initial bound and refusal |
|---|---|
| Outer transport/header admission | At most 32 owned accepted connections, admitted before the HTTP server creates per-connection work; excess sockets close immediately. Initial HTTP/1.x only, no upgrade/CONNECT/h2c. Bound header reads to five seconds/16 KiB and keep-alive idle time to 15 seconds. Release the slot on every close/failure. No application body allocation before acquiring the relevant class slot. Native socket/backlog and runtime overhead remain separately qualified. |
| Secret, session and CSRF values | 32 raw bytes / canonical 43-character encoding; exactly one value per permitted location. Invalid syntax never reaches a variable-cost password function. |
| Configuration / sign-in body | 4096 bytes each; reject cap+1 before reading more. Existing catalog input remains 64 KiB, unchanged. |
| Authenticated manual-review body | At most 72 KiB including existing 64-KiB candidate and fixed identities/metadata; adapter must validate each existing R-M03 field separately and retain the 256-KiB review cap. This does not adopt a new catalog or public envelope. |
| Headers | 16 KiB at the server boundary; adapter enforces fixed field/duplicate limits before core use. |
| Login verification | Global burst 10, refill one attempt per two elapsed seconds; no unbounded IP/user keyed map. Every envelope-valid sign-in attempt consumes budget before credential comparison. No automatic permanent account lockout. |
| Concurrent work | After bounded header/route/Host checks, reserve at most two login or 16 authenticated-request slots before body reading/allocation. Immediate busy refusal closes without draining an unvalidated body; no waiter queue or goroutine per retry. Login work cannot consume the authenticated class slots. An attacker can still exhaust the shared finite transport/header capacity; this is not an availability guarantee under arbitrary floods. |
| Sessions | At most 64 across both classes. Expired entries are reclaimed before insertion; full capacity refuses without evicting another healthy session. |
| Lifetime | Browser idle 20 minutes and absolute eight hours; CLI absolute 30 seconds without renewal. Equality at a limit expires. Only successfully completed authenticated browser requests may refresh idle time, subject to the final current-row check below. Failed CSRF/body/scope checks and polling failures do not refresh it. |
| Entropy/collisions | `crypto/rand` failure refuses without insertion. At most eight uniqueness attempts for a session; a collision never replaces another session. Session and CSRF values are independently generated. |
| Handler time | Five-second header/body read, ten-second whole-request deadline and bounded response writes; cancellation stops processing and releases the owned slot. No background native work is started. |
| Errors/audit | Fixed classified errors, at most 1024 response bytes. No credential/session/CSRF/body, raw URL, query, authorization header or private record text is logged. Aggregate counters use fixed keys and saturating integers. Logging cannot block admission. |

Use monotonic elapsed time within a process for expiry and refill. A regressing
or unavailable clock invalidates sessions and refuses new authentication until a
fresh valid instance; negative elapsed time never refills budget or extends a
session. Entropy/clock dependencies in future tests are deterministic private
seams, never request-provided callbacks or native authority facts.

Session lookup returns a private immutable context tied to that exact row,
class and process epoch, without refreshing it. Before admitting a protected
response, take the auth lock again and require the same row still present in the
current epoch/class and unexpired at the completion time. Only then may a successful
browser operation update that existing row's last-use time. Never insert a missing
row or refresh a replaced, logged-out or expired session from a captured context.
Failed final validation drops the protected result and returns unauthenticated.
This final check is the response-admission point; logout after that point cannot
retract bytes already admitted. Write the admitted response outside the lock under
its deadline. This does not create a native-effect linearization point or replace
the publication owner's independent policy/current-authority revalidation.

Generate replacement session/CSRF material before the atomic table update. At
commit, remove expired entries, revoke a valid presented same-class old session,
and insert the new one together. A valid replacement can use its old slot at
capacity. Failed verification, entropy failure or failed admission leaves the old
session unchanged. There is no half-issued session and no authentication result
returned on failure. A bounded mutex protects the table; no timers per session.

Proposed HTTP denial mapping is 400 for malformed bounded input, 401 for failed
credential/session authentication, 403 for Host/Origin/CSRF/channel/scope refusal,
429 for the sign-in budget, 409 for R-M03 stale authority and 503 for unavailable
configuration/current owner/entropy or immediate work capacity. Browser and CLI
retain those meanings; no error reflects submitted secret text. This mapping
does not name routes or adopt a public record-management wire schema.

## Calling R-M03 and the effect boundary

After request-envelope checks, authenticate the selected channel and derive the
principal from private server state. Obtain an owner-held current view and the
administrator's current explicit zone assignments independently of the request.
If that owner/view or its active identity is unavailable, return unavailable;
do not build a supposedly current ManualAuthority from a submitted old catalog.

Construct R-M03 from that trusted immutable view. Pass the authenticated principal,
the request's expected AuthorityStamp, the parsed candidate and its exact revision.
Keep R-M03's existing error precedence, structural external-record refusal and
both-before/after zone checks unchanged. Return its full detached R-M02 review;
do not drop unassigned unchanged context or silently trim candidate changes.
Bound the whole handler, including both drafts and retained review storage.

A session establishes management identity only. R-M03 still compares a fixed
snapshot and cannot prove active-owner freshness after that comparison. There is
no apply operation in this design. A future effect needs a separately adopted
serialized durable publication owner, native peer/caller authorization and current
operation/scope/stamp/revision revalidation. Session IDs, CSRF values, administrator
identity strings and successful review bytes are not native capabilities.

Option B must replace the credential-verifier/custody section with its exact
OpenBSD verifier/helper/caller/lifecycle design before source. Shared session and
request limits may remain, but a mock account result is not authenticated native
identity. Neither option selects a DNS daemon, durable publisher, privilege IPC,
local account name, deployment or exemption from the strict 134217727-byte gate.
