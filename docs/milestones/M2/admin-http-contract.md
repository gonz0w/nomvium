# A-HTTP/1 authentication protocol and in-memory handlers

Status: proposed for scoped source review, 2026-10-20; no implementation accepted.
Continues Draft219 and adopted model A. Read [PRD](admin-access-PRD.md),
[EDD](admin-access-EDD.md), [Test Design](admin-access-TDD.md),
[A-CORE/1](admin-core-contract.md) and [A-BOOT/1](admin-bootstrap-contract.md).
Refs A-IDENTITY/A-SESSION/A-REQUEST/A-ABUSE/A-EFFECT and #63/#66.

## Finite outcome and authority

Implement only authentication/prelogin/status/logout as an in-memory Go
net/http handler. No listener, server entrypoint, tunnel, CLI executable, full
console/HTMX integration, credential provisioning or real bootstrap call is added.
Browser forms work without JavaScript; real browser/accessibility qualification
is separate. An exact status result means a live management session, never DNS
health, a record catalog, current-owner availability or permission to publish.

No owner/provider callback or manual-record route is added. Unknown routes,
including any requested record/review/apply path, return fixed not-found without
invoking records.ManualAuthority or a native operation. Future owner-dependent
review must remain unavailable until the authentic policy-reference resolution,
active owner/lifetime/current draft/revision/assignment/caller and durable
incarnation/generation contract exists. This document chooses no store, IPC,
backend, publication generation allocation or native authority.

## Shared constructor, clocks and admission

`NewHTTPHandler(bootstrap *Bootstrap, authority string) (*HTTPHandler, error)`
is trusted composition, not a request API. Require a nonnil ready Bootstrap with
nonnil Manager/private state. Authority is exactly `127.0.0.1:<port>` or
`[::1]:<port>`, with canonical decimal port1..65535 and no leading zero. No URL,
hostname, unspecified/other loopback address, default port, path or whitespace.
The corresponding sole Origin is `http://` plus that exact authority. TLS/remote
access has no fallback in this HTTP-only loopback profile.

Bind the first valid authority once under the Manager's existing state lock.
Subsequent constructors for that same state and exact authority return detached
handler handles over the same state; a different authority returns ErrInput and
does not change the existing binding. Invalid construction returns nil/ErrInput
before clock/entropy/I/O. Construction itself samples no clock/entropy and cannot
reset poisoned state, rates, tables, epoch or slots. HTTPHandler value copies and
all browser/CLI instances alias that one state. Bootstrap remains the trusted
singleton source; constructing another low-level Manager is not revocation/reset.
No request can choose bootstrap, principal, policy, authority, clock or entropy.

Use the existing Manager epoch, clock watermark, poison and entropy mutex.
No second authentication clock/epoch or per-handler rate/session/capacity state.
Sampling occurs coherently under the existing lock; unavailable/negative/regressed
time poisons that Manager and clears rows exactly as A-CORE. Prelogin cannot
extend sessions, reset poison or refill the credential bucket independently.

After bounded deadline/envelope/route/channel checks, reserve work before any body
Read/allocation or prelogin entropy. Login/prelogin share the same two slots as
public Manager.Login, not a new two-slot allowance. Sixteen authenticated-request
slots are additional fields in that same state, shared across all handlers and
both channels; login cannot consume them. Reserve/refuse immediately, with no
queue, waiting goroutine or per-client map. A handler owns its private reservation
once and releases it exactly once on every normal/error/cancellation/panic exit.
No caller Boolean, public reservation/token/finish method or request-provided
callback can skip admission. Slots are checked before sampling the auth clock.

Refactor only private Login admission to let the handler reserve its core slot
before body input and then perform credential work without acquiring it twice.
Public Login keeps every existing validation/slot/clock/debit/encoding/verifier/
previous-context/capacity/entropy/commit precedence and all frozen A-CORE outcomes.
Reserved HTTP credential work debits the same bucket only after a complete valid
envelope/form/prelogin check, before bounded secret encoding/verifier comparison.
Oversize secret/body, malformed fields or failed prelogin are invalid envelopes.
An admitted bounded malformed secret still follows A-CORE debit/error behavior.
The private reservation is one request-owned handle pointing to a private shared cell with immutable
state/class and one atomic held/released guard. Handle value copies alias that
same cell, never copy the atomic guard; they cannot multiply capacity or release
twice. Private preparation requires that exact live login reservation. Existing
public begin claims it and returns pending state; public finish defers its release.
An HTTP caller already owns its reservation, so calls a separate private completion
routine that does not release; the outer handler defer retains the slot through
output and releases once. No public release/prepare/complete API and no Boolean
skip flag. Both paths use the same credential/entropy/commit implementation.
Failure before pending creation still releases through its sole owning defer.
No core lock is held over body/output I/O or entropy; entropy retains its private
serialized provider and session-pair atomicity outside the state lock.

## Exact route table

| Method and path | Channel | Work class | Outcome |
|---|---|---|---|
| GET /auth/browser/login | browser | login | Fresh prelogin cookie and bounded no-JS sign-in form |
| POST /auth/browser/login | browser | login | Authenticate/replace same-class session; return signed-in page |
| GET /auth/browser/status | browser | authenticated | Current configured principal and logout form |
| POST /auth/browser/logout | browser | authenticated | Revoke exact session and return fixed signed-out page |
| POST /auth/cli/login | CLI | login | Authenticate/replace same-class session; return session JSON |
| GET /auth/cli/status | CLI | authenticated | Return current configured principal/class JSON |
| POST /auth/cli/logout | CLI | authenticated | Revoke exact session and return fixed signed-out JSON |

These are six exact paths and seven method/path operations. Known path/wrong
method returns405 with a fixed Allow value; unknown canonical path returns404.
HEAD/OPTIONS/CONNECT/upgrade have no success path. A route explicitly chooses the
class; missing Origin, user-agent or a request flag cannot select CLI. HX-Request
may be absent or one exact `true`; it grants no exemption and this finite handler
returns the same full auth page, not a qualified fragment representation.

## Parsed request envelope and strict limits

The handler consumes a trusted Go parsed request. It does not claim admission of
raw HTTP framing, duplicate Host/Content-Length information already discarded by
the parser, accepted-connection limits or raw header-read limits. Those belong to
the separately qualified server/transport boundary. Never label these parsed
checks strict raw framing admission.

Require HTTP/1.0 or HTTP/1.1, nil TLS, nonnil URL, exact configured Request.Host,
and origin-form RequestURI exactly equal to URL.Path. Path length1..128, starts
with one slash and has no percent, backslash, query, fragment, double slash or
dot segment. URL Scheme/Host/Opaque/User/RawPath/RawQuery/ForceQuery/Fragment/
RawFragment must be absent. Never redirect, clean, decode or repair a path. Any
query is invalid, including a credential or arbitrary redirect parameter.

Before extracting fields, bound to64 Header map keys and64 total values. Any
Header map key with a zero-length values slice is malformed/bad_request; an
empty string in a one-value slice is present and still triggers channel exclusion. Keys
must be ASCII HTTP token names1..64bytes; each value at most4096bytes, no CR/LF/NUL;
sum of name+value+4 for each field value is at most16384bytes. Stop at cap+1
without concatenating oversized strings. Inspect keys case-insensitively across
the complete bounded map: differently cased logical duplicates count together.
Each sensitive field has zero or one value, never a joined comma list. Reject
any leftover Header Host entry. Unknown nonsensitive fields are ignored within
these caps; they never become identity/logging inputs.

Reject any Transfer-Encoding (header or parsed slice), Trailer (header or parsed
map), Expect, Upgrade, Forwarded, X-Forwarded-* or X-Real-IP field. Connection may
be absent or one `close`/`keep-alive` value only, with ASCII case-insensitive
comparison; other tokens/lists refuse. No trust derives from such headers.
Authorization, Cookie, Origin, Content-Type, Content-Length, HX-Request and
X-CSRF-Token are sensitive singular fields; any X-CSRF-Token is forbidden because
this profile uses an explicit browser form field. Duplicate fields refuse before
body/core verification. Browser rejects any Authorization. CLI rejects any Cookie,
Origin or X-CSRF-Token even if empty. Browser reads accept absent Origin or exactly
the configured Origin; all browser POSTs require that exact one Origin. Foreign,
opaque/null, comma-joined or duplicate Origin refuses. No CORS response is added.

Every POST requires one canonical Content-Length matching parsed ContentLength,
1..4096, and the exact route Content-Type below; no parameters/repair. GET requires
ContentLength0, no Content-Type, and nil/http.NoBody. An optional GET length header
must be exactly `0`. Reject unbounded/chunked input before Read. Use one fixed4097-byte buffer and at most4097 Body.Read calls. Before each call
check cancellation/whole deadline. Pass only remaining buffer space, never a
zero-length slice. Immediately refuse a negative count or count greater than the
supplied slice as unavailable, without indexing/slicing by that count. Next, any
non-EOF error is unavailable even if it accompanies bytes. For valid counts with
nil/EOF error, add the count: total>4096 or total>declared length is bad_request.
Then EOF accepts only total==declared length; otherwise it is short bad_request.
Without EOF, (0,nil) is unavailable immediately, never retried. Positive progress
continues within the call budget; exact declared length without EOF needs one
bounded extra read for EOF/extra data. Exhausting the4097-call allowance without
acceptance is unavailable. No automatic retry/drain or length-derived allocation.
Thus4096 one-byte fragments plus final EOF is the longest accepted call sequence.
Parsed net/http Body may hide extra raw transport bytes; their absence is not
proved by this check. Successful input is parsed by the closed grammar below.

Cookie is one header containing at most the two known cookie pairs, separated
exactly by `; `: `nomvium_session=<43canonical>` and
`nomvium_prelogin=<106canonical>`. Order is immaterial. Unknown names, duplicates,
empty values, quoting, whitespace repair or other separators refuse. The prelogin
cookie may accompany authenticated browser operations but is ignored there;
only the session cookie authenticates. Browser POST login may present a previous
session cookie; it must Lookup as the exact live browser row before credential
replacement, otherwise that POST refuses. GET browser/login is anonymous: it
checks any syntactically valid presented session after reservation, preserves a
valid browser session/cookie for possible later replacement, but treats
ErrInput/ErrUnauthenticated as an absent session, clears that client cookie and
continues to issue a fresh prelogin form. Other Lookup failure refuses unavailable
and creates no form/cookie. Incoming syntactically valid prelogin cookies are
ignored on GET and replaced, not used as entropy or authentication. On POST login/status/logout, only ErrInput/ErrUnauthenticated from Lookup of a presented browser session clears
that client cookie, without revoking another row. Missing-cookie refusal, bad
cookie-envelope syntax, wrong credentials, CSRF, capacity and unavailable errors
do not change cookies. A valid old browser session therefore keeps its client
cookie on failed credential replacement. An explicit GET login-page visit therefore starts a fresh anonymous attempt after a stale session; there is no automatic retry.

CLI Authorization is exactly `Bearer <43canonical-token>`, with that case and one
space, no other prefix/parameters/list. It is required for status/logout, optional
for login only as the exact live previous CLI row to replace. A header cannot
provide the login secret. Noncanonical session/CSRF encoding is bad input; absent,
unknown, expired, foreign or wrong-class canonical session is unauthenticated.

## Closed bodies and exact responses

Browser POST Content-Type is exactly `application/x-www-form-urlencoded`.
Login body is exactly `secret=<value>&csrf=<43canonical>` in that order; logout
is exactly `csrf=<43canonical>`. Secret value is0..43 ASCII URL-safe base64
characters, with A-CORE enforcing exact canonical32-byte decoding after debit.
No percent/plus encoding, semicolon, duplicate/reordered/unknown field, newline or
trailing byte is accepted. Correct43-character secrets/forms need no escaping.
The generated form emits those exact names/order; submitted secrets are never
put back into form output.

CLI POST Content-Type is exactly `application/json`. Login is the closed JSON
subset `{"secret":"<value>"}`; logout is `{}`. One trailing LF is permitted,
otherwise no whitespace, escapes, extra keys, repeated keys, nesting, other type
or trailing bytes. Secret value has the same0..43 ASCII URL-safe grammar as above.
This is deliberately a canonical closed subset, not general JSON normalization.

All errors use exact JSON `{"error":"<code>"}\n`, Content-Type
`application/json; charset=utf-8`, without echo. Fixed codes/statuses:
bad_request400, unauthenticated401, forbidden403, not_found404,
method_not_allowed405, throttled429, unavailable503. Busy/configuration/clock/
entropy/cancellation/deadline/I/O refusal maps to unavailable; no OS text escapes.
Host/Origin/mixed-channel/CSRF mismatch is forbidden. CheckCSRF returning
ErrUnauthenticated is403 (including a row invalidated since Lookup); session
Lookup/final-Admit/Logout ErrUnauthenticated is401. Only Lookup failures can
trigger the specified browser session-cookie clearing. Syntax/size/duplicate/body
violations are bad_request. No successful empty catalog/healthy result substitutes.

CLI login200 is `{"session":"<43token>","expires_in":30}\n`; no CLI CSRF is
returned because it is not an ambient cookie channel. Status200 is
`{"principal":"<configured-id>","channel":"cli"}\n`; logout200 is
`{"signed_out":true}\n`. No secret/verifier/epoch/policy/current-owner field.
Browser success200 uses fixed semantic HTML documents: sign-in form with a
password input named secret (empty, maxlength43, autocomplete=current-password),
hidden csrf field and submit button; signed-in page with escaped configured
principal and a POST logout form with hidden session CSRF; signed-out page with
fixed text/link to the sign-in path. The exact templates below are ASCII one-line documents plus one LF. Braced
markers are replaced only with the43canonical CSRF or escaped configured
identifier, never submitted bytes. They are frozen with independent expected
bytes before Go and contain no script/style/external resources.

```html
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium sign in</title></head><body><main><h1>Sign in</h1><form method="post" action="/auth/browser/login"><label for="secret">Administrator secret</label><input id="secret" name="secret" type="password" maxlength="43" autocomplete="current-password" required><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Sign in</button></form></main></body></html>
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium session</title></head><body><main><h1>Administrator session</h1><p>Signed in as <strong>{{.Principal}}</strong>.</p><form method="post" action="/auth/browser/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Sign out</button></form></main></body></html>
<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Nomvium signed out</title></head><body><main><h1>Signed out</h1><p><a href="/auth/browser/login">Sign in</a></p></main></body></html>
```

Each line is a separate full response, not one three-line document. Use Go html/template with fixed trusted templates and detached bounded data. Browser401
after credential comparison does not include the sign-in form/CSRF or a secret.
Browser prelogin missing on POST login is forbidden after otherwise valid body
parse, before any prelogin-verification clock sample. A canonical present token
samples before expiry/MAC/CSRF comparison; form syntax/noncanonical CSRF refuses
before that sample. missing/noncanonical form
CSRF is bad_request; a canonical mismatched/expired/future/MAC-invalid prelogin
pair is forbidden. None changes cookies. Missing required browser session is401
without clearing an absent cookie. Malformed cookie envelopes are400 with no
cookie mutation. Failed Lookup of a presented browser session clears only the
session cookie as above; wrong secret/rate/prelogin/CSRF and503 leave cookies
unchanged. GET login stale-session handling is the explicit anonymous exception.
Status success does not set cookies. Login-page success sets only prelogin;
login-POST success sets session and clears prelogin; logout success clears only
session. Cookie clearing is exactly `name=; Path=/; Max-Age=0; HttpOnly;
SameSite=Strict`; issuance is `name=value; Path=/; HttpOnly; SameSite=Strict`.
These are individual Set-Cookie values, never joined. Order is session issuance
then prelogin clearing on successful POST login; session clearing then prelogin
issuance on stale-session GET login. All other listed operations set at most one. No redirect/Location or reflected URL is added.

Build the complete success headers/body only in detached local response data.
Do not copy a success Set-Cookie, principal, CSRF or other success header/body to
ResponseWriter before the route's final admission barrier. A refusal discards
that prepared success and chooses only the fixed error headers/body; no prior
success cookie can remain. The trusted Writer starts without another middleware's
auth/response fields. Header copying and Write occur only after admission and an
immediate cancellation/deadline check. Cancellation can race a check/barrier;
there is no atomic lock joining context cancellation and auth/transport state.
Later detected failure remains uncertain delivery and never restores a row.
Every response body is at most1024bytes and generated before its admission point;
fixed headers plus at most two Set-Cookie values are at most4096bytes. Common
headers: Cache-Control:no-store, X-Content-Type-Options:nosniff,
Referrer-Policy:no-referrer, and CSP `default-src 'none'; form-action 'self';
frame-ancestors 'none'; base-uri 'none'`. Browser HTML Content-Type is
`text/html; charset=utf-8`. Responses set Connection:close; that is not a no-drain
proof. Content-Length is the exact bounded body length. One bounded Write outside
all core locks; cancellation/deadline refusal before any protected output selects
and attempts the fixed503 JSON under existing deadlines, never silently returns
an accidental200. After any response Write begins, do not attempt a second error
response; retain failed/uncertain delivery and exact-new-session cleanup only; any short/error write is failed/uncertain delivery, not success.

Both cookies are HttpOnly; SameSite=Strict; Path=/; no Domain; Secure=false only
for this explicitly configured loopback HTTP profile; issuance MaxAge0/session
cookie, no Expires. Clearing uses the same attributes and MaxAge-1. Browser
successful login sets the session cookie and clears prelogin; logout clears
session. No body/header field echoes the submitted secret. Response/byte bounds
cover handler-owned data, not net/http's internal headers/buffers/runtime RSS.

## Stateless prelogin protocol, expiry and replay

GET browser/login reserves a shared login slot, samples the existing auth clock
under its lock, then draws one32-byte nonce under the shared entropy mutex outside
that lock. A returned private-provider error yields unavailable/no cookie/form.
Resample clock under lock before admission; poison or elapsed5minutes during
generation refuses. No core Login rate debit or authenticated row is created.
The default production entropy can block/terminate; this is not a hard entropy
completion bound. Concurrent session entropy pairs remain serialized as A-CORE.

Cookie is exactly106ASCIIbytes: `1.<time16hex>.<nonce43>.<mac43>`.
time16hex is the nonnegative int64 monotonic nanosecond sample encoded as exactly
16lowercase hexadecimal digits, leading zeros required. Overflow/high-bit set,
minus sign, shorter/longer/uppercase/alternate integer encodings refuse bad input.
The two43-character components use A-CORE strict canonical unpadded URL-safe
base64 for32bytes. Nonce is the one raw provider draw, not caller input.

Let T be the timestamp as unsigned eight-byte big-endian and N the nonce32bytes.
MAC is HMAC-SHA256(key=the same Manager epoch,
message=`nomvium-admin-prelogin-v1\n` || T || N).
Form CSRF is base64url HMAC-SHA256(same key,
message=`nomvium-admin-prelogin-csrf-v1\n` || T || N).
Cookie MAC and CSRF are distinct domain-separated fixed32-byte constant-time
comparisons; no string/variable-length comparison substitutes after decoding.
The same complete cookie must pair with its exact CSRF; mixing valid nonce/time/
MAC/CSRF components refuses. Nothing is keyed by client IP or user input.

On browser POST login, sample the shared auth clock under lock before checking
expiry/MAC/CSRF. Future timestamp (issued>now), age>=300seconds, wrong MAC or wrong
canonical CSRF is forbidden. These token failures do not themselves poison a
healthy clock; a real sample failure/regression does poison it and is unavailable.
New Manager epoch/restart invalidates old prelogin tokens. No prelogin result is
an authenticated Context or session-table row.

Stateless tokens can be replayed with matching CSRF within their five-minute
window; clearing a browser cookie after success does not prove one-time server
consumption. The same core credential budget and two work slots still apply to
every credential attempt. One-time replay tracking, cross-process validity and
prelogin persistence are deliberately absent. No silent new durable state.

## Authentication lifecycle and final admission

After envelope and slot admission, status/logout Lookup the header/cookie session
before body input. Login validates any presented previous same-class session and
the browser's complete prelogin/body pair, then calls the private reserved core
credential flow. Wrong credentials/rates/entropy/fulltable/previous-row changes
retain existing A-CORE errors/atomicity and never remove a healthy old row.

Build each successful login/status response in bounded private memory. Login
uses its newly returned Context; status uses the exact Lookup Context. Browser
status copies that exact row's CSRF under the state lock for the logout form,
without refreshing it. Before output admission call Admit(context,false): the same
epoch/serial/class/live row must still exist. All auth-only endpoints are
nonrenewing: status/polling cannot keep browser idle time alive; login uses the
new row's issuance last-use value. Future substantive authorized browser work may
use A-CORE Admit(true), but none is invented here. No handler Write failure needs
unsafe idle-time rollback or restoration of a concurrently replaced/logged-out
row. Admission is distinct from later local transport/client delivery. Logout/replacement/expiry before this barrier denies
the result and never recreates a row. A later logout cannot retract admitted bytes.

Logout validates browser Origin/form/session CSRF, then Logout(context) is its
final exact-row revocation barrier. It returns fixed signed-out data, not a
protected principal result requiring Admit after the removed row. Failed logout
does not refresh. No auth lock spans response construction/output.

Immediately after a new Session is issued, register one deferred cleanup owner.
Unless delivery completes, it attempts one Logout of exactly that issued Context
on refusal, cancellation, short/error Write or an output/construction panic. The
defer does not swallow a panic; the original panic continues after cleanup and
slot release. It owns cleanup once, rather than also issuing separate normal-path
cleanup calls. Delivery completes only after full-count/nil-error Write with no
cancellation and the whole deadline still unexpired; a later failure is uncertain
even if some/all bytes escaped. Logout responses already revoked their exact row
and never roll that revocation back on Write failure.
Never revoke a previous/replaced/unrelated row by token lookup or blind retry.
That best effort may itself refuse after clock/invalidation; acknowledgement loss
remains uncertain and sessions may exist until their normal expiry. A completed
Write is local transport delivery only, not client acknowledgement or native effect.

## Transport/deadline boundary and no-drain limitation

At handler entry use trusted local time.Now once to request a read deadline at
start+5seconds and write deadline at start+10seconds through ResponseController.
The transport deadline clock is not a second auth epoch/watermark. Initial order is one start-time sample, SetReadDeadline, then SetWriteDeadline.
An initial zero time.Time aborts before either deadline setter. A read-setter error
aborts before the write setter; a write-setter error aborts after that one call.
Require both operations to succeed before proceeding; unsupported/failed control aborts using
http.ErrAbortHandler without body Read/Close or response Write, avoiding an
accidental successful return on an unbounded Writer. No timeout goroutine is used.
Private deterministic Writers implement deadline methods for literal fixtures;
httptest.ResponseRecorder alone is not deadline-capable acceptance.

Check request cancellation and elapsed whole-request deadline before/after
body/core work and before final response admission. Equality at start+10seconds
is expired, returns unavailable and does not Admit/refresh. Standard time.Now
with its monotonic component is the trusted deadline source; a serialized private
deterministic time.Time provider may replace it only in fixture state. This clock
controls transport work only, cannot change auth expiry/budget/epoch, and has no
request/public constructor input. All handler copies over one Manager share that
provider; there is no second authentication watermark. The private provider signature is func() time.Time, serialized separately from
the auth lock for deterministic concurrent fixtures. An invalid first zero time.Time sample aborts as above: no valid deadlines yet
exist, so no headers/body Write or body Read/Close is attempted. After both
deadline setters succeed, a later zero sample or a sample before this request's
first sample is unavailable503 using those established deadlines;
equality to its write deadline is expired. There is no process-wide deadline
watermark and these failures cannot poison/reset/refill authentication. Deadline
regression is relative to the current request, so overlapping requests with older
start times cannot invalidate each other. Production uses ordinary time.Now;
there is no request-supplied clock or change to the core auth clock. Auth clock/row checks remain independent. Deadline setters, Body.Read,
Writer.Write and default entropy rely on trusted dependencies; arbitrary callbacks
cannot be made time-bounded by this source. The future server must establish actual
read/write enforcement and cancellation, header5second/16KiB bounds, at most32
accepted connections before per-connection work, no HTTP2/h2c/upgrade, and full
idle/close semantics. This slice supplies no listener and proves none of those
runtime/OS bounds. Calls/count/bytes/active work are bounded, not hard elapsed time.

The handler never calls Body.Close on any path; transport/fixture owner retains
close responsibility. On envelope/slot refusal it also never calls Body.Read, and
it never explicitly drains. That proves only handler behavior. Go1.27.2 server.finishRequest still calls
reqBody.Close, and transfer.body.Close may drain despite Connection:close and
full-duplex. A separately reviewed/qualified real transport must close/refuse
without unbounded or unreserved post-handler input; this component does not claim
that net/http alone satisfies no-drain admission. No false framing/deadline claim
or live listener experiment is substituted for this prerequisite.

## Exact precedence and qualification

1. Required trusted deadline control or abort with no bytes/body reads. Nil/zero
   handler/state refuses unavailable; malformed/nil request refuses bad_request.
2. A complete bounded header syntax/budget/sensitive-duplicate pass refuses
   bad_request. All such failures have the same fixed result regardless map
   iteration; no auth state mutation follows. Then exact Host and any forbidden
   proxy/identity header refuse forbidden. Then generic protocol/TLS/URI/URL/path/
   transfer/trailer/Expect/upgrade/Connection syntax refuses bad_request.
3. Classify exact path then method:404 unknown canonical path,405 known path with
   unsupported method. These do not validate route-specific fields, acquire slots
   or read a body. For a known operation, check channel exclusions, Origin,
   HX-Request syntax, exact length/type/body-presence, then bounded cookie/Bearer
   syntax, in that order. Channel/Origin failures are forbidden; the rest malformed
   input is bad_request. Missing required session is handled after slot admission.
4. Acquire shared class slot or unavailable, then sample/poison the shared auth
   clock. Full slots win over existing poison as A-CORE. GET browser/login uses
   that sample for its issued timestamp. Required/optional previous session Lookup
   follows if present/required, before any body. Missing required session is401.
5. Read/parse the closed body, if applicable. Browser login then samples/verifies
   prelogin timestamp/MAC/CSRF; browser logout performs CheckCSRF. Login then uses
   the same reserved-slot core prepare/entropy/commit behavior. No credential
   comparison/debit precedes valid envelope/body/prelogin. All these sample calls
   use the same serialized core sample function; no independent clock watermark.
6. Build bounded login/status results; check cancellation/deadline, then
   Admit(context,false). Logout's final barrier is Logout(context) instead.
   Prelogin resamples after entropy and admits no cookie on poison/age>=5minutes.
   Output is outside locks under trusted deadlines. If cancellation or deadline expiry is observed at a pre-barrier check,
   return unavailable without that barrier. Cancellation/write failure after the barrier cannot undo admitted
   bytes/revocation and is uncertain delivery. No auth-only route renews idle.
7. Detectable failed new-login delivery gets one exact-context cleanup attempt;
   no automatic retry/rollback. The sole reservation owner releases exactly once,
   including every early failure and panic.

Clock sampling points beyond reservation are fixed by existing methods: optional/
required Lookup; browser login prelogin verification; core prepare; every core
candidate commit; final Admit or Logout; browser logout CheckCSRF. Browser status
copies CSRF under the lock using the exact context without an extra sample, then
final Admit resamples. GET prelogin's only later sample is its post-entropy check.
Token syntax failure that is already an envelope error does not sample/debit.
No operation tests or handles an error by refreshing, inserting or resetting state.

### Deterministic cancellation/deadline checkpoints

Generic header/envelope/route refusals select their fixed error first, even if
already cancelled; they do not take a slot or sample the auth clock. After those
checks, before_reserve runs; after successful reservation/auth sample,
after_reserve runs before Lookup; after optional/required Lookup, after_lookup
runs. These checkpoints precede any body read. Every Body.Read has before_read;
after_body follows completed reading before closed parsing. A read error or body
bound failure selects its fixed error without parsing.

After valid body and browser prelogin verification, login runs before_prepare,
core prepare, after_prepare, core completion, after_core, response construction,
before_admit, Admit(false), before_write, Write, after_write. A new Context is
owned by deferred exact-row cleanup immediately after completion returns it,
before after_core can fail. Status builds after_lookup, then before_admit,
Admit(false) and the same write checkpoints. Logout parses, checks browser CSRF,
then before_admit/Logout and the same write checkpoints.

GET prelogin runs after_lookup, before_entropy, the nonce draw, after_entropy,
response construction, before_admit, its post-entropy auth sample/age check,
then the write checkpoints. Its issued timestamp is the reservation auth sample.
A known failure selects the fixed error; error output is attempted once without
changing that classification through another cancellation checkpoint. There is
no second response after any Write starts.

Each checkpoint first calls Context.Err; observed cancellation is unavailable
without taking another transport-time sample. Otherwise it obtains exactly one
serialized private transport-time sample and applies the specified zero/regress/
deadline checks. Initial deadline setup still takes its single start sample before
these checkpoints. Names here specify source control-flow order, not a logging,
metrics, external callback or public API; tests observe deterministic providers,
counts and resulting state. No protected output follows a refused checkpoint.

Before Go, independently review this contract and full literal public-pattern
expectations: both numeric authorities/ports; all envelope/duplicate/channel/body
limits and precedence; exact seven operations/response headers/cookies/body bytes;
timestamp/MAC/CSRF domains/encoding/future/expiry/replay/restart/poison boundaries;
shared copied-handler construction/slots/clock and same-state authority mismatch;
all Login budgets/class/final-row/rotation/logout/delivery-cleanup cases; no body
Read/Close on refusal; deadline control failure/abort; bounded cancellation/I/O;
zero native/owner calls. Preserve old A-CORE/A-BOOT oracles and replay all of them.
All valid tests use deterministic private clock/entropy/bootstrap seams and public
zero/ascending/all255 patterns, never valid production New/Start or credentials.

Then meaningful in-memory HTTP/race/security fuzz fixtures and source review,
signed/DCO/hooks, six fresh clean-candidate gates (make verify, OpenBSD compile,
race, focused static/advisory, bounded3second single-worker handler fuzz), and
exact-head Draft219 delivery/evidence review. No overlapped source edits/checks.
Retain original attempts/new immutable source snapshots, prior199manifest and all
history/19dirty files/four protected worktrees. Strict maximum134217727bytes and
M1 positive/native/lifetime/RSS and full M2 acceptance remain unqualified.
