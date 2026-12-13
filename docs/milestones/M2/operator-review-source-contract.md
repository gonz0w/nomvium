# O-OPERATOR/1: explicit enrollment and submitted-record review

Scoped PRD/EDD/Test Design continuing the approved model-A, serialized checkpoint
owner and cold-recovery design. The finite developer workflow is: explicit
trusted initial catalog → exclusive durable enrollment → normal startup → CLI
login → current records → submitted private A-record candidate → complete review
→ logout. It remains review-only: no candidate persistence or DNS publication.
Use the existing file-backed owner and Manager, not a detached model/provider.

## Trusted initial input

Add fixed `/etc/nomvium/owner.initial`: root-owned 0644 regular single-link,
1..65536 bytes, no special bits, under the existing protected policy ancestors.
Read twice and compare full held/named facts exactly as policy/checkpoint input.
It contains an **explicit exact canonical R-M01 catalog**, including all assigned
private zones. No absent-file/default-empty/observation/request-catalog fallback.
An explicitly provided empty-record catalog is permitted. Initially accept only
manual records (`owner.kind=manual`, empty source); external provenance import is
unavailable until a real producer/import contract exists. Namespace bindings must
exactly equal independently loaded owner.policy. The file is a local operator's
protected declaration of initial intended records, not an observation or native
acknowledgement. It grants no publication rights.

This review-only profile has no intended-record mutation operation. Therefore
**every startup requires persisted intended bytes equal owner.initial**, in
addition to existing policy/Bootstrap/incarnation/digest bindings. Repeated
generation-only starts preserve this equality. Future publication must separately
specify legitimate durable intent advancement and its provenance; it cannot
silently remove this restriction. Policy/input replacement requires stopped
management and the existing cold-recovery operating contract. No local counter
detects unannounced VM rollback/live cloning.

Explicit enrollment is separate from ordinary serve. Require existing protected
private directory, permanent empty lock, verifier and root policy/input; acquire
the same nonblocking exclusive lifetime first. State and next must be absent.
Write one O-CP generation-1 Ready checkpoint with the exact catalog, policy digest
and incarnation, no historical acknowledgement or pending attempt. Reuse bounded
exclusive next write and fsync. Close the writer once. Reopen next read-only
without following links, compare the synced inode and metadata, read the exact
frame twice through EOF and close the reader once. Recheck the held inputs,
lock, next name and state absence before rename. Then sync the directory,
verify the committed file and complete lock-last cleanup. All honest writers
must obey that lock. Root/malicious same-UID/ABA/mount changes
remain outside the protected-ancestry assumptions. Never overwrite an existing
state/next, auto-enroll during serve, retry, recover or delete evidence. Ordinary
startup then durably advances generation before exposing an owner.

The source entrypoints may now be compiled and composed under the new source
wiring authorization. This supersedes O-REVIEW/1's source-level withholding of a
constructor; **activation/native qualification stays mandatory**. No fixture
calls valid production credential/file constructors or creates actual /etc/var
configuration, accounts, services, credentials or native DNS state.

## Authenticated management routes and reservation transfer

Retain all existing A-HTTP route/envelope/browser/CLI/deadline/session rules.
Auth-only handlers continue returning 404 for owner routes. Trusted composition
alone can bind a live owner to its exact existing Bootstrap Manager and authority.

| Exact route | Method | Channel | Result |
| --- | --- | --- | --- |
| /records/browser/current | GET | browser | Intended zone and record tables, canonical JSON editor and exact hidden stamp/CSRF |
| /records/browser/review | POST | browser | Before/after tables, both revisions, unchanged external records and canonical review JSON |
| /records/cli/current | GET | CLI | JSON incarnation/generation/revision/catalog |
| /records/cli/review | POST | CLI | Complete R-M03 review JSON |

Reserve exactly one existing authenticated Manager slot before body reads. After
session lookup, **transfer that private held reservation into owner work**; prove
its state/class/live guard under owner→auth locks, claim only the one owner worker
and reauthenticate. No nested second Manager claim. Keep the Manager reservation
and owner worker through bounded body input, parsing, rendering and output, with
one owning release on success/error/cancellation/panic. A copied handler cannot
multiply capacity. Direct Current/Review still claim one slot themselves.

CLI review body is fixed-order JSON:
`{"incarnation":"<id>","generation":<uint64>,"revision":"sha256:<lowerhex>","candidate":<R-M01>}`.
Only optional final LF; no extra/duplicate fields, escaped identity or nonliteral
generation. Candidate ≤65536 bytes; whole body ≤66560. Browser review has exactly
one each csrf/incarnation/generation/revision/candidate form member, total
≤200704 bytes, decoded candidate ≤65536; validate same-session CSRF before R-M01
parsing. Existing login/logout body limits remain 4096. Routes, never request
flags, choose limits/channel/representation. Declared lengths must be exact;
preserve no-transfer/trailer/forwarded/raw-framing caveats from A-HTTP.

The review page labels additions, removals and updates, shows complete existing
snapshots in tables and distinguishes a no-change candidate. It exposes the
full canonical review JSON in a browser disclosure. Both pages report
publication and observation as unavailable. Review has no apply control.
Current JSON ≤66560; complete review JSON ≤262144; escaped full browser page
≤2097152. The browser preview checks the prepared JSON limit before decoding.
Both browser templates count escaped bytes as they render and discard any
overflow before response output. Long names, record values, and revisions offer
wrap points in markup while preserving their text. Fixed errors remain bounded,
with stale stamp 409 and prohibited record change 403. Before any protected result/error leaves the private response, after
rendering and transport-time check, jointly check active owner and exact Manager
Admit(context,false). Late auth loss overrides computed policy errors. No idle
renewal or apply capability. Never hold owner/auth locks across I/O/rendering.

## Service and CLI source composition

Service composition uses one actual protected Bootstrap and record owner, then
the owner-aware HTTP handler. Enrollment and serve are distinct one-shot process
paths; there is no fixture-provider option, HTTP provisioning route or native
publisher callback. Numeric loopback authority is explicit and validated by the
existing contract. The startup application supplies the bound HTTP handler and retirement API;
an actual listener/TLS frontend remains withheld until verified endpoint/key
custody and native admission are specified. Do not start a service/listener here.
Future listener bounds remain mandatory, not an excuse to add unrelated lifecycle
infrastructure in this source increment.

The production source CLI is **offline and local to the management role**. It
loads the same protected Bootstrap and acquires the permanent owner lock; if a
service/owner holds it, refuse without stopping anything. Require the same
operator-held administrator secret on stdin, never argv/environment/disk. Run
foreground CLI-class Login → actual Current → optional Review → Logout and print
only admitted current/review data. This adds no OS-account authentication helper
or publication rights. It is not a remote client and cannot operate concurrently
with the daemon. Actual operator execution remains unqualified/held.

Secret framing is one 44-byte frame: exactly43 canonical base64url transfer bytes
plus LF. Consume only that frame and refuse zero-progress reads, incomplete
frames and input errors other than EOF at the end of a complete frame. The
invocation must still be live before bootstrap/secret access and between secret
reads. Observed cancellation stops further input and withholds login or owner
startup, while acquired session/owner cleanup retains its existing gates. These
checkpoints do not interrupt an arbitrary blocked read or establish a hard
execution deadline. The
candidate must be a nonempty regular file of at most 65536 bytes. Open it without
waiting on a pipe and check the opened file before reading. Refuse observed
identity, size or modification drift during input. Report unknown logout or owner
cleanup even when the review has already failed. Use fixed errors and keep
session tokens out of output and storage. All source paths must use the same
Manager and owner. CLI arguments and requests cannot select an owner, current
catalog, UID, fixture or callback.

The HTTP-protocol CLI workflow remains a **private in-memory developer test
driver only**, using the real handler and retained file-backed owner. Missing
transport refuses and never falls back to default transports/proxies/sockets.
Numeric loopback alone authenticates no server. A default operational network
CLI and listener/server identity/TLS/key custody require a separate concrete
contract. ADR0003's optional appliance-peer HTTPS policy does not supply it.
No TLS/SSH/IPC architecture or insecure fallback is adopted. The unexecuted HTTPS
client prototype is retained outside Git as unadopted evidence. The existing
A-HTTP local handler profile remains unchanged.

## Focused acceptance

Freeze independent success/refusal expectations before product Go. Cover explicit
canonical/manual-only root input, role/identity/namespace/provenance mismatch,
absent/existing state/next, exclusive enrollment, exact generation1→2 startup,
all prior uncertainty/retirement rules, one transferred slot/owner worker through
output, wrong Manager/released/class reservation, final logout/expiry/retirement,
browser CSRF/Origin versus CLI bearer rules, exact route/body/response bounds,
submitted A-record full review without persistence, CLI secret/token nondisclosure
and logout. Run focused end-to-end developer tests over retained real Mac files
plus synthetic root metadata and in-memory HTTP/client I/O. Required portable
verification, race/static/fuzz, compile-only OpenBSD and independent content review
remain separate from native filesystem/RSS/transport/browser/runtime acceptance.
Strict process maximum remains **134217727 bytes**. No actual credential
provisioning, recovery/fencing, native DNS, service activation or deployment.
