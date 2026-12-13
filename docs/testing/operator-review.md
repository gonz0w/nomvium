# Operator record-review source milestone

[O-OPERATOR/1](../milestones/M2/operator-review-source-contract.md) connects actual
trusted initial state, durable startup, authentication and submitted-record review.
It supplies source entrypoints and developer evidence, not an activated service
or qualified native DNS product.

The source workflow now supports an explicit root-held canonical **manual-only**
initial catalog, enrollment into generation1, normal startup into the next
generation, current-record retrieval and complete candidate review. Normal
startup never creates a missing checkpoint. In this immutable review profile,
every startup binds persisted intended bytes to that initial file; future durable
record changes need the independently authorized publisher contract.

The fixed source interfaces are `EnrollReviewState`, `StartRecordOwner` and
`StartReviewManagement`. The last composes the same protected Bootstrap/owner and
HTTP application; it binds no listener and provisions no account/credential.
Enrollment requires pre-existing protected policy/input/verifier/private directory
and permanent lock. Existing state/next, unknown cleanup or provenance mismatch
refuses; evidence is preserved. An absence check under the honest-writer lock is
not atomic no-replace defense against an excluded malicious namespace actor.

The source command `nomvium-admin current` or `nomvium-admin review CANDIDATE.json`
is **offline and local to the configured unprivileged management role**. It reads
one43-character administrator-secret frame plus LF on stdin, authenticates before
owner startup, then uses the same real owner for current/review. It logs out and
retires known ownership before printing admitted JSON. No token, transport,
privilege switching, OS-account helper, daemon stopping, apply or DNS effect is
added. A contended lock refuses. Commands are source-only and are not executed
against real configuration/credentials here.

The application also has exact browser/CLI current/review routes. The no-JS
current-record page shows assigned zones and intended records in tables, and
keeps the full canonical JSON editor and exact stamp/CSRF. The review page shows
both revisions, before/after tables for each change, and unchanged external
records and source IDs. Operators can also expand the canonical review JSON. Long values
can wrap on narrow pages. Both browser templates enforce the escaped output
budget during rendering. CLI JSON
embeds a bounded candidate; channel/origin/cookie/bearer rules remain distinct.
HTTP owns one shared Manager reservation through output and borrows it into the
one-worker owner boundary. Final post-render admission rechecks that exact live
owner and session, including on policy errors. Candidate review never persists
its submitted catalog or grants later apply authority.

Focused developer tests exercise enrollment1 → startup2 → private in-memory
HTTP CLI login → current → private-A creation review → logout, plus the actual
offline CLI helper's authenticate → startup7→8 → current/review → cleanup path.
Malformed credentials or an input error on the complete secret frame cause
no owner attempt/write. The command refuses pipes, other nonregular inputs and
out-of-bounds candidate files. An unconfirmed logout reports cleanup uncertainty
even after an earlier startup refusal. Tests cover permanent-lock
contention, initial provenance, appeared-state preservation, browser forms/CSRF,
foreign/released/class-mismatched reservations, fifteen existing shared slots
plus one HTTP slot, late logout/retirement, stale/oversize bodies and short/panic
output. Existing independent literal files stay unchanged. Product Preview
comparison is differential coverage, not a new independent oracle.

The independent twelve-case contract was frozen before this increment's Go in
`6eb32d7`; the separately reviewed offline-CLI/endpoint boundary and four additional
conditions precede local CLI Go in `ef46979`. Review is supplied-content only:
the reviewer has no executor and verifies no files/hashes/check execution.

The offline CLI refuses an already canceled invocation before bootstrap or secret
input and checks cancellation between fragmented secret reads. Observed
cancellation withholds authentication and owner startup. Existing logout and
owner retirement remain mandatory after a session or owner has been acquired.

The 25-second invocation context supplies checkpoints; it does not prove blocking
stdin/filesystem/entropy/stdout calls finish in25 seconds. Uncertain I/O is never
abandoned or refunded on deadline.

Real files are synthetic Mac fixtures scoped to each test. Full enrollment
success explicitly projects UID-0 root facts **and stable target directory-link
facts**. Actual Mac no-follow/flock/write/fsync/rename/readback operations are
exercised. The original APFS fixture observed a directory link-count change
after rename and reported commit unknown. The pre-rename input check now
detects that same change after creation and leaves only the staged file.
The unprojected test still requires refusal when the link count changes.
This qualifies neither
APFS/OpenBSD durability, protected native ancestry, native link-count semantics,
crash/power-loss behavior nor the strict **134217727-byte** process maximum.

The [management faults](../../internal/adminauth/enrollment_files_darwin_test.go)
and [publication faults](../../internal/adminauth/publisher_initial_darwin_test.go)
exercise same-length write corruption, inconsistent second reads, uncertain
reader close and same-content file replacement. Before rename, require absent
state, retained next, no retry and lock retention on unknown reader cleanup.
After ledger rename, replacing the held management checkpoint must leave
the ledger on disk with an unknown outcome. The command tests inject short
and failed status writes into each output helper without running the installer.

Default network CLI and an operational listener remain withheld: numeric loopback
does not authenticate a server, and optional appliance-peer HTTPS ADR0003 does
not select management TLS/SSH/IPC identity or key custody. The HTTP protocol
client exists only in a private Darwin in-memory test file; missing transport
refuses without default/proxy/socket fallback. An unexecuted HTTPS prototype is
preserved outside Git as unadopted evidence, not a selected architecture.

The next qualification fixture must be a separately authorized disposable
OpenBSD instance with the exact protected UID/paths/lock/policy/manual catalog,
public synthetic administrator pattern and retained I/O/cleanup evidence. No
root-store changes, real credentials, daemon/DNS changes or network exposure are
needed for the current developer checks. A future verified-listener fixture must
first pin server identity, credential ownership and bounded connection cleanup;
it cannot imply production trust from an in-memory exchange.

The one-shot inherited-channel publisher architecture is now approved for
source implementation. The [connected transaction core](publisher-source.md)
uses these real management stores and shared authentication; the positive native
launch/command/query adapters and qualification remain incomplete. Remaining
before a record can resolve: native storage/RSS, installed caller/profile,
reload settlement, apply/query, recovery and stability acceptance. Browser
listener/server identity remains separately unavailable. Unannounced
VM rollback/live cloning remain unsupported. No actual recovery/fencing, live
credential/security operation, native DNS or deployment occurs.
