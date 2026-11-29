# Appliance-local NSD completion extension

Adopted for source implementation at2026-10-21 18:14:15 UTC, user reply
Sentinel_1a65d52c71dc81919a5ffa26b30b2dd9 to
Sentinel_1f7ecde04f508191a8fee466d0b0c3b3. This adds no upstream contact,
native DNS/process/signal operation, credential/security change or deployment.
P/M stay refusing until complete native acceptance. The memory cap is unchanged.

Patch only the retained NSD4.15.2 release, archive SHA-256
`bb4d57753c2cc2a641c92dab1021016d25fb4b972920bf4f0bbb8c40c1a9cce2`.
Track every original/postimage and build input. A host build/unit test is not
OpenBSD execution or equivalence to the installed NSD binary.

The first profile is one enrolled ordinary primary zone and one serving worker,
with no secondary/catalog/IXFR, verifier, dnstap or autonomous configuration/data
writer. Admission must check these facts; no settings are changed to assume them.
Use the existing protected NSD control path with fixed begin/status operations,
binding zone, nonsecret durable attempt, expected SOA and full zone-byte digest.
Begin requires idle reload gates and an empty task queue; one task, no replay.
Mode entry refuses competing ordinary mutations; unexpected internal reload/work
poisons completion instead of silently altering the generation.

Capture the bounded complete zone bytes once, then parse that same immutable
buffer, not a separately reopened/prehashed path. Reject includes and parser
errors; bind the installed DB's SOA. Bypass unchanged-mtime/cached-DB shortcuts
for this request. The installed exclusion window and independent P readback still
apply. A partial load may change serving state; failure never promises rollback.

Use one bounded internal shared record for the actual NSD fork family. Xfrd is
the only request/metadata writer; the reload main is the only parse/retirement
writer. Publish immutable attempt metadata before phase release; readers acquire
and check generation/phase. Transition APIs verify the actual request/parse
writer PID. Terminal failure is sticky. Old forks cannot advance
another generation. Serving workers do not retain writable record access; their
ready indication travels on their actual existing parent IPC channel after
listener/event setup, bound to the new PID/descriptor generation.

Snapshot old worker/main identities before any reaping/auto-reap window. Record
exact terminal wait receipts at every consuming wait path before deleting PID
records; EOF, stopped/zero status, fork success and PID absence are insufficient.
Remove the SIGCHLD-ignore window for this owned profile. Require new-worker
readiness, exact old-worker and old-main reaps, successful exact parse and final
xfrd queue quiescence before DONE for the matching tuple. Retirement timeout or
quit-sync EOF/read error is FAILED, with possibly mixed/unknown serving state.
Xfrd records the generation at actual dispatch; the owned completion frame carries
command, actual main PID and that generation. Validate the full bounded frame
against both dispatch and shared state before any legacy DONE processing. Partial,
stale or failed frames poison and quarantine IPC event reads, retaining ownership.
Use one nonblocking bounded write and a fixed absolute two-second frame-read
window; do not accept a legacy untagged message for the current generation.
Do not kill serving workers, replay, roll back or revive failure from later data.

The independent [preimplementation cases](../../../internal/adminauth/testdata/nsd-completion-independent.json)
cover actual input binding, admission, ready/reap order, every failure, generation
reuse and interprocess snapshots. Source builds and focused tests exercise actual
patched implementation; they cannot create native runtime qualification.

## Connected publisher control contract

Replace the generic reload step with one `nomvium_begin` for the actual held
root reservation. Derive a nonsecret SHA-256 attempt identifier from a domain
separator and the canonical durable incarnation, policy digest, epoch, pending
generation, pending serial and pending zone digest. It is a binding, not a secret
or an independent replay authority; the durable root ledger remains authoritative.
Cold restore/clone restrictions remain unchanged.

Capture at most512 stdout bytes from the exact owned `nsd-control` child using
an actual deadline-aware file pipe, without an I/O copier or unbounded goroutine.
Require a canonical `nomvium1 queued` acknowledgement with the complete tuple,
then canonical matching status lines containing
`nomvium1`, `pending` or `done`, zone, decimal SOA, digest and attempt, separated
by single spaces and terminated by one newline. Every helper requires actual
terminal and cleanup proof before proceeding. Refuse malformed/oversized/empty
output, error responses, wrong tuple, uncertain cleanup or expired pending work;
none may reach resolver flush, DNS queries or completion sealing.

Bound the source poll loop to64 status children,200ms spacing and an overall
twelve-second window capped by the invocation deadline. These are provisional
source bounds requiring native timing/resource qualification. A private installed
completion capability must separately qualify the actual patched daemon, its
control endpoint, fixed configuration, image lineage and fork/queue protocol.
No parsed line, policy, timer, helper exit or point DNS answer creates it. No
production capability issuer or enabled installed entrypoint is added here.
