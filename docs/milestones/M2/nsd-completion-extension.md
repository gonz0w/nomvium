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
and check generation/phase. Terminal failure is sticky. Old forks cannot advance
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
Do not kill serving workers, replay, roll back or revive failure from later data.

The independent [preimplementation cases](../../../internal/adminauth/testdata/nsd-completion-independent.json)
cover actual input binding, admission, ready/reap order, every failure, generation
reuse and interprocess snapshots. Source builds and focused tests exercise actual
patched implementation; they cannot create native runtime qualification.
