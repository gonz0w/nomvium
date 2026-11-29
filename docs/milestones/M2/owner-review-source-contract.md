# O-REVIEW/1: connected durable startup and authenticated review

Scoped PRD/EDD/Test Design for the approved checkpoint/cold-recovery direction.
The useful source outcome is one connected path from protected existing state,
through an exclusive durable startup, to current-intent retrieval and R-M03
candidate review using the **same** A-BOOT Manager. It is never DNS publication.
No default catalog, observed-state adoption, request-supplied owner or seed is
accepted. The later [O-OPERATOR/1](operator-review-source-contract.md) authorization adds
explicit manual-only initial enrollment, fixed startup/application constructors,
record routes and a local offline CLI. Native qualification remains mandatory
before activation; no listener/server trust architecture is supplied. The private source integration is exercised on retained newly
created synthetic files; it is an actual filesystem adapter, not a storage model.

## Protected input and bounds

Production names are fixed: `/etc/nomvium/owner.policy` and the existing A-BOOT
private directory's `owner.lock`, `owner.state`, `owner.next`. Nonzero management
UID, root-owned non-group/world-writable ancestors, same-UID 0700 private directory,
same-UID 0600 single-link regular state/lock are mandatory. Policy is root-owned
0644 single-link regular (contains no secret); lock is existing and empty. State
is 1..196608 bytes; policy is 1..8192. Reject special mode bits, symlinks, changed
held/named facts and preexisting next. No creation of ancestors, lock or seed.

Policy is exact LF-terminated ASCII: `nomvium-owner-policy-v1`, then
`principal=<id>`, `reference=<id>`, `incarnation=<id>`, then 1..8
`zone=<id>\t<canonical-name>\t<kind>` lines in increasing ID order. IDs use A-CORE
syntax. Zone names/kinds use R-M01 validation. This initial single-administrator
profile requires the entire intended catalog's zone bindings to equal the
policy's assigned bindings; it exposes no unassigned namespace. External records
inside those zones retain R-M03 protection. Principal/reference must match the
ready Bootstrap; incarnation and SHA-256 of exact policy bytes must match O-CP.
Historical acknowledgements remain historical and need not share current names.
Pending/RecoveryRequired state refuses ordinary startup review without writing,
clearing intent or claiming recovery. Max generation refuses before disk writes.

Reuse full A-BOOT metadata facts (excluding atime). Fixed full-path no-follow
lookups under protected ancestry are **not** descriptor-relative lookup, atomic
snapshots or defenses against root, malicious same-UID, ACL/mount changes or ABA.
Policy replacement requires stopped management. Double bounded reads and final
held/named comparisons detect observed changes only.

## One lifetime and atomic startup

One private startup cell attempts once; concurrent start/current refuses Busy;
failure/retirement cannot reset it. Open and nonblocking-exclusive-flock the
permanent lock before loading checkpoint data. Never unlink/recreate/explicitly
unlock/duplicate/export it. Keep it through all owned work. Handle copies alias
the same cell. No public factory takes paths, policy, catalog or callbacks.

Parse existing O-CP, bind policy, stage exactly generation+1 and prepare the full
replacement. Under the owner gate admit one durable write only if still active.
Retirement before admission prevents creation; afterward it cannot retract I/O.
Outside the gate: close the old state once; exclusive-create next 0600 with
no-follow; one exact bounded write (short/error refuses, no retry); fsync; close
once; rename next over state; fsync the held private directory; reopen and double
read back exact staged bytes and validate held/named identities. Compare protected
nodes unchanged; private-directory identity/ownership/mode/links/flags/generation
must remain, excluding size/timestamps changed by our create/rename. Close all
startup descriptors except lock successfully before exposing Ready. Refuse
exposure after retirement even if disk commitment succeeded. No rollback/delete,
next promotion, alternate file, retry or native call on failure.

Every close is attempted exactly once. An uncertain non-lock close keeps the
known lock held and startup unavailable; never retry the numeric descriptor or
claim reclamation. Close lock last only after every other operation/descriptor
is known terminal. An uncertain lock close poisons lifetime; no same-process
restart. Retire first revokes admission, then drains one owned review; release
lock only after drain. No timeout refunds resources or proves reaping. This
never-paired review lifetime proves nothing about a future native publisher.

## Joint current/review admission

The owner stores only privately bound immutable catalog, assignments and stamp.
Current returns detached canonical R-M01 bytes and its exact committed stamp.
Review takes an expected stamp and candidate Draft and returns complete R-M03
review bytes; it neither persists the candidate nor grants apply authority.

Under owner gate require Ready/active, reserve one owner worker (no queue), then
authenticate through this exact Bootstrap Manager and claim its existing shared
authenticated-work budget. The shared budget exists independently of HTTP
handler construction. Run pure export/review outside locks, retaining the owner
worker and shared reservation. Reacquire owner gate, require same active cell and
snapshot, call this exact Manager's `Admit(context,false)` while holding owner
gate. That is the joint response-admission point, including for policy errors.
Logout/expiry/poison/retire before it discards output; later revocation cannot
retract admitted detached historical bytes. No idle refresh. Lock order owner
then auth only; no I/O/entropy under owner gate. Release both reservations once.
Transport route/body/response contracts and minimal service/CLI wiring remain in
this same draft capability, not another model campaign. Existing A-HTTP small
login-body limits must not be reused for 64-KiB candidates/256-KiB complete reviews.
Future HTTP dispatch must transfer its exact private held Manager reservation
into owner work rather than acquire a nested second slot. No such route is wired
by this source batch; the public Current/Review methods claim one slot directly.

## Focused acceptance obligations

Freeze independent expected cases before Go implementation: policy/Bootstrap/
incarnation/digest/zone mismatch; wrong roles/links/changed metadata; missing
state/lock, lock contention and stale next; invalid/pending/max checkpoint; every
read/write/fsync/close/rename/readback failure; short read/write; exact generation
advance and preserved historical ack; retirement before/after write admission;
one startup, one worker, copied handles; wrong Manager, logout/expiry/poison at
final admission; stale expected stamp and external-record protection; shared
authenticated budget across handlers and owner; detached outputs. Newly retained
real-file fixtures verify actual flock contention, atomic replacement/readback,
generation restart and no candidate persistence. Portable race/vet/full verify,
OpenBSD compile and independent source review are required source checks. They
establish neither native durability/crash safety nor the 134217727-byte RSS cap.
Native filesystem/seed-provenance/enrollment, transport/CLI integration, publisher
authentication/fencing/backend and the full DNS apply/query/stability gates remain.
