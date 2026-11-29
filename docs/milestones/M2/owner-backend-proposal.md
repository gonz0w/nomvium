# O-BACKEND/1: bounded intended-state owner and review bridge proposal

Status: **Checkpoint/cold-recovery direction adopted for scoped source work;
physical storage/current-owner source implemented in the operator review draft;
native qualification and operational activation remain absent.**
2026-10-21. Future publisher architecture remains proposed.
Continues the [adopted logical semantics](owner-state-semantics.md), selected
model A and [R-M03](manual-admission-EDD.md). Refs #63/#64/#65/#66.
The maintainer approved the checkpoint/cold-recovery direction at12:16:56UTC
in reply `Sentinel_3efbad34df908191b9dc60e075200563` to question
`Sentinel_23267020af98819187be0aa203f1e994` at11:55:21UTC. This permits scoped
source implementation after exact contract/test freeze, not actual fencing,
native DNS, credential/security changes, activation or deployment. The proposed
publisher channel/policy/durable-fence architecture is not adopted by that reply.
The first [checkpoint source contract](checkpoint-source-contract.md) remains
effect-free. The later [operator source integration](operator-review-source-contract.md) binds
explicit initial provenance and the real file-backed review owner; this paper
itself supplies no runtime/native acceptance. No
store, account, policy, IPC endpoint, credential, native operation or deployment
is created. Draft219 and all native/resource/security holds remain unchanged.

## Recommendation and exact outcome

Keep the serialized intended-state owner **inside the existing unprivileged Go
management process**, sharing its one A-BOOT Manager. Use a bounded canonical
checkpoint file, standard-library code and one permanent advisory lock file.
The first authoritative review bridge uses private in-process handles, so its
final owner and session checks can share one explicit lock order. Do not add a
database, owner daemon, broker, remote service or second authentication manager.
DNS serving remains independent of management. A later native publisher remains
a distinct independently authorized privilege boundary, never an HTTP callback.

Recommend an inherited private AF_UNIX socketpair for that later local publisher
boundary, with exact launch lineage and typed bounded messages. This is a local
proposal; [the accepted HTTPS/JSON ADR](../../adr/0003-appliance-peer-https-json.md)
continues to govern optional appliance peers. Neither profile provisions a peer
or creates a listener. The positive publisher protocol is not implemented here.

For restore/clone recovery, recommend an **operator-fenced cold recovery profile**:
prove the old instance cannot publish, enroll a new incarnation recorded outside
the restored/cloned image, and reconcile native state before resuming. Transparent
live clone/snapshot resume is unsupported in this profile. Local state alone
cannot detect an unannounced whole-image rollback. The maintainer accepted that
operating profile for source work; actual qualification remains absent. Do not treat the
accepted old-verifier rollback limitation as publication-generation permission.

| Recommended arrangement | Practical alternative and consequence |
|---|---|
| One bounded checkpoint, co-located intended-state owner and direct review bridge | An embedded transactional database and/or separate owner process may suit larger future state or stronger process isolation, but adds dependency/build/recovery or distributed final-admission work. Neither supplies whole-image anti-rollback. The current bounded catalog needs neither added component. |
| Private inherited channel for a later local native publisher | A protected listening Unix socket permits reconnection, but then needs a separate current-instance authentication/replacement protocol. A UID or pathname alone does not identify the active management instance. |
| Explicit operator-fenced cold restore/clone | A nonrollbackable external witness can support automated fencing only after its own design and qualification; its unavailability would block ownership/publication. This adds an ongoing trust and availability dependency beyond the standalone profile. |

## Requirements and trust boundary

| ID | Required result |
|---|---|
| O-STATE | One coherent committed checkpoint binds intended catalog, independently configured assignment-policy digest, incarnation/generation, pending intent and historical native acknowledgement. Native observation remains distinct. |
| O-LIFE | Exactly one active owner cell and one serialized store operation; copied handles share retirement and cannot reopen/reinitialize. No queued unbounded work or timeout refund. |
| O-REVIEW | Real current state and assignments feed R-M03; exact owner and session are rechecked together before admitting detached review bytes. Success is never an apply capability. |
| O-CALLER | Management owns no native command authority. A future publisher authenticates its exact launch channel and independent operation/namespace policy; no caller-supplied principal, UID, PID or successful review grants that right. |
| O-FAIL | Failed/uncertain native publication preserves committed intent and blocks ordinary changes/reviews until separate recovery resolves it. No blind retry or silent rollback. |
| O-LINEAGE | Restart/crash and explicit restore/clone have distinct rules; local counters/checksums are not whole-image anti-rollback. No generation wrap or silent reuse of an exposed stamp. |
| O-BOUND | Existing 64-KiB catalog, eight zones, 256 records and 256-KiB review caps remain. Process maximum stays **134217727 bytes**; source storage caps prove no RSS or native completion bound. |

The management process is trusted for model-A authentication and intended-state
integrity. Co-location adds no isolation from management compromise; such a
compromise can affect management-owned state/verifier and attempt actions within
its granted scope. The independent native publisher must still deny operations
outside its own policy. Host root, kernel and the qualified local filesystem are
trusted. No claim protects against a malicious host administrator.

Recommend a startup-only root-controlled assignment policy at the fixed name
`/etc/nomvium/owner.policy`, with protected root-owned ancestors, regular
single-link file, root ownership, read-only access for the configured management
role and no group/world write. Exact UID/GID/mode/path codec validation belongs
in the reviewed source contract; no account/group name or actual file is created.
The policy names one principal, the A-BOOT policy reference, explicit existing
zone IDs with their exact canonical names/kinds, assignment set and incarnation.
Require those independently held namespace bindings to match the catalog;
an ID cannot silently designate a different zone. The policy grants review
scope only, not native publication or zone creation/rebinding.
Its identifiers retain R-M03 syntax and its total input cap is 8192 bytes.

Load it independently of `admin.verifier` and the writable checkpoint. Match its
principal/reference to the ready Bootstrap, and require every assigned zone in
the current catalog. A verifier label or writable checkpoint cannot add scope.
Changing this policy requires local replacement and a fresh management instance;
no in-process reload. A later publisher has independently held native policy,
not an assignment list accepted from this file's management caller.

## Physical storage and atomic commitment

Recommend fixed names in the existing protected A-BOOT private directory
`/var/db/nomvium-management`: `owner.state`, `owner.next`, `owner.lock`.
Reuse A-BOOT's immutable protected-ancestry assumptions, nonzero management UID,
0700 private directory and regular same-UID 0600 single-link leaves. No request,
environment variable or working directory chooses a path. Do not claim the
current Go syscall package provides descriptor-relative open merely because
OpenBSD has renameat. Exact adapter/race checks must be reviewed before source.

One versioned closed-format canonical checkpoint contains embedded R-M01
canonical intended and last-acknowledged catalogs (each at most 65536 bytes),
their exact revisions, root-policy digest, incarnation, nonzero uint64 generation,
phase, at most one pending publication intent and one historical native receipt.
Absent historical acknowledgement is explicit, never an empty healthy catalog.
Pending intent retains attempted generation, exact intended/base-ack revisions
and fixed operation/zone identity. No raw native output or credential is stored.
Reserve at most 16384 bytes for intent/receipt and 8192 for other metadata;
cap the whole encoded checkpoint, including framing/digest, at 196608 bytes.
Catalogs are embedded canonical values, not multiply escaped JSON strings.
Exact member/byte encoding and independent literals are frozen before coding.

Use one checksum over the complete versioned payload to detect corruption and
require revisions to recompute correctly. A checksum is not authenticity or an
anti-rollback anchor. No append-only journal, growing operation table or search
for the newest filename is introduced. Existing `owner.next` after failure is
uncommitted evidence, not an alternate authoritative snapshot. Preserve it for
classified recovery; do not silently delete/promote it or search backup files.

Commit sequence, for the sole operation owner:

1. Under the owner gate, require active/appropriate phase, exact current stamp,
   scope and no other store operation. Reserve one operation and mark Busy;
   this is the **durable-write admission point**. Retire before it forbids the
   write. Retire/cancellation after it cannot retract admitted I/O or imply that
   durable state stayed unchanged. Retain the reservation/lifetime through the
   terminal I/O and cleanup outcome; release the gate before filesystem I/O.
   Other normal owner work refuses.
2. Prepare the entire bounded replacement including next generation and all
   associated intent/catalog/policy/receipt fields. Validate and encode first.
   Open the fixed new leaf exclusively without symlink following; preexisting or
   substituted entries refuse. Fully write with finite byte/call bounds; short
   writes/errors cannot be called a committed state.
3. Fsync the held replacement, close it successfully once, rename on the same
   filesystem over `owner.state`, then fsync the held private directory. Verify
   the resulting named/held file identity and exact encoded digest using the
   separately reviewed adapter. After the whole sequence and cleanup succeed,
   reacquire the gate and require the same still-active admission before any
   Ready/view/native exposure. Retire after admission prevents that exposure
   even if disk commitment succeeded; retain the committed-but-retired outcome
   without reactivating the cell or undoing disk state. No native call or exposed
   stamp may precede the durable commitment point and final active check.
4. Any I/O/close/sync/rename/identity error becomes unavailable/commit-uncertain
   as applicable; retain lifetime/reservations until actual I/O/cleanup is known.
   No repeated close on an uncertain numeric descriptor and no same-process
   restart/alternate-file fallback. Preserve evidence. A lost response after
   commitment means delivery uncertain, not unchanged state.

These are proposed ordering obligations, not a durability result. Qualify exact
OpenBSD filesystem, directory-fsync, storage/cache and crash/power-loss behavior.
Unsupported directory sync or unproved durability blocks adoption of the physical
adapter; it does not authorize ignoring that step. Atomic replacement of this
one checkpoint never makes multiple DNS daemons/caches atomic.

Generation advances without wrap on every exposed state transition, startup
epoch and policy transition, even if the catalog revision is unchanged. A future
native attempt commits desired+pending intent+its new generation together before
dispatch. Its completion/recovery commits another generation and keeps the
attempt's identity in the historical receipt. No exposed/committed native attempt
generation is reused. Internal unexposed preparation is not an issued stamp;
uncertain commit cannot dispatch or issue a success until recovery classifies it.
At uint64 exhaustion, refuse and require a separately fenced new incarnation.

## Exclusive lifetime and current review bridge

Open `owner.lock` without following symlinks, validate its held/name identity and
take nonblocking exclusive flock before loading state. Never unlink, rename or
recreate that lock inode while any owner may exist. No lock upgrade, inherited
duplicate, child export or second factory. Advisory locking only coordinates
cooperating owners; permissions and qualified launch/descriptor provenance remain
necessary. A stale PID file, successful lock open or socket EOF proves no such
lifetime. Kernel release after process death is distinct from a source Stop flag.

Startup is one attempt per management process. Start from the ready A-BOOT
singleton, validate policy/checkpoint/lock, and durably advance the startup
generation before exposing an opaque owner handle. Handle copies alias one
private active cell. Missing/corrupt state, mismatch, lock failure or uncertain
cleanup keeps owner review unavailable; auth-only status may still report only
authentication. No constructor can use a request catalog as current state.

Ready means review-ready committed intent only, never healthy/current native DNS.
An absent native acknowledgement stays absent. Initial checkpoint seeding needs a
locally authorized bounded catalog with trusted namespace/provenance, matched to
the independent policy; no default empty catalog or request/observation adoption.
The seed/import adapter and its independent literal/source/native checks remain
prerequisites before a production owner constructor, not a provider supplied here.

Retire marks that cell inactive under its gate before new work. Existing pure
review computation may finish but cannot pass final admission. Retain the lock
and operation lifetime while any owned I/O/native attempt or cleanup is unknown;
deadline/cancellation never releases it. Release is allowed only after ownership
is drained. In never-paired review-only mode there is no publication capability
to retire; release establishes no native-writer exclusion. Once a publisher is
paired, its old-caller retirement must additionally be proved before replacement.
No positive publication/replacement proof is fabricated while it is absent.

Review-only bridge sequence (no new route or wire API yet):

1. Retain A-HTTP's exact browser/CLI envelope, shared work slots, CSRF and auth
   Context. Obtain principal from that Context, not an argument claiming identity.
2. Reserve at most one owner review worker with immediate busy refusal/no queue.
   Under the owner gate, require active Ready and take its immutable current
   catalog, exact stamp and independently loaded policy mapping. Construct R-M03
   only from those facts. Retain a private handle identity, not just copied fields.
3. Outside the gate, call R-M03 with the expected stamp/candidate revision and
   preserve its exact error order, full external context and both-zone checks.
   Keep the 256-KiB result cap; no partial or trimmed successful review.
4. Before response admission, reacquire owner gate and require the same active
   cell, Ready phase, generation/revision and policy identity. While holding it,
   call the exact Bootstrap Manager's `Admit(context, false)`. The fixed lock
   order is owner then auth; no path may hold auth while acquiring owner. This
   does no filesystem, entropy or transport I/O; retain A-CORE clock limitations.
   Stale/wrong-manager/logged-out/expired/poisoned contexts refuse and discard
   the result. No current public API is changed by this proposal.
5. The successful final auth check while the owner gate is held is the joint
   response-admission point. Later logout/retirement cannot retract admitted
   bytes. Unlock before bounded response writes; no shared lock covers I/O.
   Release the one worker exactly once. Review data/stamp is never an apply token.

Snapshot fields alone do not establish current lifetime. Old handle, same-content
ABA, wrong manager, stale assignment policy and a result computed before retire
all fail final admission. Browser/CLI session classes and budgets remain distinct
and shared exactly as before; this bridge introduces no idle renewal or new login.

## Future publication caller and native failure

Recommend one non-listening inherited AF_UNIX SOCK_STREAM pair from trusted local
launch construction to bind this exact owner instance to its future publisher.
No PID/path/UID string, loopback address, peer certificate, bearer review or
reconnect authenticates that instance. Exact endpoint inheritance, duplicate
closure, close-on-exec/fork behavior, privilege separation and non-export must be
proved; a socketpair by itself proves none of those process facts.

Use one operation in flight, no queue/reconnect/retry, strict versioned
length-prefixed closed messages: maximum request 73728 bytes (catalog+metadata),
fixed classified receipt at most 4096 bytes, no FD passing/unknown ancillary data,
wrapping sequence or caller-selected commands/paths. Auth secrets, verifier,
cookie, session and CSRF never cross. Actual codec/operations/deadlines require
their scoped EDD/TDD before implementation; these are recommended caps, not an
adopted native API. The publisher independently binds channel/active generation,
operation and namespace rights from protected native policy and fences stale or
replayed generations. Its durable replay watermark, replacement/fencing protocol
and native postconditions remain a necessary separate design, not solved by the
management checkpoint or claimed here as implemented.

Before dispatch, commit intended candidate and Pending intent durably; keep last
acknowledgement historical. Known native refusal may follow earlier successful
steps; lost reply/process failure can leave outcome unknown. Both preserve intent
and enter RecoveryRequired, blocking ordinary review/change/native retry. A
success requires candidate-specific validated native postconditions and a durable
completion checkpoint; lost completion commitment also requires recovery.

Recovery is a separate trusted local operator mode, with normal bridge disabled,
real caller authorization and old-writer fencing. Reobserve native state; either
finish the retained intended generation using an explicitly authorized recovery
plan or commit a separately authorized corrective intent preserving provenance.
Do not overwrite desired with observations, restore an old last-ack snapshot as
if current, or clear Pending from a management session/Boolean. A policy change
similarly requires the old owner retired, local authorized state-policy migration,
generation advancement and fresh sessions; preserve pending/native uncertainty.
Exact recovery CLI/native effects are prerequisites for a later implementation,
not an operation provided by this review-only proposal.

## Restart, restore and clone profile: the actual major choice

Ordinary restart reads the one coherent checkpoint and advances its generation
under the lifetime lock. Pending state remains RecoveryRequired. This assumes
that acknowledged durable state was not rolled back and that no outside writer
replaced it; it is not automatic snapshot-rollback detection.

For an explicit restore/clone, require the operator to:

1. Prove the old instance and its publisher cannot write, through separately
   authorized fencing. A stop request, vanished management socket or PID check
   is insufficient. If old-instance exclusion is uncertain, remain unavailable.
2. Record a fresh unique R-M03-compatible incarnation in a nonsecret operator
   inventory outside the restored/cloned image and its backup set. This is an
   external operational trust record, not a secret or an Aervium dependency.
   Do not accept an image's old incarnation as a new enrollment. No ID is
   generated or enrolled during this source/design work.
3. Locally bind the protected policy and imported intended checkpoint to that
   incarnation, with a new nonzero counter. Import historical acknowledgements
   as historical and pending state as unresolved. Validate current assignments,
   provenance and actual native state before separately authorizing readiness.
4. Start a fresh management epoch and require fresh native caller pairing before
   any later publication. An old verifier may restore its old secret as already
   accepted; that never authenticates old owner/generation or native caller rights.

An unannounced whole-VM rollback/live clone can also restore policy, lock, RNG
and counters. No proposed local checksum, lock, random ID or file comparison can
prove its absence. The recommended profile explicitly excludes that case rather
than claiming it safe. If transparent resume or autonomous clone exclusion is a
requirement, use an independently nonrollbackable external witness/fencing owner
or qualified hardware anchor; that adds availability, enrollment and security
architecture and needs its own decision. Do not silently add such a service.

## Proof obligations and implementation boundary

| Gate | Required independent evidence before its dependent capability |
|---|---|
| O-PURE | Freeze exact private checkpoint codec/state transitions and independent literal expected bytes/digests/failures before source; generation exhaustion, policy mismatch, missing ack, same-content ABA and every cap/cap+1. |
| O-FS | Owned synthetic error/crash injection at every open/write/short-write/sync/close/rename/directory-sync/readback boundary; old or new complete tuple only, no mixed catalog/policy/generation/intent. Lost acknowledgement never reported unchanged. |
| O-NATIVE-FS | Exact held-file ancestry/mode/link/identity races, permanent lock competition/duplication, directory-sync and crash/power-loss durability on the selected OpenBSD filesystem. No portable pass substitutes. |
| O-REVIEW-TEST | Wrong Manager/context/class, session expiry/logout/clock poison during computation, retire or policy/generation change before final admission, both lock orderings, no I/O under joint gate, worker/output caps and detached-copy mutation. Preserve R-M03 precedence and protected context. |
| O-PUBLISH | Separate reviewed native caller/privilege/IPC/durable-fence and recovery design; spoofed/replayed/wrong-channel/cross-generation messages, partial-forward/reverse effects, lost receipts and fresh old-writer-excluded replacement. No positive native publication bridge until this passes; an effect-free current-owner review bridge has its own storage/lifetime/auth/resource gates. |
| O-RESTORE | Adopt the concrete operating profile, prove old-writer exclusion and external inventory handling on explicit restore/clone; negative unannounced rollback must be reported unsupported/unproved, not a passing anti-rollback case. |
| O-RESOURCE | One operation/review worker, fixed file/frame/catalog/review caps and no unbounded history; measure actual whole-process lifetime/cleanup/RSS under134217727 bytes, including old/new snapshots and runtime/native integration. |

Routine engineering within an accepted profile: exact closed codec, deterministic
encoding, fixed-name adapter operations, bounds, enum/errors, lock order and fault
injection. Independent review must still freeze those details before source.
The maintainer selected the checkpoint/cold-recovery source direction, including
its unsupported unannounced rollback/live-clone limitation. Exact source contracts
and independent literals still precede implementation. No external witness or
future native publisher authority is selected or qualified by that adoption.

The first finite source slice is a pure bounded checkpoint codec
and transition core with synthetic fixtures, not filesystem mutation or a positive
provider. Then qualify the actual storage/lifetime adapter and review bridge;
native publication remains separate. No new feature is manufactured while its
authority/proof prerequisite is absent.

Primary limits reviewed 2026-10-21:
[flock(2)](https://man.openbsd.org/OpenBSD-7.9/flock.2) is advisory and duplicate/
fork references share a lock;
[rename(2)](https://man.openbsd.org/OpenBSD-7.9/rename.2) specifies same-filesystem
replacement/name continuity, not this whole durability protocol;
[fsync(2)](https://man.openbsd.org/OpenBSD-7.9/fsync.2) reports possible partial
on-disk state on EIO and unsupported synchronization can fail;
[socketpair(2)](https://man.openbsd.org/OpenBSD-7.9/socketpair.2) creates connected
unnamed endpoints and supports descriptor flags, not authenticated process lineage.
All further guarantees above are proposed engineering obligations/inferences;
no native operation or recovery exercise was run to establish them.
