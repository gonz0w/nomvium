# P-AQ/1: first real A-record apply and independent query

Status: **Architecture adopted for scoped source implementation only**, by
Sentinel_213fe79153bc8191bb1764740d114f66 at2026-10-21 16:04:36 UTC. See
[P-SOURCE/1](publisher-source-contract.md). Native acceptance remains unqualified. Continues the approved
[serialized owner](owner-state-semantics.md), checkpoint/cold-recovery profile
and [operator source](operator-review-source-contract.md). Refs #63/#64/#65/#66.
The approved direction is a one-shot privileged publisher, inherited private
channel and root policy/replay ledger. No native execution, credential/security
change, service activation or deployment is authorized.

## Decision requested

For scoped source implementation, select the existing **NSD authority with an
unchanged Unbound private-zone stub** as the first candidate, and use a **one-shot
root-trusted foreground publisher/launcher**. It launches one unprivileged
management child over a non-listening inherited AF_UNIX stream socketpair and
owns a separate protected native replay/session checkpoint. Permit one manual
A-record addition/replacement in one pre-enrolled private forward zone per
invocation. Keep native operation, deployment and release acceptance held.

This is the consequential adoption: a new privileged publication boundary,
launch/channel authority and independent durable fence. It is not implied by the
administrator secret, management checkpoint, review output, socketpair primitive
or prior cold-recovery approval. Its cost is a root invocation per apply, a small
root-trusted component, an extra bounded native checkpoint, and possible operator
recovery/outage of **changes** after uncertain failure. It adds no setuid binary
or standing privileged service; actual root invocation remains separately held. DNS daemons remain separate
and continue serving their last loaded state while management is absent.

The first workflow is offline CLI apply; it requires the management lock free
and never stops a daemon to obtain it. It need not wait for browser/listener TLS
identity. Browser apply, DHCP, external records, PTR/multi-zone transactions and
signed-zone updates are outside this first capability.

Practical alternative: keep a privileged publisher running behind a protected
Unix listener. That avoids root launch per change and better accommodates a
long-lived management service, but needs a new listening privilege boundary,
current-instance authentication, reconnection and replacement protocol. A UID or
pathname cannot supply those semantics. Do not add that infrastructure implicitly.

## Existing backend evidence and its limits

Reuse M1's separate NSD private authority, fixed non-fallback Unbound stub,
pre-publication native zone checking, served-SOA/A observations, scoped cache
reconciliation and independent wire checkers. Do not transplant its shell
publisher: `cp/mv/reload` research lacks product durability, caller authority and
replay/replacement ownership. Resolver reload is not part of record publication.

The retained [native results](../../testing/native-lab.md#record-collisions-and-replacement-recovery)
include a 21-phase collision/replacement run with 3,851 queries/zero errors and
432 typed observations. The [drain analysis](../../testing/native-lab.md#nsd-publication-and-drain-research)
also has narrowly successful complete-answer cases. Earlier partial-frame EOFs,
unexpected resolver SERVFAIL, continuity/resource/native bootstrap gates and
production backend adoption remain unresolved. No result is relabeled or rerun
by this proposal. NSD is a **source target**, not a qualified serving decision;
if it cannot pass unchanged requirements, fix it or revisit the backend.

Official OpenBSD7.9 manuals support the limited tools: [nsd-checkzone](https://man.openbsd.org/OpenBSD-7.9/nsd-checkzone.8)
validates zone syntax, [nsd-control reload](https://man.openbsd.org/OpenBSD-7.9/nsd-control.8)
loads the selected zone, and [unbound-control flush_zone](https://man.openbsd.org/OpenBSD-7.9/unbound-control.8)
removes cached information below the selected name. Reload acknowledgement alone
is not a served-generation proof; native validation alone is not policy safety.
The existing [collision research](../../testing/native-lab.md#record-collisions-and-replacement-recovery)
already demonstrates native acceptance of some policy hazards.

## Exact caller and namespace authority

The privileged parent P first takes a permanent native-writer lock and admits a
root-controlled installed profile. It durably reserves a new nonwrapping pairing
epoch, then launches exactly one verified management executable M under the
configured unprivileged role. M independently takes the existing management-owner
lock and verifies the model-A secret before changing intended state. No HTTP
handler starts a privileged process or gains native command authority.

The connected descriptor pair authenticates only through that qualified launch
and lifetime: exact executable/role, endpoint inheritance, closure of every extra
copy, exec/fork behavior, no export and actual owned-child reaping. No listener,
reconnect, FD passing or unknown ancillary data. Peer-credential snapshots do not
prove post-fork privilege drop or noninheritance. PID/UID strings, loopback,
principal labels and a previously successful review are not credentials. P
derives the caller's scope from its own protected launch/policy record; secrets,
verifiers, sessions and CSRF never cross the channel.

Recommend fixed `/etc/nomvium/publisher.policy`, root-owned0644/single-link and
bounded to8192 bytes under protected ancestry. It binds the exact configured
management UID/GID as well as the single administrator/policy/incarnation; M's
label is never an authority lookup supplied by a request. Its namespace binds:

- One existing zone ID, canonical FQDN and forward kind; no zone creation,
  rebinding or change outside that zone. The first positive profile has one zone.
- The exact project-managed zone directory/leaf, static SOA/NS template and
  reserved infrastructure names; root-controlled installed NSD instance,
  configuration/control endpoint and approved executable identities.
- The exact preconfigured Unbound instance/stub/control endpoint and fixed query
  endpoints. A request cannot choose a command, path, address, port or scope.
- Only add one manual A record or replace its RDATA at the same canonical owner;
  no removal, rename or record move. Compare complete before/candidate catalogs and
  preserve every other record/binding. No unvalidated text becomes zone syntax.
- Only validate, replace the managed zone, reload that NSD zone, flush that
  Unbound namespace and observe postconditions. No resolver reload, global flush,
  reconfiguration, service stop, key operation or arbitrary shell command.

NSD control access may be daemon-wide; this is not a kernel-enforced one-zone
capability. The narrow policy lives in the trusted publisher. The first dedicated
authority profile contains only the enrolled zone. Root compromise is outside
this boundary; qualified confinement/child privilege reduction is a prerequisite,
not a claimed property of a new root program.

## Explicit native baseline enrollment

The first root ledger needs separate operator authorization, not automatic
promotion of M's initial file or observed DNS answers. A protected native
enrollment declaration binds the exact installed instances/configuration,
managed zone/template, authorized initial catalog M0, expected complete zone-file
hash and starting SOA serial S0. The enrollment operation takes both writer locks,
checks M's existing seed/policy against that declaration, validates the exact
managed file and verifies native serving/resolver postconditions. M0 is never
constructed from queries. Disagreement stays unadopted until an operator chooses
a corrective/reconciliation plan; neither ledger wins automatically.

The root record initially distinguishes **authorized/observed baseline** from a
successful publication acknowledgement. M's absent historical ack stays absent;
only the first genuinely completed Apply creates its publication ack. Bootstrap
Apply must bind M0 and its empty base-ack explicitly to that root-enrolled baseline.
This adds no fictitious prior Apply receipt. Native enrollment, configuration,
credential/role changes and queries are not executed or authorized by this paper.

## Durable authority, replay and replacement

Keep M as sole writer of intended state. Add one root-owned native checkpoint,
not writable by M. Recommend fixed `/var/db/nomvium-publication/native.state`,
root-owned0640 with the configured management read GID, under a root-owned0750
non-group-writable directory; permanent lock0600 root, bounded exclusive next
replacement and held/named checks. M can read this nonsecret authority/observation
record but cannot issue, alter or clear it. Actual roles/modes are proposed, never
provisioned here; no new credential/group is implicitly created. It contains the pairing/session phase, incarnation/native-policy digest, consumed
attempt watermark, last accepted native catalog/hash/receipt, served SOA serial
and at most one pending target. Cap it at196608 bytes; retain the proposed73728
request/4096 receipt caps, one operation and no queue/reconnect/retry. These byte
caps do not prove RSS. All existing process/aggregate limits, including the
current aggregate/runtime group ceilings in the
[adopted rebaseline](publisher-runtime-rebaseline.md), apply with
parent/children/dual-generation costs included. Evidence/export caps stay unchanged.

P writes `PairBusy` **before** releasing its child into the apply protocol. An
Apply must match the active descriptor-bound pairing epoch, enrolled incarnation,
policy and zone, exact protected Pending attempt/revisions, last native baseline
and an unconsumed generation. P compares against its last accepted catalog,
managed-file identity/hash and independently reobserved serving baseline; drift
refuses. It durably consumes the attempt and SOA serial before any native effect.
No replay after a lost receipt, rejected operation or reconnect. SOA serial is a
separate uint32 counter: never truncate the uint64 owner generation or wrap; a
corrective restoration also uses a newer serial. Exhaustion refuses.

M's current `owner.initial == intended` rule must **not** simply be deleted.
It remains the seed provenance. After a qualified first apply, ordinary startup
requires M Ready/ack/catalog to match P's protected clean native completion.
PairBusy, Pending, recovery, mismatched policy/catalog or stale receipt makes a
positive owner unavailable even if M's local frame says Ready. Only the exact
paired child can enter the busy session; an unpaired request cannot manufacture
that exception. This is the provenance replacement needed for legitimate writes.

Normal replacement requires exact owned M/helper terminal status, descriptor
cleanup and a durable clean root checkpoint. Socket EOF, a free lock, a missing
PID or a stop request is not old-writer exclusion. If P dies with work outstanding,
its durable busy/recovery marker blocks ordinary replacement even if the OS
releases its lock. Separately authorized recovery must exclude old management,
publisher and effect-capable native children before it may reconcile or publish;
uncertain cases may require a cold-instance fence. No automatic takeover/kill.

Cold restore/clone still requires old-instance exclusion and a fresh incarnation
recorded outside the image/backup set. Cold recovery also retains defensible native
serial history: preserve the latest
qualified journal/maximum reserved serial outside the image before disposal or
restore, after excluding the old instance. A fresh incarnation never resets SOA
history. A new serial must be newer under DNS serial arithmetic than the known
served/may-have-served history; refuse exhaustion or ambiguous/missing ordering.
The initial profile does not wrap or use a uint64 truncation. No per-apply external
witness is introduced, and lost history is an actual recovery blocker.

Local pairing counters, locks and checksums
do not detect unannounced rollback/live clones. No external witness is added.

## One reviewed A change reaches DNS

1. M authenticates and opens the actual current owner. Recompute the complete
   review under current assignments/revisions; review bytes are not an apply
   token. At the final joint session/owner gate admit the operation, then durably
   commit candidate intended state plus Pending attempt G. Then reacquire the
   same owner/auth gate and recheck the exact session, active operation/stamp and
   private publisher channel before admitting one immutable send. This distinct
   **post-commit handoff authorization** is the point after which logout cannot
   retract the admitted operation. Release locks before channel I/O. Expiry or
   retirement before it preserves Pending/recovery without dispatch; persistence
   alone never authorizes a later send.
2. P independently checks its exact channel/native namespace/baseline, consumes
   G and the next serial durably, renders a bounded zone with the fixed template
   and runs the native validator under qualified restricted child ownership.
   Recheck the validated held input before durable managed-file replacement;
   never accept native-checker success as sufficient policy validation.
3. Reload only that NSD zone. Bound polling of actual authoritative SOA until the
   new serial is served, and require the complete expected A RRset. Then perform
   the scoped Unbound namespace flush. File replacement, reload acknowledgement,
   authoritative serving and resolver visibility remain separate observations.
   Point-in-time successful queries and helper exit do not prove queued reload
   settlement. The pinned NSD instance needs a qualified ordering/quiescence
   condition showing no earlier accepted work can later replace/alter this
   generation. Name that condition before a positive adapter is implemented;
   until it is established, return uncertain rather than infer settlement from
   a serial sample. If stock NSD cannot provide the required condition, revisit
   the backend/adapter decision without weakening continuity.
4. An independently implemented unprivileged query worker uses the reviewed
   canonical target and protected endpoints, not addresses/answers supplied by
   the publisher's status output. Check fresh direct SOA/A and resolver A on the
   existing IPv4/IPv6 UDP/TCP profile: ID/question/type/class, flags/provenance,
   expected serial/RRset, counts/TTL, framing and trailing bytes. Preserve raw
   replies/errors; no retries that hide a failed client query. P owns/reaps native
   workers, while independent acceptance also checks those raw results outside
   the publisher. Existing `dns-probe`/authority checkers supply this starting
   point; a successful command exit or new direct answer cannot stand in for a
   resolver answer, including a previously cached NXDOMAIN/NODATA.
5. Only after qualified native/independent observations does M durably commit
   completion/ack and its next generation in a **completion-only** phase; ordinary
   Ready/result admission stays closed while P is busy. M sends a bounded completion record
   and exits after known owner cleanup. After actual owned M/helper reaping, P
   acquires exclusive management-checkpoint lock access, rereads the exact
   committed frame and validates its acknowledgement; M never writes a final
   success result. P verifies terminal cleanup, then seals `PairClean` durably
   before the foreground invocation owner reports success. Success also requires
   P's terminal/cleanup result; a printed word or clean ledger alone is no reaping
   proof. P cannot attest to its own reaping: its actual parent/qualified launch
   owner must provide that terminal result. Replacement retains the qualified
   prior-launch lifetime requirement;
   any unknown final cleanup/termination blocks replacement, never a close retry. Known-no-apply exits before
   Pending/dispatch can seal a no-effect outcome; bad credentials do not create
   intended changes or force a native retry.

Failure after admission preserves intended state and native evidence; native
refusal, partial replacement, lost native receipt, mismatched query or unknown
cleanup keeps recovery required. In particular M Ready plus P still busy is not
permission to start normally. A crash after a clean durable seal but before user
delivery is a lost-result problem: reauthenticate/read/query, never replay Apply.
Session expiry/cancellation cannot retract admitted effects; completion/cleanup
of that operation continues, while protected result delivery still requires live
authorization. Existing25/30-second context/session behavior is not extended or
misrepresented as a bound on blocking native I/O.

## Work boundary and shortest next source batch

The read-only integration audit is complete: reuse the existing real owner,
checkpoint/lock/atomic-store machinery, R-M03, NSD authority fixtures and strict
independent raw-DNS checks. The research shell path and current immutable seed
guard cannot simply be promoted into a product publisher. No missing DNS model,
review feature, broker or generic simulation needs implementation first.

Without adoption, ordinary safe work is source/design review and freezing the
connected failure expectations against those existing components. Existing
independent probes already cover the first synthetic A workflow; do not create
another checker solely to manufacture progress. No justified positive publisher
implementation can bypass the unadopted caller/native authority.

After adoption, implement **one connected source batch**: protected publisher
policy/journal and trusted launch; owner Pending/completion/provenance integration;
bounded deterministic zone renderer and fixed native adapter; independent query
postconditions and foreground result. Freeze the exact codec, role/path/build
pins, child/deadline/resource reservations and failure literals before Go/native
code. Those are engineering/proof obligations inside this direction, not another
round of architectural preference questions. Keep the positive native path gated
until all applicable qualification passes, then demonstrate one actual apply and
independent resolve on the separately authorized disposable fixture.

No native command/query, publisher/helper launch or termination, new listener, credential,
security-setting change, fencing, deployment or backend activation occurs here.
All historical failures, strict resource/continuity gates and Draft219 remain.

Independent supplied-content review finds the architecture question ready: no
additional major direction choice is required to present it. Exact lifecycle
roles, ledger/packet transitions, ordering, bounds and independent failure
literals must be frozen before source implementation; NSD settlement remains a
backend qualification prerequisite. The reviewer verified no files or execution.
