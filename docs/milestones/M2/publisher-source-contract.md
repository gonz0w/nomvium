# P-SOURCE/1: connected single-A publication source

Scoped PRD/EDD/Test Design under the publisher architecture approved at
2026-10-21 16:04:36 UTC (reply Sentinel_213fe79153bc8191bb1764740d114f66 to
Sentinel_7af970e9ca2c8191b84e43f56fe1fc4b). Continues
[P-AQ/1](publisher-apply-query-proposal.md), now adopted **for source implementation
only**. No native execution, credential/security operation or deployment follows.

## Finite source outcome and native hold

Connect the existing real Manager/owner and atomic checkpoint store to a private
publisher channel, protected native journal, bounded deterministic zone renderer,
fixed native adapter, independent DNS wire verification and completion sealing.
Test the whole path over retained newly created files and in-memory transports;
replace only privileged launch/native command/settlement/query I/O with private
synthetic fixtures. Do not add another review feature or generic state model.

Production source constructors must refuse before any publication effect while
qualified installed launch/resource/NSD reload-settlement admission is absent.
There is no exported test provider, request flag, root-policy Boolean or parsed
message that can create native qualification. Compile real fixed kernel/adapters
without executing them. Synthetic settlement/launch results are never native
proof. The [runtime rebaseline](publisher-runtime-rebaseline.md) now caps the complete
aggregate planning envelope below768MiB with separate role/serving/setup groups.
Evidence/export limits stay unchanged; byte caps below are not RSS evidence.

## Fixed identities, policy and journal

P remains a one-shot root-trusted parent; M is its exact unprivileged management
child. No standing listener, setuid entrypoint, public callback, reconnect,
descriptor passing or arbitrary command/path supplied by a request. Launch must
qualify the exact management executable, UID/GID, descriptor inheritance/closure,
post-fork credentials and actual parent-owned terminal status. Peer credential
snapshots, a PID string, EOF or a free lock cannot replace that proof. Only the
actual launch owner may attest to P's termination; P cannot reap itself.

`/etc/nomvium/publisher.policy` is root-owned0644, single-link, ≤8192 bytes under
protected ancestry. It is a closed canonical JSON object version1: administrator,
reference/incarnation, nonzero management UID/GID, management-policy digest,
one existing forward-zone ID/FQDN, protected NS/rname/glue, fixed managed zone
path, NSD/Unbound configuration paths, management executable/digest, installed
profile digest and numeric loopback IPv4/IPv6 authority/resolver endpoints.
Keys/IDs/path/byte bounds are implementation literals, not new deployment defaults.

`/var/db/nomvium-publication` is root-owned0750 with the configured management
read GID. Permanent empty `native.lock` is root0600; `native.state` and exclusive
`native.next` are root0640/read-GID, single-link regular files. No path is created
by a request. `publisher.enrollment` is a protected root0640 declaration ≤73728
bytes binding the canonical manual-only baseline catalog, expected complete zone
hash, SOA serial and installed profile. An explicit native enrollment must match
that declaration to M's seed and native state; observations never become desired
state and an absent prior publication ack remains absent.

Native state is a versioned canonical JSON payload with an exact length/domain
checksum frame, whole ≤196608. It retains only: policy/incarnation, Clean/Busy/
Observed/Recovery, nonwrapping pairing epoch/consumed attempt, accepted baseline
catalog/hash/SOA serial, optional genuine publication ack, and one pending target
catalog/generation/serial/receipt plus completed management-frame identity. Two
catalogs are each ≤65536. No unbounded history. Parsing is data, not authority.

Reuse the existing protected-file/atomic-replacement implementation through a
private fixed layout: held/named identity, bounded double reads, exclusive next,
one exact write, file sync/one close, rename, directory sync/exact readback and
lock-last known cleanup. Unknown close retains lifetime, is never retried and
cannot become a positive owner. Root native reads by M have their own validated
root role; uncertainty poisons the enclosing management lifetime as well.

## Channel and operation

Use BE uint32 length plus closed canonical JSON version1. Apply ≤73728 bytes;
Hello/Observed/Complete/NoApply ≤4096. Reject unknown/duplicate/noncanonical fields,
numbers, mismatched identity, oversize/trailing bytes and zero-progress I/O. No
admin secret/verifier/session/cookie/CSRF crosses. One Apply per inherited pair.

Hello binds pairing epoch, incarnation, native-policy hash and accepted baseline.
Apply binds the same pairing, exact management Pending generation G, base/target
revisions, optional historical-ack revision and full canonical candidate. The
publisher independently compares the protected actual management checkpoint,
native journal/catalog and root namespace. It permits only one manual A addition
or same-ID/name/zone RDATA replacement, preserving TTL/owner and all other records.
No deletion, rename, zone creation/rebinding, external data, PTR or multi-zone
effect. Native static names cannot be overwritten.

P exclusively reads the real Ready management frame before Busy, retains its
generation/hash as the pair baseline, and holds M's lock through the durable
Busy write. Paired startup must match that exact frame. NoApply may retain it or
advance only the authenticated startup generation without lowering the known
floor. Ordinary startup refuses a lower generation or changed equal-generation
frame. This does not detect whole-image rollback.

P marks Busy durably before launch. M authenticates through the same Manager
before owner startup. A private paired startup may bind that Busy epoch;
ordinary startup cannot. Before dispatch M commits candidate intended state plus
Pending G using the real store. It then reacquires the owner/auth gate, requires
the same active operation/session/stamp/private channel and admits one immutable
send. That is a distinct post-commit handoff authorization point. I/O occurs
outside locks; revocation before that point leaves Pending/recovery without a
send. Later expiry cannot retract admitted effects or refund live resources.

The paired command checks caller-context eligibility during startup, Hello and
credential/candidate input, and before handing the operation to this transaction.
Observed cancellation stops the next input/startup step and preserves acquired
cleanup duties. Context checkpoints do not interrupt blocked I/O. After transaction
handoff, caller cancellation does not interrupt its Pending/handoff/completion
protocol or manufacture NoApply; the existing post-commit session/owner gate and
P's physical lifetime/settlement/cleanup proof remain authoritative.

G must equal pair-baseline generation+2 and leave room for completion G+1;
exhaustion refuses before Pending/native effects. P durably consumes G and its
next separate uint32 SOA serial before native
effects. Never truncate owner generation, wrap serials or reuse attempts after
refusal/lost reply. Native baseline drift refuses. Render the complete bounded
zone (≤73728) from validated A/AAAA catalog plus root-controlled SOA/NS/glue.
Write/sync the exclusive candidate, run only the fixed qualified native validator,
recheck exact held bytes and replace/sync the managed file. Reload only that NSD
zone, require a separately qualified queued-reload settlement condition, flush
only the configured Unbound namespace and verify raw DNS independently.

The query verifier derives expectations from the canonical target/protected
endpoints, never publisher status text. Require SOA serial and complete A RRset,
ID/question/class/type/flags/provenance/counts/TTL, bounded compression/framing
and no trailing bytes across the qualified IPv4/IPv6 UDP/TCP profile. Command exit
or point SOA/A samples alone are not NSD settlement. No hidden query retries.

Observed binds pairing/G/target/serial and a receipt digest over validated native
file/query/settlement evidence. M accepts it only on the actual private pairing
and against a matching protected RootObserved record. M writes Ready generation
G+1 with ack-generation G/target catalog/receipt, but remains completion-only:
no ordinary current/review/success while P is Busy. Complete binds that exact
management frame hash. M logs out/retires and terminates; P requires actual owned
terminal/cleanup proof, acquires exclusive management-checkpoint access, rereads
the frame/ack and durably seals Clean. Final success belongs to the qualified
foreground invocation owner, not an intermediate M reply.

Before Pending/dispatch, a qualified NoApply exit can preserve the old native
baseline without a publication ack. After commitment, failed native validation,
lost/partial messages, drift, bad query, failed seal or unknown cleanup preserves
intent and blocks ordinary mutation/replacement. Keep Busy/Recovery even if M's
local frame is Ready. No rollback, promoted next, silent retry or success stub.
Root completion proof replaces immutable-initial equality only after actual
qualified completion; missing root state retains the untouched seed-only profile.

Cold recovery still needs old-instance/effect-child exclusion, fresh incarnation
outside the image and defensible served/reserved SOA history. New incarnation is
not serial reset. Missing/ambiguous/exhausted ordering refuses; unannounced VM
rollback/live cloning remain unsupported. No external witness is introduced.

## Focused acceptance, not a model campaign

Freeze independent success/refusal expectations before product Go. Exercise the
real Manager, protected-layout reads, both durable stores, wire protocol,
renderer, Pending→Observed→completion and sealing in one source batch. Fixture
root UID and stable target link metadata are explicit projections; retain the
unprojected APFS refusal. Private fake native I/O and joined goroutines prove no
real credential, kernel process reaping, NSD settlement or resource admission.

The independently authored15-case table and raw DNS literals are frozen in
[publisher-independent.json](../../../internal/adminauth/testdata/publisher-independent.json)
before publisher Go; no reviewer execution/file verification is claimed.

Required cases include: add/replace exact output; forbidden other-record/zone/
reserved-name delta; bad auth before startup; Busy/wrong channel/replay; root/M
policy or baseline mismatch; every durable cut/short write/unknown close; late
logout before/after handoff; wrong native/query/receipt; completion-only behavior;
exact sealed restart provenance; no-apply and unknown child cleanup; generation/
serial exhaustion. Production native entrypoints must refuse unqualified input
before an actual process, DNS query, publication or privileged filesystem write.

Run appropriate portable verification/race/static/bounded parser fuzz and
OpenBSD compile-only checks, plus independent content review. Native launch,
filesystem/crash, settlement, memory, continuity and whole-product qualification
remain separate mandatory gates; no tests here lift them.

Current transaction-core implementation and exact remaining native adapter gaps
are recorded in [publisher source status](../../testing/publisher-source.md).
