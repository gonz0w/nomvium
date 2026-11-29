# File-backed authenticated intended-state review source

[O-REVIEW/1](../milestones/M2/owner-review-source-contract.md) connects existing
policy/checkpoint loading, exclusive lifetime, atomic startup-generation
commitment and authenticated current-intent/candidate review in `adminauth`.
The later [operator source increment](operator-review.md) adds explicit root-held
manual-only initial provenance, fixed startup/application constructors, record
routes and an offline local CLI. Native filesystem/RSS and operational activation
remain unqualified. There is no listener/server identity, network CLI, DNS
publication or end-to-end resolve workflow.

The private adapter opens fixed names, takes nonblocking exclusive flock before
loading state, independently binds root policy to the same Bootstrap Manager,
validates the existing Ready checkpoint and stages exactly the next generation.
Exclusive next creation, one exact write, file sync/close, rename, directory sync,
held/named identity and exact readback must succeed before Ready exposure. A
rename attempt followed by failure remains commit-uncertain. No failure deletes,
promotes or retries a file. Close uncertainty retains known lifetime and forbids
exposure; a numeric descriptor is never closed twice.

Current retrieves complete committed intended records and the generation stamp.
Review evaluates R-M03 against the privately held current catalog/assignments,
then checks the same active owner and exact Manager session together. Late
logout, expiry, poison or retirement discards output. Review never writes its
candidate, advances generation or grants future apply rights. HTTP and owner
calls share the existing sixteen-slot Manager budget; the owner also permits
only one worker. HTTP dispatch now borrows its held reservation rather than acquiring another;
see the operator increment for exact routes and channel/body constraints.

The signed preimplementation contract/root transcription of earlier independent
conditions is `93968dd`. The fresh complete independent response arrived after
the initial owner Go edit and is honestly labeled as such in the
[freeze/addendum](../../internal/adminauth/testdata/owner-review-freeze.md).
Do not claim a new independently executed pre-Go oracle. Existing independently
frozen A-CORE/A-BOOT/A-HTTP/R-M03/O-CP literal files remain unchanged. Independent
content review has no working executor; root file/check verification is separate.

Focused Mac tests use newly created retained `.tools/owner-review-fixtures/`
namespaces, synthetic policy/catalog/session patterns and projected UID-0 facts
for synthetic root-role nodes. They exercise actual file descriptors, no-follow,
flock contention, write/rename/sync/readback and generation 7→8→9, complete A-record
review with zero candidate persistence, copied retirement, shared budgets and
late auth refusal. Fault injection covers partial/error reads/writes, sync,
rename/readback, close uncertainty and retirement ordering. Injected close errors
occur after a known real fixture close; only the test harness has that independent
proof. Its cleanup closes remaining known fixture descriptors once and preserves
all files. This supplies no protected-root-chain or OpenBSD durability proof.

Remaining critical path: trusted bounded seed/import enrollment and exact native
filesystem crash/durability/lifetime qualification; authenticated management
transport, reservation transfer and minimal service/CLI wiring; independent
publisher caller/namespace/fencing contract and selected authoritative backend;
native apply/query/recovery/stability and strict **134217727-byte** process gate.
Unannounced VM rollback/live clone remain unsupported. No live credential,
security setting, production store, DNS, recovery/fencing or deployment operation
is performed. Draft219 remains a draft.
