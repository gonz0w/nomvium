# Pure owner-checkpoint source boundary

The [adopted checkpoint/cold-recovery direction](../milestones/M2/owner-backend-proposal.md)
now has an isolated `internal/ownercheckpoint` codec and staged-startup data
function under [O-CP/1](../milestones/M2/checkpoint-source-contract.md). Parsing
returns immutable unbound assertions. Export and Summary detach mutable output;
value copies share immutable private storage. No current-owner provider is added.

The exact closed binary frame checks its whole-file cap, magic, length and public
checksum before ordered payload validation. Intended/historical catalogs must
already be canonical R-M01. Fixed errors return no partial object or raw input.
The codec retains pending attempt/revision/base and sorted zone membership without
turning historical receipts, policy digests or member IDs into authority.

StageStartup increments asserted generation without wrap. It preserves intent
and changes Pending to RecoveryRequired; failed publication cannot silently
become Ready through this function. Repeated staging of the same original gives
identical candidate bytes. This is no generation reservation/consumption, store
commit, current-owner check, recovery action or rollback/clone detector.

The signed pre-Go freeze is `01def4c46750f12dedd62f2b5776417ae588900f`:
[contract](../milestones/M2/checkpoint-source-contract.md),
[provenance](../../internal/ownercheckpoint/testdata/README.md), independent
encoder and80 literal packets with complete Summary/startup expectations. The
reviewer authored expectations from the contract without product Go or a working
executor. Root transcribed and ran the oracle, verified hashes/absence of Go and
signed the freeze before implementation. Keep content review and root execution
proof distinct; the reviewer did not independently verify files or checks.

Host behavioral tests cover the frozen literals, nil/zero data, exact exhaustion,
repeat staging and input/export/Summary/value-copy immutability. A fixed8-worker,
10-iteration check exercises concurrent immutable reads/candidates. Bounded fuzz
tests exercise both original frames and separately re-checksummed payload copies.
One separately labeled postimplementation independent case adds eight32-byte
pending-zone IDs and maximal metadata; the original80-case freeze is unchanged.
`make verify` includes read-only oracle identity plus ordinary Go tests;
`make checkpoint-race checkpoint-fuzz checkpoint-openbsd-compile` supplies the
separate focused profiles. Compile-only OpenBSD output is never executed here.

Before an actual owner can become authoritative, the real adapter still needs
protected seed/policy provenance, fixed held-file/lock operations, atomic durable
commit/fault handling, exclusive lifetime/retirement, nonreused committed
generations and joint final admission with the same shared authentication
Manager. Pending failure recovery requires its separate qualified procedure.
The source byte/cardinality caps do not qualify RSS; the strict process maximum
remains **134217727 bytes**. Future native publisher caller rights, fencing,
replay handling and positive bridge remain separately gated and unimplemented.

The separate [connected owner-review source](owner-review.md) now exercises
actual startup-store writes on newly retained synthetic Mac fixtures. The pure
codec remains unbound and performs no I/O. No actual fencing, recovery, production
filesystem-store write, native DNS operation,
credential provisioning, security change, deployment or activation occurs.
Unannounced VM rollback and live cloning remain unsupported. All native,
resource, integration and full capability acceptance gates stay open; Draft219
remains a draft. Appliance runtime remains independent of Aervium.
