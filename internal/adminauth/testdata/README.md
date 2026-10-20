# Independent administrator vectors

The original `oracle.py` and `independent.json` versions were independently
authored and signed before Go implementation. Schema v2 retains exact ASCII transfer bytes as integer arrays;
this representation avoids classifying deterministic public tokens as API keys
without weakening secret scanning. The original532 token/CSRF fields round-trip to the
retained v1 JSON; original failure/preimages remain in private review evidence.
A later10-step poison/held-slot scenario preserves every original R4 outcome
and clarifies the already-frozen slot-before-clock refusal order.

The3 verifier,24 full HMAC derivation and60 scenarios/515 transitions use only
explicit public zero/ascending/all255/repeated-byte patterns and synthetic times.
Never provision them. No production constructor/RNG, live credential or Go code
calculates expected values. Run `make auth-oracle` or `oracle.py --check`.

Go replays complete literal bytes/errors/nil outcomes and diagnostic state.
Private begin/finish steps arrange deterministic interleavings of synchronous
Login; they are not public APIs. Separate tests exercise real concurrent public
Login, copied handle/context lifecycle and serialized clock/entropy dependencies.
No fixture establishes runtime provisioning, browser/native/recovery/RSS or
publication authority. See [A-CORE/1](../../../docs/milestones/M2/admin-core-contract.md).

The separate bootstrap-oracle.py/bootstrap-independent.json freeze implements
[A-BOOT/1](../../../docs/milestones/M2/admin-bootstrap-contract.md)'s independent
expectations:51 complete configuration byte/error cases,205 synthetic loader
operation/refusal traces, and9 state scripts/58 transitions. Exact inputs were
signed at909db01cf1c05ec80f0194ed055e832d1248ae48 before bootstrap Go.
Byte arrays are literal public patterns, never provisionable fixture credentials.
The policy reference is opaque and grants no namespace/current-owner authority.

Go consumes complete literal outcomes; controlled begin/finish scripts gate the
real synchronous private initialization path. Concurrent Start/Current fixtures
use independent deterministic providers, bounded waits and registered release/join
cleanup. Darwin temporary-file checks exercise only the backend's public-pattern
reads and final symlink refusal. They do not validate the real protected path,
OpenBSD custody, ACLs, a listener, recovery or runtime RNG. Run make auth-oracle;
auth-openbsd-compile compiles the actual target package/tests without execution.
