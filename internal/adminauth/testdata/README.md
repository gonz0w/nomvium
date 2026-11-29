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


The separate `http-oracle.py`/`http-independent.json` freeze for
[A-HTTP/1](../../../docs/milestones/M2/admin-http-contract.md) contains26constructor,
12prelogin-crypto,219request and8state scripts/52steps, signed at7a6e4083 before
HTTP Go. Complete response header/body bytes, fixed errors, private provider/I/O
counts and full state are literal expectations. Its phase names are ordered test
fault schedules, not production APIs or observed owner/slot telemetry. The Go
harness compares actual counts/output/state; public handler concurrency/copy and
reservation tests separately exercise shared ownership and prebody refusal.
The Python Connection helper's Unicode `.lower()` is broader than the contract's
ASCII matching; every original case uses ASCII there, and later Go Kelvin-sign
400 regressions pin the contract without altering signed expectations. Later
clock-panic regressions cover exception-safe private reservation handoff.

Only deterministic private providers create valid fixture Managers/Bootstrap
handles. Synthetic row interference tests do not create a real current owner.
No fixture starts a listener, calls valid production New/StartBootstrap, generates
or provisions credentials, validates raw framing/server body drain/deadlines,
or grants native/publication authority. `make auth-oracle` reproduces literal
files; `auth-fuzz` includes bounded HTTP source fuzzing. OpenBSD compile is not
native execution or acceptance.
