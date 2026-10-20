# Independent administrator core vectors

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
