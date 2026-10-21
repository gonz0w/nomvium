# O-OPERATOR/1 preimplementation independent expectations

The existing independent reviewer supplied these twelve expected outcomes from
the scoped contract before enrollment/transport/CLI Go implementation. Root
transcribes the content here; the reviewer has no working executor and verifies
no file/hash/check execution. No new model framework or independently executed
byte oracle is claimed. Existing frozen codec/R-M03/auth literals remain intact.

| # | Independent input | Required outcome |
| --- | --- | --- |
| 1 | Explicit enrollment, existing empty lock, absent state/next, canonical manual-only initial matching protected policy | Exact generation1 Ready, no ack; no service or review authority from enrollment |
| 2 | Enrollment with existing state or next | Refuse without overwrite/truncate/promotion/delete |
| 3 | Missing/noncanonical initial, external record, policy or zone mismatch | Refuse before persistence; explicit empty records allowed, absent input never defaults |
| 4 | Normal startup with absent state | Refuse, no automatic enrollment |
| 5 | Existing Ready generation7 matching initial | Commit exact generation8 before Current, preserve differing historical ack |
| 6 | Intended differs from root initial | Refuse before startup write despite valid checksum/policy |
| 7 | State appears before enrollment final absence check | Refuse and preserve appeared state plus staged next; no overwrite |
| 8 | Authenticated browser/CLI Current | Detached catalog/stamp after joint final check; one Manager slot plus one owner worker, existing channel exclusions |
| 9 | Exact-stamp private A-record candidate | Complete review with unchanged persisted bytes/generation; no nested Manager reservation |
| 10 | Oversize candidate/envelope or malformed channel/form/JSON | Bounded refusal, no review/persistence, release acquired reservations once; old login limits intact |
| 11 | Logout/expiry/retire before final post-render admission | Discard success; panic/short write release once, never emit a second response after begun output |
| 12 | Valid bounded synthetic CLI secret/candidate | Foreground login→Current/Review→logout; no token output/storage; bad stdin sends no login; no redirects/proxy/unverified transport; lost logout acknowledgement uncertain, no retry |

The review's initial HTTPS statement conflated the optional appliance-peer ADR
with existing A-HTTP's HTTP-only local handler. This is not adopted as new server
TLS/key custody. The CLI client source requires normal verified HTTPS with no
plaintext fallback; private in-memory tests qualify protocol wiring only. Actual
listener/server TLS/key custody and native activation remain prerequisites. The
real local handler profile is unchanged. Earlier persistence/retirement/close
uncertainty expectations still apply. Source constructor compilation is now
authorized; live activation/credentials/native qualification remain held.
