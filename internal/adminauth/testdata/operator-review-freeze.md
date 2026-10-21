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
with existing A-HTTP's local handler. The reviewer corrected it: cases1–11 remain
clear; case12 uses a private in-memory developer transport only, missing transport
refuses, and no real default HTTP/HTTPS/proxy/socket fallback exists. A production
network CLI remains blocked by a management endpoint-identity contract.

The next routine local source composition is an offline management-role CLI that
acquires the same protected Bootstrap/owner, requires the same CLI-class secret,
performs actual Current/Review/Logout and prints only admitted data. Contended
owner lock refuses without stopping service. No OS-account helper, transport or
publisher authority is added. This local path does not claim remote usability.
Earlier persistence/retirement/close uncertainty expectations remain. Native
activation, credentials, runtime/RSS and listener identity stay held.

Independent local CLI content review before its implementation: CLEAR within
the approved co-resident owner/model-A scope. Authenticate through protected
Bootstrap **before owner startup**, so bad credentials cannot advance state.

| Additional input | Required outcome |
| --- | --- |
| Invalid secret | Refuse with no owner startup/checkpoint write |
| Permanent lock held | Refuse; no stopping/signaling/unlinking/retry |
| Valid synthetic login and generation7 | Startup8, actual Current/A review, no review persistence, logout and known lifetime cleanup |
| Output failure/deadline expiry | Cleanup attempted, no token disclosure; unknown ownership/I/O never refunded or reported reclaimed |

APFS physical enrollment's changed directory links must remain a separate
commit-unknown refusal. The connected success fixture explicitly projects root
UID **and stable target directory-link facts** while using actual Mac file
operations; it proves neither APFS durability nor OpenBSD link-count semantics.
Production consistency checks must not be weakened for that fixture.
