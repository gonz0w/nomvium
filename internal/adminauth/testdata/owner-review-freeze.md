# O-REVIEW/1 preimplementation expectations

The contract and focused independent content review precede product Go.
Existing A-CORE, A-BOOT, A-HTTP, R-M01/R-M03 and O-CP independent literal files
remain unchanged. The connected implementation must preserve those outcomes.
Root execution is separate from independent content review; the reviewer has
no working executor and claims no file/hash/test verification.

Root transcribes the prior independent review's required refusal/success
conditions below as explicit preimplementation expectations. These are a focused
case table, not a new executable oracle or a claim of independent execution.
The shared-budget implementation refactor is governed by the already frozen
A-HTTP literals; no new owner Go source exists at this freeze.

| Case | Input/interleaving | Required outcome |
| --- | --- | --- |
| S1 | Existing Ready generation 7, matched Bootstrap/policy/incarnation/catalog | Persist exactly generation 8 before Ready; Current has exact intended revision and generation 8, absent ack remains absent |
| S2 | Missing lock/state, held lock, existing next, changed named/held identity or invalid role | No owner/current output; no new lock/seed/fallback/recovery |
| S3 | Principal/reference/incarnation/policy digest or zone binding mismatch | Refuse before any next creation/write |
| S4 | Invalid checkpoint, Pending/RecoveryRequired or max generation | No ordinary review; do not clear intent or wrap/write |
| S5 | Short/error read/write, any fsync/rename/readback mismatch | No Ready/output; preserve files; no retries or rollback |
| S6 | Non-lock close returns error | One close attempt; retain known lock; no Ready/retry/reclamation claim |
| S7 | Lock close returns error after other work known terminal | One close attempt; lifetime unavailable; no reset |
| S8 | Retire before write admission | No next creation or state replacement; no current output |
| S9 | Retire after write admission | Admitted IO may commit; no Ready/output/reactivation; drain before lock close |
| S10 | Repeated/concurrent startup, copied handle | One startup only; copies share retirement and reservations |
| R1 | Context from different Manager, logged out/expired/poisoned before final joint check | No current/review data, even if pure computation completed |
| R2 | Retire during pure work | Final owner check refuses; retain lock until worker drains |
| R3 | Stale expected stamp or external-record modification | Existing R-M03 error; no candidate persistence/publication |
| R4 | One owner worker held or sixteen shared authenticated slots held | Immediate Busy, no new work/queue; one release per reservation |
| R5 | Mutate returned bytes or reuse successful review | Owner/checkpoint unaffected; detached data is no apply capability |

A fresh independent review of the full O-REVIEW/1 contract and this table remains
required before delivery. Additional findings/cases are labeled separately from
this preimplementation freeze.

## Independent O-REVIEW/1 response received after initial owner Go edit

The fresh review response arrived after the initial owner Go files were written;
do not represent this addendum as an independently executed/pre-Go literal oracle.
It cleared the supplied private connected contract, retained the positive factory
gate and confirmed the S1..R5 refusal/success requirements above. Its additional
delivery invariant is one shared Manager slot per admitted operation: future HTTP
dispatch must transfer its reservation rather than nest another owner acquisition.
The initial direct owner methods acquire exactly one; no HTTP owner route exists.
Its specific further cases require: permitted A edit returns complete R-M03 bytes
with zero disk changes; directory sync failure after rename remains uncertain;
historical ack names may differ; contention refuses before state loading; late
auth failure overrides a computed policy error. Root must verify actual files
and execution; the reviewer has no executor and claims neither.
