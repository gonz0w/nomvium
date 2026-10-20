# R-M02/1 preview Test Design

Status: Adopted focused source Test Design after independent review, 2026-10-20.

Before product implementation, an independent reviewer produces a retained Python
oracle and literal base/candidate inputs, canonical review bytes and both draft
revisions without importing Go product code. Include no-op/permutations, additions,
removals, ID replacements, complete same-ID name/zone/type/value/TTL changes,
IPv4/IPv6/PTR, mixed manual/external context and exact opaque source fidelity.
Rejected transitions cover changed zones, new/changed/deleted/re-ID external
records, owner changes and external-name takeover. All must return nil review.

Test nil/zero drafts and nil/zero preview accessors, unchanged input bytes/digests,
mutated returned bytes and concurrent reads. Confirm unchanged manual records are
omitted but all external records remain visible, including a no-op. Permutations
must produce identical bytes/revisions and literal hashes must come from the
independent oracle. A name/type/value change must never become a false no-op.

Use independent maximum disjoint catalogs to reach 512 changes and test bounded
export without truncation. Exercise the size/count preflight at exact and cap+1,
including arithmetic overflow refusal, with synthetic internal bounds only where
R-M01's private construction makes an oversized public input unreachable. Keep
those helper cases distinct from accepted-draft capability evidence. Actual valid
catalogs must still pass ParseDraft and CheckManualChange first.

Bounded fuzzing compares parsed draft pairs: every structural refusal yields nil;
success retains both original revisions and complete protected context, returns
stable detached bytes, and changes account for every changed ID exactly once.
No fixture requires files beyond retained test data, DNS, processes, sockets,
credentials, leases, current-state observations or native execution.

After source review, run repository verify, focused package/race/fuzz/staticcheck
and advisory checks on a clean signed candidate through the owned portable runner.
Keep exact candidate/tree/base and original failures. Portable evidence qualifies
only this component. DNS serving/publication, ownership/lifetime/memory, native
security/recovery, browser and release acceptance remain unexecuted.
