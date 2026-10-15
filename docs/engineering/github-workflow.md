# GitHub work and acceptance workflow

Nomvium uses one private [shared Project](https://github.com/users/gonz0w/projects/3)
for its related repositories. Today [gonz0w/nomvium](https://github.com/gonz0w/nomvium)
owns management, DNS research, console, adapters and acceptance. Do not invent a
repository split. Add a related Nomvium repository to the same Project and create
matching phase milestones if a reviewed architecture change introduces one.
Arxwall producer work remains in its existing repositories and acceptance tree.

The [stable roadmap index](../milestones/github-roadmap-index.md) identifies
phase gates and bounded outcomes. The [roadmap](../milestones/ROADMAP.md) specifies
capability order; it is not a duplicate live progress checklist. Git owns PRDs,
EDDs, contracts, ADRs, Test Designs, compatibility evidence and candidate receipts.
GitHub owns live task status, priority, dependencies and PR review. Issue closure
never rewrites an original failed or skipped receipt.

## Work items and labels

Use one bounded issue per observable outcome, in its owning repository. Use the
work-item or bug form. Every issue body has these sections, including backfills:

1. Outcome: the result and its scope.
2. Acceptance: observable checklist criteria, including required evidence.
3. Design and requirements: requirement IDs and authoritative Git links.
4. Relationships: parent acceptance gate and blockers.
5. Existing evidence: merged PRs and exact candidate-specific receipts, or explicit gaps.
6. Tracking scope: boundaries, limitations and remaining work.

Exactly one `status:` label mirrors Project Status. Choose one primary kind:
`type:feature`, `type:research`, `type:acceptance`, `type:tracking` or
`type:documentation`. Preserve useful labels such as `bug` and `accessibility`.
Use exactly one `priority:P0`, `priority:P1` or `priority:P2`. P0 is critical
correctness/security/recovery or a blocking qualification failure; P1 is current
phase work; P2 is later or lower-priority work. A future feature is a planning
outcome until it is split into reviewed implementation slices when picked up.
Migration does not approve future product implementation.

| Status label | Project Status | Meaning |
|---|---|---|
| status:backlog | Backlog | Awaiting scoped design, prerequisite or triage. |
| status:ready | Ready | Bounded, authorized, specified and unblocked for pickup. |
| status:in-progress | In progress | Active owned work. |
| status:review | Review | Reviewable PR or design awaits maintainer review. |
| status:validation | Validation | Evidence/acceptance remains, including unresolved failures. |
| status:done | Done | Every scoped criterion satisfied; issue closed as completed. |

Blocked work stays open. Native blocked-by links identify prerequisites;
readiness is not inferred from a label alone. A Ready item that acquires an open
blocker returns to Backlog or Validation as appropriate. Duplicate/cancelled work
must link its replacement or decision; do not label an unsatisfied outcome Done
or include it as completed evidence. Remove cancelled items from the completed
queue, preserving the issue's history and useful labels.

## Phase gates and relationships

Use matching repository milestones for M0, M1, M2, M3, M4, M5 and Later with no
invented dates. Phase mirrors the milestone. Native sub-issues link owned outcomes
to their coordinating gate. Use native blocked-by relationships as well as body
links; body text alone is not the dependency graph. A gate depends on its owned
outcomes and preceding capability gate. This expresses acceptance without
assuming native operations or daemon publication are atomic.

A sub-issue has one parent. Keep existing Arxwall producer and integration
trackers in their acceptance tree; Nomvium's M4 consumer references and is blocked
by those trackers. Put new cross-repository Nomvium implementation/conformance
sub-issues under the relevant Nomvium acceptance gate. Do not duplicate or reparent
external product work to inflate Nomvium progress.

Component closure requires merged implementation/documentation and evidence for
that component's criteria. Portable emitter/checker/copy tests qualify those
components only. M1 still requires complete native OpenBSD protocol, DNSSEC,
scope, continuity, apply/recovery, pressure, load/soak and backend decisions.
Management/browser acceptance, DHCP conformance, combined M5 qualification and
explicit maintainer personal-use acceptance remain separate. OpenBSD cross-builds
or macOS/Linux fixtures do not establish runtime support. Public authoritative
hosting stays in Later and needs a separate request/design; M5 acceptance does not
authorize live DNS/DHCP cutover.

Keep original failed runs, corrected host analyses and later fresh successful
runs individually identified. Match source/tree, native input hashes, runtime,
profile, collector/analyzer and teardown evidence. A docs-only descendant does
not rebind a native receipt. A merged PR does not close its broader gate, retire
an unexplained failure, or establish performance from a functional subset.

## Pickup and PR review

Inspect open PRs, the current phase and native blockers before starting. Select an
unblocked Ready outcome; read its criteria and linked requirements, approved
PRD/EDD/Test Design or explicitly authorized research spike. Confirm existing
session authorization. If planning work is too broad, create bounded reviewed
implementation slices and dependencies before coding. Update the issue and
Project to In progress; use a short-lived `codex/` branch from current main.

Follow [contributor standards](../../CONTRIBUTING.md) and the
[local review policy](review.md): signed Conventional Commits, author DCO,
clean source-bound `make verify`, relevant native/contract/security/race/fuzz/
recovery/browser evidence and compatibility updates. Do not disable signing.
No HTTP handler or template invokes native commands; preserve independent serving,
typed privilege authorization and honest desired/published/observed outcomes.

In PR descriptions, use `Refs OWNER/REPO#N` for broader gates, related work and
partial implementation. Use `Closes OWNER/REPO#N` only if merging that PR satisfies
every criterion of that specific issue, including its evidence. Reference
cross-repository issues with the full owner/repository. Set Review when the PR is
ready. Keep PRs open for maintainer review; no automatic merge/deploy/publication.
After merge, review the issue's criteria: close only completed scoped work and
set Done; otherwise keep it in Validation with explicit remaining work.

## Review batches

Use one PR for a coherent capability or research outcome, including its related
implementation, tests, documentation and candidate evidence. Several bounded
issues may share that PR; one issue per outcome does not mean one PR per issue.
Do not create separate PRs solely for each adapter, record codec, test fixture or
evidence update when they belong to the same reviewable result.

At pickup, identify the batch's observable result, included issues, approved
requirements/design, prerequisite order and validation boundary. Start from an
unblocked authorized outcome. Related dependent components may follow in the same
branch once their prerequisites are implemented and checked there, unless an
explicit design or acceptance gate requires maintainer review/merge first.
Preserve native blocked-by relationships and do not report those prerequisites
Done before their own criteria and merged evidence justify closure. Unrelated
work, unresolved architecture/authority decisions and independently accepted
native or release gates remain distinct review boundaries.

Continue a suitable open PR for related work within its authorized scope. Update
its scope, title, description and candidate evidence when the batch changes; do
not retain checks from an older candidate as if they exercised new code. A batch
must remain understandable and independently verifiable. Split it when separate
risk, approval, ownership or validation boundaries make review clearer, not merely
because another file or internal prerequisite is complete. Avoid growing a PR
into an entire milestone.

The maintainer clarified on 2026-10-15 that implementation delivery must reach a
created PR or update the suitable existing PR. Continue until that review artifact
exists; do not finish a routine implementation turn with only a plan, commit or
pushed branch. Create and attach one consolidated PR for the batch. Keep it Draft
while the declared capability is incomplete, and continue related authorized work
there instead of opening another PR for the next helper or issue. If PR delivery
is blocked, preserve the candidate and report the exact failed action/access or
approval limitation. A branch link alone does not satisfy the requested delivery.

Opening a PR does not complete the capability or require an immediate merge.
Continue pushing signed, DCO-compliant commits to the same PR. Request merge review
when the declared capability is complete, or when
a concrete separate approval decision genuinely prevents dependent work. A helper,
benchmark, failed run or evidence update alone is not that boundary. Fold routine
batching-guidance changes into the capability PR instead of a process-only PR.

At pickup, name the observable capability, included existing issues, their order,
the checks required before dependent execution and the merge-review boundary in
the coordinating issue's Tracking scope. Keep this live batch scope in GitHub;
do not add another progress checklist or create replacement/helper issues. Use
ordered commits and a clear PR description to keep the larger batch reviewable.

Distinguish an implementation prerequisite from an execution or acceptance gate.
A missing fixture or failed native receipt prevents the dependent native run and
acceptance claim. Continue independent authorized implementation, regression tests
and integration work in the same branch when their design prerequisites are met.
An empty Ready queue does not mean an active/Validation issue has no such work.
Inspect the remaining criteria and code before declaring the entire batch blocked.
Never guess native facts, install successful guard stubs, bypass an explicit
design approval or weaken a limit to keep moving. Stop for a real missing decision
or resource only after identifying which remaining work actually depends on it.

List every included issue and its satisfied or remaining criteria in the PR.
Use Closes independently for each fully satisfied outcome and Refs for partial
outcomes and broader gates. Reconcile each issue's status and Project fields
manually; sharing a PR does not make all included issues complete together.
Preserve source-bound evidence and historical failures. A standalone design PR
is appropriate when implementation needs a genuinely unresolved approval; routine
supporting design clarification and evidence belong with the implementation.

## Project fields, views and manual triage

Status has Backlog, Ready, In progress, Review, Validation, Done; Phase has M0–M5
and Later; Priority has P0, P1, P2. Keep these mirrors consistent manually. No paid
automation, new Actions workflow, external synchronization service or tracking
runtime dependency is introduced. Existing local checks remain separate. GitHub's default free sub-issue discovery
workflow may add children to the Project; it does not synchronize labels or
accept evidence. All status-changing and automatic closure workflows are disabled.

- All work: table, `is:issue`, grouped by Phase.
- Current phase: board, initially `phase:M1 is:open`, Status columns and Repository groups.
- Ready next: table, `status:Ready is:open`, grouped by Repository; inspect blockers.
- Acceptance gates: table, `label:"type:tracking","type:acceptance"`, grouped by Phase.
- Completed evidence: table, `is:closed status:Done`, grouped by Phase.

Show Title, Repository, Phase, Status, Priority, Milestone, Parent issue, Sub-issues
progress and Linked pull requests. Update the current-phase filter explicitly
when a capability gate is accepted; no calendar-based phase advancement.

At creation, pickup, PR review, merge and phase acceptance, manually reconcile:
issue state, exactly one status label, one priority, milestone, native parent and
blockers, Project inclusion and all three field values. Check views and privacy.
Issue forms default to Backlog; triage assigns phase/priority/parent and adds the
issue to the Project. Phase milestones remain open until their complete gate is
explicitly accepted against candidate-specific Git evidence. This is a manual
review duty, not a hidden bot or guaranteed automated status transition.

## Recoverable migration and maintenance

The initial migration uses stable hidden body markers
`<!-- nomvium-roadmap:KEY -->` and matches milestone titles and label names.
An ignored one-shot operation journal under `.tools/` retains pre-mutation
metadata, remote IDs and completed operations, with atomic local writes. It is
an audit/recovery aid, never a second live task queue or ongoing synchronizer.

Before retrying an unknown create outcome, read all issues including closed work
and discover its marker; reject duplicate markers. Discover the Project by owner
and exact title before creating it. Reuse IDs. Read native children and blockers
before adding relationships. Snapshot bodies/labels/milestones before changing
existing trackers; preserve unrelated labels, history and external parents. Resume
only unfinished initial operations. Never replay an old status plan over later
human triage. Reconcile deliberate corrections against current remote state.

Use `gh api` with JSON stdin for mutations, fetch every pagination page and retain
sanitized operation/read-back receipts. Restore incorrect metadata from the
journal deliberately; do not delete historical issues or evidence. Read back
counts/states, required labels, milestones without dates, parents/blockers,
Project fields/views/filters/grouping and privacy. If Projects access fails,
continue issues/milestones and record the exact API denial and missing operations.
Repository changes go through signed, DCO-compliant PR review. Never merge the
migration or alter a live system as part of tracking maintenance.
