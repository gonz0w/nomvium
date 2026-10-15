# Contributing

Read [agent instructions](AGENTS.md), the active milestone and its PRD/EDD/Test
Design. Use short-lived `codex/` topic branches from current `origin/main` and
focused PRs with Conventional Commit titles. Follow the canonical
[GitHub workflow](docs/engineering/github-workflow.md) and
[stable roadmap index](docs/milestones/github-roadmap-index.md). Inspect open PRs
and native blockers; pick an unblocked Ready issue, read its requirements and
approved design or authorized research scope, and set issue/Project In progress.
Split broad planning outcomes into reviewed implementation slices before coding.
Batch related implementation slices, tests, documentation and evidence into one
coherent PR under the workflow's review-batch guidance. Multiple bounded issues
may share a PR; continue suitable open work instead of opening a PR per helper.
Treat the observable capability as the review boundary. Continue authorized work
after opening a draft PR; finishing a helper, experiment or receipt does not require
a merge request. A blocked native run does not block independent approved code or
tests in the batch. Inspect unfinished active/Validation work when Ready is empty.
Keep explicit approval boundaries and each issue's acceptance criteria intact.
Implementation delivery includes a created or updated PR. Continue until that
review artifact exists; a plan, commit or pushed branch alone is not delivery.
Reuse the batch's PR, keeping it Draft while the capability is incomplete, and
attach it to the task. Report an exact access/approval limitation if PR delivery
is blocked. Fold routine workflow corrections into the implementation PR.
Sign canonical commits and annotated tags; include author DCO sign-off with
`git commit -S -s`. Signatures and DCO trailers serve different purposes.

Install the reviewed tooling with `make tools go-toolchain hooks`, then run
`make verify`. Product changes need appropriate behavioral, contract, parser
fuzz, security and native OpenBSD evidence. Every behavior change updates its
documentation and compatibility status. Fixtures must be disposable and teardown
must be verified. Do not use live DNS, DHCP, gateway or NAS systems as fixtures.

Open PRs against `main` in private [gonz0w/nomvium](https://github.com/gonz0w/nomvium).
Leave them open for Cam to review and squash-merge. Actions are disabled;
source-bound local evidence and relevant native evidence must accompany review.
The [review policy](docs/engineering/review.md) defines the checks and remote rules.
Never silently downgrade signing or claim unrun native gates passed.

Document dependencies, licenses, provenance and removal paths. Never include real
operator query logs, client inventories, credentials or private keys in evidence.
Follow the [document lifecycle](docs/process/document-lifecycle.md).

Use the issue forms and retain exactly one workflow status label. Keep milestone,
Project Phase/Status/Priority, native parent and blocked-by links consistent through
manual triage. PRs use fully qualified Refs for broader gates; use Closes only when
every criterion of that specific issue is satisfied on merge. After review/merge,
reconcile the scoped criteria and evidence before closure. GitHub tracks live work;
Git remains authoritative for specifications, contracts, ADRs, Test Designs and
receipts. Original failed/skipped evidence and broader acceptance stay visible.
