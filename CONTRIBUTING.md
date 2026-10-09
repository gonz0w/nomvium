# Contributing

Read [agent instructions](AGENTS.md), the active milestone and its PRD/EDD/Test
Design. Use short-lived `codex/` topic branches from current `origin/main` and
focused PRs with Conventional Commit titles. Link nontrivial work to its design
or research question. Preserve the existing M1 branch for its initial backlog PR.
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
