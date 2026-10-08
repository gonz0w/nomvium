# Local review policy

Foundation checks run in the foreground with `make verify`. No hosted workflow,
self-hosted runner, background scheduler, success-status publisher or host service
is configured. This selects NAS's local-evidence approach for the initial DNS
foundation; it does not copy EdgeWall's runner arrangement implicitly.

Before publishing a change, inspect the complete diff, verify signed contributor
commits and author DCO trailers, and run checks from a clean identified candidate.
Attach source/tree/base, actual PR title, commands/results and relevant native
evidence to the PR. Local hooks are bypassable; they do not enforce remote review.
`tools/check-dco.py BASE_SHA HEAD_SHA` checks matching author trailers. Use
`git verify-commit` for each contributor commit and `git verify-tag` for release
tags against configured trusted signing keys. Do not describe DCO as signature
verification. No automated source-bound review harness is adopted yet.

An uncommitted foundation run validates its working files only. Before remote
bootstrap, record the signed candidate and repeat verification. Configure remote
PR/signed-history/linear-history/conversation rules and immutable release tags;
verify actual settings rather than claiming local policy applied them remotely.

Product changes add go vet/test, focused staticcheck and govulncheck, bounded
parser/security fuzzing and race checks where supported. Native security, recovery,
performance and accessibility gates remain separate. A skipped capability cannot
be counted as passing. Keep fixture credentials and unsanitized logs ignored.
