# Private GitHub bootstrap

Observed 2026-10-09 after the maintainer requested alignment with NAS, FWS and
EdgeWall and a PR workflow. Repository: private
[gonz0w/dns](https://github.com/gonz0w/dns); default branch `main`.
The signed foundation `8db376ea6ca7e48b414554521a16e9103e251da6` was seeded
before protections. Research history remains on its original branch and is
submitted through a separate initial backlog PR, without rewriting native
source identities or merging it into main.

The matching inspected siblings are `gonz0w/horvium`, `gonz0w/bsdcloud-core`
and `gonz0w/arxwall-core`. DNS selects NAS's foreground local evidence model;
FWS/EdgeWall self-hosted workflows are not adopted. Rules and settings were
applied through GitHub's API and read back, rather than inferred from local files.

| Setting | Observed state |
|---|---|
| Visibility / identity | Private; module `github.com/gonz0w/dns` |
| Main ruleset | [24792193](https://github.com/gonz0w/dns/rules/24792193), active; PR, signature, linear history and resolved conversations; deletion/force push blocked |
| Review / bypass | Zero required independent approvals in solo phase; no mandatory CODEOWNERS approval; no bypass actors |
| Release ruleset | [24792194](https://github.com/gonz0w/dns/rules/24792194), active; `v*` updates/deletion blocked |
| Merge modes | Squash only; auto-merge disabled; delete merged branch enabled |
| Actions / checks | Actions disabled; no required remote status checks; maintainer reviews local evidence |
| Dependabot alerts | Enabled; API read returned 204 |
| Signing identity | Existing sibling ED25519 public key registered with GitHub; fingerprint `SHA256:WpNW92sz/Bjd1IRS7CDOIK7F4sYYE1k3fpQBW+DcLuY` |
| Private reporting | GitHub endpoint returned 404; [security policy](../../SECURITY.md) uses the existing FWS confidential email contact |

Raw API/bootstrap/local verification receipts stay in ignored `.tools/`; they
contain no fixture credentials in the shared record. Actions being disabled does
not constitute CI success. No hosted code scanning, subscription-dependent
security capability or independent attestation is claimed. See the
[review procedure](review.md); full native stability and personal-use acceptance
remain separate gates. Both initial PRs stay open for maintainer review.
