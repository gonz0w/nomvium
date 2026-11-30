# Repository foundation status

## Maintainer decision

On 2026-11-29 Cam accepted the M0 repository foundation and design baseline
for [gate #21](https://github.com/gonz0w/nomvium/issues/21). The decision covers
the private repository, pinned development tools, signed review workflow,
standalone project identity, issue-driven roadmap, private-first scope and
draft milestone designs. Native behavior and personal-use readiness have their
own acceptance gates.

Each reviewed contributor commit below passed `make verify` on its identified
host candidate. Each signed squash preserves the reviewed tree and author sign-off.

| Foundation outcome | Reviewed contributor commit | Merge and evidence |
| --- | --- | --- |
| Pinned tool bootstrap and private signed review (#28) | `5cfd77b5ff2295c3731e003f734d0a57a131140d` | 14 Python regressions, Go smoke and OpenBSD/amd64 cross-build. [PR #1](https://github.com/gonz0w/nomvium/pull/1) · [merged tree](https://github.com/gonz0w/nomvium/tree/54a24a58a349ce20a3f3a6df4899502ad9514078) |
| Standalone Nomvium repository and Go module (#29) | `cc4e0bab873ca05402a2a73e1e85c5e4938d7721` | Private repository identity read back after the rename, with 97 Python regressions and Go checks. [PR #5](https://github.com/gonz0w/nomvium/pull/5) · [merged tree](https://github.com/gonz0w/nomvium/tree/1f2eff85a8d56514c4df28f390fd65af6555439c) |
| Issue-driven roadmap, contribution and evidence workflow (#30) | `956285c9f1619c8500e71469f1949f049daa4603` | Final rebased candidate passed 170 Python regressions and Go checks. The migration receipt covers Project fields, issue relationships and repeatable readback. [PR #85](https://github.com/gonz0w/nomvium/pull/85) · [merged tree](https://github.com/gonz0w/nomvium/tree/d9b3cce8a3f81e057bb0e7c31aed9951d84fc2f8) |

### Requirement traceability at M0

The [product requirements at the roadmap merge](https://github.com/gonz0w/nomvium/blob/d9b3cce8a3f81e057bb0e7c31aed9951d84fc2f8/docs/product/PRD.md)
define DNS-01 through DNS-12. M0 establishes their scope, design direction and
route to qualification. The following records identify what the maintainer reviewed.

| Requirements | M0 evidence |
| --- | --- |
| DNS-01, DNS-02, DNS-04, DNS-07 | The draft native resolver design and Test Design identify OpenBSD, resolver transports and validation, namespace isolation, serving continuity and recovery experiments. [M1 packet](https://github.com/gonz0w/nomvium/tree/d9b3cce8a3f81e057bb0e7c31aed9951d84fc2f8/docs/milestones/M1) |
| DNS-03, DNS-05, DNS-06 | The roadmap assigns private authority, filtering and DHCP integration to M2, M3 and M4. The proposed DHCP contract describes source ownership and lease freshness. [Roadmap](https://github.com/gonz0w/nomvium/blob/d9b3cce8a3f81e057bb0e7c31aed9951d84fc2f8/docs/milestones/ROADMAP.md) · [DHCP proposal](https://github.com/gonz0w/nomvium/blob/d9b3cce8a3f81e057bb0e7c31aed9951d84fc2f8/docs/integrations/dhcp.md) |
| DNS-08, DNS-09, DNS-10 | The architecture and threat model identify privilege separation, management boundaries, resource limits and protected data. The stability gate defines later resource-pressure and restore evidence. [Architecture](https://github.com/gonz0w/nomvium/blob/d9b3cce8a3f81e057bb0e7c31aed9951d84fc2f8/docs/architecture/baseline.md) · [Threat model](https://github.com/gonz0w/nomvium/blob/d9b3cce8a3f81e057bb0e7c31aed9951d84fc2f8/docs/security/threat-model.md) · [Stability gate](https://github.com/gonz0w/nomvium/blob/d9b3cce8a3f81e057bb0e7c31aed9951d84fc2f8/docs/testing/stability-gate.md) |
| DNS-11, DNS-12 | The qualification packet and scope decision require disposable native evidence and explicit personal-use acceptance. The rename preserves an independently buildable repository and module. [Scope ADR](https://github.com/gonz0w/nomvium/blob/d9b3cce8a3f81e057bb0e7c31aed9951d84fc2f8/docs/adr/0001-private-scope-and-stability.md) · [Identity PR](https://github.com/gonz0w/nomvium/pull/5) |

The subsequent foundation maintenance issues retain their own dispositions.
Cam accepted the single historical squash sign-off name mismatch for #223.
Its canonical DCO result remains failed. [Advisory standards #207](https://github.com/gonz0w/nomvium/issues/207) · [Backlog workflow #221](https://github.com/gonz0w/nomvium/issues/221) · [Method adoption #223](https://github.com/gonz0w/nomvium/issues/223)

## Historical bootstrap receipt, 2026-10-09

The foundation was verified and the private GitHub bootstrap was configured.

Scope, lifecycle, architecture proposal, native research, DHCP contract proposal,
security/UI standards, roadmap, stability gate and draft M1 PRD/EDD/Test Design are
recorded. Foundation tooling derives from the inspected EdgeWall/BSD Cloud scripts
with preserved license notices. Local Git is initialized on main.

### Verification

Host: macOS ARM64. Python 3.14.7, repository-local Go 1.27.1, ShellCheck 0.11.0,
Gitleaks 8.30.1 and PyYAML 6.0.3. Fresh checksum-pinned `make tools go-toolchain`
bootstrap passed; no global tools or host services were installed.

`make verify` passed: repository text/configuration/license/link checks, ShellCheck,
all 14 foundation regression tests, Gitleaks with no findings, Go formatting/vet,
toolchain smoke execution and OpenBSD AMD64 smoke cross-build. The smoke package
has no behavioral Go tests; the Python regressions test foundation safeguards.
No native DNS behavior is implied by these results.

Local commit hooks and SSH signing use the same existing public-key identity as
NAS/FWS. The final signed candidate, tree identity and post-commit verification
results are retained in ignored `.tools/foundation-verification.json`; the
maintainer reviews the actual Git candidate. No native DNS test, product runtime,
fixture installation or personal-use acceptance has occurred.

## Historical scope and live tracking

The no-native-evidence statements above describe the bootstrap candidate.
The maintainer subsequently authorized the isolated [M1 spike](../M1/README.md);
current candidate evidence and limitations remain in the
[lab guide](../../testing/native-lab.md) and compatibility matrix.

The private remote/module and review rules are recorded in
[observed settings](../../engineering/github.md). Security reporting uses the
existing confidential contact; the private-reporting endpoint returned 404 at
bootstrap. No hosted security scanner or runtime support is implied.

Foundation tracking, native qualification and DHCP contract outcomes
are owned by the [stable roadmap index](../github-roadmap-index.md) and shared
Project. This historical receipt is not a live progress checklist. No service,
runner, login item or public repository was enabled by the foundation.
