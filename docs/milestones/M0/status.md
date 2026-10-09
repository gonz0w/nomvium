# Repository foundation status

Status: Foundation verified; private GitHub bootstrap configured. Updated 2026-10-09.

Scope, lifecycle, architecture proposal, native research, DHCP contract proposal,
security/UI standards, roadmap, stability gate and draft M1 PRD/EDD/Test Design are
recorded. Foundation tooling derives from the inspected EdgeWall/BSD Cloud scripts
with preserved license notices. Local Git is initialized on main.

## Verification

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

## Remaining bootstrap and design gates

M0's no-native-evidence statement above describes the bootstrap candidate.
The maintainer subsequently authorized the isolated [M1 spike](../M1/README.md);
current functional work and limitations are tracked in the [lab guide](../../testing/native-lab.md).

- Private remote `gonz0w/nomvium` and canonical module `github.com/gonz0w/nomvium` are set.
- PR/signature/linear-history/conversation and immutable release-tag rules are
  active; Actions are disabled. See [observed settings](../../engineering/github.md).
- Security reporting uses the existing FWS contact; the private GitHub reporting
  endpoint returned 404. No hosted security scanner or native support is implied.
- Native target refresh and resolver/authority/apply capability evidence.
- Exact EdgeWall producer/consumer contract before M4 implementation.

No service, runner, login item or public repository is enabled by the foundation.
