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

## Historical scope and live tracking

The no-native-evidence statements above describe the bootstrap candidate.
The maintainer subsequently authorized the isolated [M1 spike](../M1/README.md);
current candidate evidence and limitations remain in the
[lab guide](../../testing/native-lab.md) and compatibility matrix.

The private remote/module and review rules are recorded in
[observed settings](../../engineering/github.md). Security reporting uses the
existing confidential contact; the private-reporting endpoint returned 404 at
bootstrap. No hosted security scanner or runtime support is implied.

Remaining foundation acceptance, native qualification and DHCP contract outcomes
are owned by the [stable roadmap index](../github-roadmap-index.md) and shared
Project. This historical receipt is not a live progress checklist. No service,
runner, login item or public repository was enabled by the foundation.
