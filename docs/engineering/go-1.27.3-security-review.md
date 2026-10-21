# Go 1.27.3 security repair

The 2026-10-21 source scan reported imported-only
[GO-2026-6809](https://pkg.go.dev/vuln/GO-2026-6809) in `crypto/x509` under
Go 1.27.2, with no called vulnerable symbols. The
[official advisory](https://vuln.go.dev/ID/GO-2026-6809.json) identifies Go 1.27.3
as fixed. Repair this prerequisite before qualifying the management HTTPS path;
do not suppress the finding or present it as a demonstrated deployment exploit.

The five existing platform pins come from freshly authenticated
[official distribution metadata](https://go.dev/dl/?mode=json&include=all).
Nomvium independently hashed the locally retained official Darwin/arm64 archive,
matched the official SHA-256 and extracted a new isolated SDK. All ten executable
leaves in `bin/` and `pkg/tool/darwin_arm64/` passed strict code-signature
verification before any SDK execution, with Google LLC (EQHXZ8M8AV), Developer ID
Certification Authority and Apple Root CA. No binary was re-signed or security
setting changed. The other platform hashes are metadata, not download/execution
evidence. [Projected provenance](go-1.27.3-security-review.json) keeps those inputs.

Shared tools are unchanged. This worktree selects the private SDK and local
build/module caches. Its private scanner is an independently hashed copy of the
retained Aervium development binary: Go 1.27.3, `golang.org/x/vuln` v1.8.0, with
the module checksum matched to that repository's locked tool sums. Nomvium runs
its own source scans; no Aervium check result qualifies this source. Existing
staticcheck 0.8.2 remains offline and uses the selected compiler for source
loading; it is not downgraded to the other repository's 0.8.1. No runtime module
dependency changes.

The existing development-only PGO profile is recaptured with Go 1.27.3 against
the fixed authenticated public-source corpus. The first attempt correctly
refused a symlinked authority namespace; its log/profile remain retained. A new
private canonical copy passed the unchanged source/signature checks. Only
absolute profile string paths are sanitized; raw and sanitized compiler graphs
must match exactly. Earlier profile bytes/metadata remain retained at signed
commit `207d5183c52f421887e07c662f4104e176e9e8e0` and in local evidence. This is
host source profiling, not native execution, product resource acceptance or
permission to exceed the 134217727-byte process maximum.

Fresh exact-candidate checks remain required before draft publication. Historical
Go 1.27.2 native receipts are not rebound to this compiler. No live credentials,
provisioning, recovery, native DNS operation, owner/publisher authority,
deployment or activation is introduced.
