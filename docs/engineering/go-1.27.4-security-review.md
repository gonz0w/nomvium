# Go 1.27.4 security update

PR #219 updates the Go toolchain from 1.27.3 to 1.27.4. The official advisory
lists 1.27.4 as the fix for GO-2026-6859 on the 1.27 release line. The prior
`govulncheck` run reported this advisory against the repository's Go 1.27.3
admin package. Preserve that earlier result with its source revision.

- [Go vulnerability report](https://pkg.go.dev/vuln/GO-2026-6859)
- [Go release history](https://go.dev/doc/devel/release)
- [Official distribution metadata](https://go.dev/dl/?mode=json&include=all)
- [Reviewed archive pins](../../tools/go-artifacts.json)

The five archive checksums and filenames match the stable release metadata.
The Darwin arm64 archive was checked before extraction. All ten executable SDK
files passed strict macOS signature verification against Google's developer
team identifier, EQHXZ8M8AV, before the worktree used the compiler. The other
four archive entries are checksum metadata.

The host-only audit profile was recaptured against the existing authenticated
79-asset public corpus. The Go audit source file hashes match the previous
profile. The raw and path-sanitized profile produced byte-identical compiler
graphs. [Profile provenance](../../tools/bootstrap-authority-review/pgo.json)
binds the capture and preserves the prior profile's source and hashes.

Verification and advisory scan results for the exact candidate belong on PR
#219. Previous compiler results retain their original source revisions.
Native OpenBSD package creation, service startup, and resolver settlement
require separate qualification.
