# Go 1.27.5 security update

The commissioning checks for [PR #289](https://github.com/gonz0w/nomvium/pull/289)
reported [GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038) on both the
candidate and its base. The advisory covers resource use while decoding JSON.
[Go 1.27.5](https://go.dev/doc/devel/release#go1.27.5) includes the fix for
the 1.27 series. Keep the original failures and the
[earlier toolchain evidence](go-1.27.4-security-review.md) with their revisions.

## Archive review

Compared the six [archive pins](../../tools/go-artifacts.json) with the
[official release metadata](https://go.dev/dl/?mode=json&include=all).
Only the Darwin arm64 archive was downloaded. Its SHA-256 matched before
extraction. Strict signature checks verified Google's team identifier
`EQHXZ8M8AV` for all ten Mach-O binaries in `bin` and `pkg/tool/darwin_arm64`.
An initial executable-bit scan also selected unsigned shell source in
`lib/time/update.bash`. That script was never run. The signature result
covers the compiled tools only.

## Development profile

The [profile metadata](../../tools/bootstrap-authority-review/pgo.json)
binds a fresh host capture to the public corpus, SDK and source. The audit
sources were unchanged. Checked all 79 public asset lengths and digests,
then ran one iteration of `BenchmarkReviewSourceCost` with two Go workers,
PGO disabled and the existing 120-second guard. The benchmark verified the
signatures and reproduced the 490-file source transcript.

Replaced 60 absolute path strings in the CPU profile. The raw and sanitized
profiles produced identical compiler graphs with `go tool preprofile`.
The profile remains opt-in for development. OpenBSD package creation,
installation, resource limits and service behavior require native evidence.
