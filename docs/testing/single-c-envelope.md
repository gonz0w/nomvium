# SC-E01 portable preparation component and security-check boundary

Date: 2026-10-19. Refs #177/#55/#22.
Contract: [inert SC-E01 source adoption](../milestones/M1/SINGLE-C-ENVELOPE-TDD.md).

The fixed job-1 producer and once-only diagnostic consumer are implemented in
`tools/unbound-build/single_c_envelope.go`. One debit precedes owner/output
allocation and input copying; malformed facts preserve the complete fixed raw
preparation observation separately from validation. Consumption writes its one
prepaid detached output once. Copies, busy calls and repeats return scalar
refusals. No production account issuer, native runner/callback/FD/permit or launch
path is connected. The 4840-byte component charge is not a complete enclosing B
or SINGLE-C/1 allocation proof; every first result reports all missing families.

## Original evidence and security patch

The original clean implementation at
`13d290e9fa7d06265fc40e4eae6b5a9bd7ab33af` passed `make verify`, focused/race
checks and ten-second/two-worker fixed-root fuzzing with Go 1.27.1. Fresh
independent review cleared its five-file source and independently derived
2384+2360+96=4840. Those results retain their exact original identity; they do not
qualify a later toolchain or source head. Original sandbox EPERM diagnostics
and corrected permitted checks remain separate.

After clarification that routine read-only public technical resources are
authorized, the same bounded `govulncheck` request was retried once. Its client
downloads public indexes and public advisory IDs with no request body; module
matching stays local. Source, credentials and private repository identifiers were
not transmitted. Telemetry and dependency/toolchain downloads were disabled.
The original approval-review denial is retained, not rewritten as a passing scan.

That scan returned 3 against Go 1.27.1. It reported symbol finding [GO-2026-6604](https://pkg.go.dev/vuln/GO-2026-6604)
(Windows `os.Root` junction containment, fixed in 1.27.2) and twelve additional
standard-library module advisories with no reported reachable call in this
selection. Windows is not an adopted runtime target; the finding does not prove
a Darwin/OpenBSD exploit. The original scan nevertheless remains failed.
Its log SHA-256 is
`aa13b167d6300a8f9ef454f62d9f2e2b6d6d6cc8e2dc35ad9db5bec5f0d03a28`.

This same PR updates `.go-version`, the toolchain directive, all five archive pins
and development docs to Go 1.27.2. Hashes match [official public Go release
metadata](https://go.dev/dl/?mode=json&include=all) and the already trusted signed Arxwall pin set. The cached Darwin
toolchain is reused read-only with isolated private caches; no global installation
or native OpenBSD execution occurs. A patch-level source pin cannot rebind old
native receipts or satisfy bootstrap/runtime/resource qualification.

The normal pin check also requires a deliberate refresh of the explicit auditor
PGO profile. The unchanged documented host benchmark completed one full public
79-asset/490-file/eight-header verification under Go 1.27.2, two workers and its
original 120-second guard. Its CPU profile was freshly captured; only absolute
path strings were sanitized, with identical raw/sanitized compiler graphs.
Sample weights were not edited. `pgo.json` records the actual capture source
base plus staged pin delta, source-file hashes, compiler, catalog, raw/sanitized/
graph/log hashes and historical profile provenance. Original 1.27.1 profile,
metadata and graph remain retrievable at 13d290e, with original local copies
retained separately. No validator or assertion was weakened and `default.pgo`
remains absent. This refresh is an explicit development build hint, with no new
default optimization, performance comparison or native admission claim.

## Fresh candidate gates

Run clean signed-candidate `make verify`, focused ordinary/race checks and bounded
fixed-root fuzzing under the exact 1.27.2 pin. Recheck the 4840-byte layout, raw
observation retention, scalar refusal paths and unchanged ten-job denial. Run
source `govulncheck` with the same privacy boundary and review the fresh exact
source independently before normal PR merge gates.

Focused Staticcheck uses the existing v0.8.1 tool with `-checks=all`. The original
base and 13d290e package outputs are byte-identical: 83 inherited diagnostics,
zero in either new Go file. This is zero new findings, not a passing full-package
Staticcheck result. Compare the final candidate against the same base under the
patched toolchain, retain all original outputs and introduce no suppression.
The PR carries actual fresh head/tree/base, commands, results and log hashes;
these required gates are not declared passed by this document.

Native installed authority, complete enclosing/failure/all-branch memory proof,
positive entry, native main/guards/FDs, bootstrap and DNS/security/recovery/stability
acceptance remain open. Every original cap, deadline and evidence-retention
obligation remains intact. Native qualification needs a separate fresh packet.
