# Development and verification

Use Python 3.14.7. Install selected tools inside the repository:

```sh
make tools go-toolchain hooks
make verify
```

Bootstrap verifies downloaded archive hashes and requires hash-pinned PyYAML
binary wheels. Go 1.27.5 uses repository-local caches and disables automatic
toolchain switching. Tool pins require ordinary review when updated. The
[1.27.5 security repair](go-1.27.5-security-review.md) addresses GO-2026-7038.
The repository check requires all six SDK targets, matching versioned archive
URLs and SHA-256 syntax. Review each digest against the official distribution
metadata before changing any pin. Bootstrap verifies the selected archive.
Earlier source, native and profile evidence retains its original compiler.
Changing the source/toolchain pin does not qualify a new native bootstrap or
rebind historical native receipts. No host service or global package is installed.
SSH signing uses the existing sibling signing key outside the repository. The
local allowed-signers file under `.tools/` trusts the inspected maintainer public
key for verification. Recreate it deliberately on another checkout; bootstrap
does not generate keys or silently trust arbitrary signers.

`check` inspects text, links, configuration, required documents and obvious secret
patterns. `lint` runs ShellCheck. `test` runs meaningful foundation regressions in
disposable Git fixtures. `secrets` runs Gitleaks. `go-check` checks formatting,
vetting and Go tests, runs a toolchain smoke executable, and cross-builds that
executable for OpenBSD AMD64. No product behavior is exercised by that executable.

`test` also requires a C99 development compiler available as `cc`. It compiles the
private UDP emitter regression executable with warnings as errors in a disposable
directory. Its clock/tracing hooks are injected host shims: these tests and optional
host sanitizers do not establish OpenBSD compilation, actual `utrace`, Unbound probe
placement or native support. The default emitter's tracing hook requires OpenBSD;
no compiler or C runtime dependency is added to the Go product.

The development-only `tools/research-patch` Go library checks six-target diagnostic
patches in memory using reviewed patch/pre/post hashes and exact hunk coordinates.
`make verify` includes its tests/vet and OpenBSD AMD64 cross-build. Run its additional
portable race and bounded parser gates with `sh tools/go.sh test -race
./tools/research-patch` and `sh tools/go.sh test ./tools/research-patch -run=^$
-fuzz=^FuzzPatch$ -fuzztime=30s -parallel=2`. It performs no filesystem operations;
native source authentication/application integration remains pending.

Its owned-copy adapter requires a caller-controlled mode-0700 `os.Root` capability,
independent full-source content/mode receipts and an absent candidate child. Host
filesystem regressions check link/mode/ownership/budget rejection, independent copies,
retained partial failures and original/candidate postconditions. `make verify` also
cross-compiles its test executable into ignored `.tools/build/`; that establishes
test build wiring only. The disposable `--research-copy-cap` lab mode executes
synthetic filesystem tests under `022` and `077`; [native evidence](../testing/native-lab.md#native-copy-capability-evidence)
records 106 passing nodes with verified teardown and retained earlier failures. The authenticated official source/private unchanged build/copy chain
remains a separate pending gate. Failed
copies retain private artifacts and never return a complete accepted tree identity.

The host-only Go signed-zone fixture writer adds wire/signature/overwrite regressions
and bounded fuzz/race checks. Its actual DNS behavior is checked independently by
native Unbound and NSD. `make lab-patches` prepares a reviewed offline patch mirror;
`make native-lab` runs isolated experiments after signature verification and a patched
reboot. These are explicit development actions, separate from ordinary `make verify`.
See the [lab guide](../testing/native-lab.md) for prerequisites and limits.

The bounded continuous-query recorder adds malformed/compressed DNS and fragmented
TCP-frame regressions, race/fuzz checks, and an OpenBSD AMD64 cross-build. The lab
executes it natively through fixture publication-worker crashes and reloads.
Its raw trace is independently checked against the fixed synthetic response corpus;
missing/error samples cannot be replaced by aggregate success claims. Fixture service
login classes and sampled resources are research evidence, not a product service or
load qualification.

The canonical module path is `github.com/gonz0w/nomvium`, matching the private remote.
Read the [review policy](review.md), [M1 packet](../milestones/M1/README.md), and
[foundation status](../milestones/M0/status.md) before reporting readiness.
