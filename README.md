# Nomvium

Private DNS management, resolving, ad blocking, and DNS security on OpenBSD.
Go supplies management and operator tools; server-rendered HTML5, project-owned
CSS, and HTMX supply the console. Independent native DNS daemons serve queries.

Project identity: **nomvium**. One private repository:
[gonz0w/nomvium](https://github.com/gonz0w/nomvium). Go module:
`github.com/gonz0w/nomvium`. No public release is configured. License: BSD-3-Clause.

The maintainer confirmed private LAN/VPN scope on 2026-10-08. Public authoritative
hosting is deferred. Private authoritative forward/reverse zones remain in scope.
Personal deployment requires demonstrated native stability and explicit acceptance;
starting development does not authorize live network cutover.

## Current status

Repository foundation and an isolated native qualification spike. There is no DNS
product, installed service, completed qualification or production support claim. Unbound is
the preferred resolver candidate. The authoritative backend and exact native
configuration/apply mechanism require evidence before adoption.

Read the [product requirements](docs/product/PRD.md),
[architecture](docs/architecture/baseline.md),
[roadmap](docs/milestones/ROADMAP.md), and
[first milestone packet](docs/milestones/M1/README.md).
The [stability gate](docs/testing/stability-gate.md) governs personal-use readiness.

## Development

```sh
make tools go-toolchain hooks
make verify
```

Python 3.14.7 and Go 1.27.1 match the inspected EdgeWall foundation. Bootstrap
installs checksum-pinned development tools into ignored `.tools/`. The Go programs
are a development toolchain smoke check, a synthetic signed-zone fixture writer,
and a bounded native continuous-query recorder.
One native-only C research fixture qualifies OpenBSD user tracing under confinement;
it is compiled with the guest's base compiler and does not install a service.
A native-only Go research fixture safely reconstructs pinned resolver sources;
it authenticates inputs with base `signify` and does not compile or run them.
A separate native-only Go runner compiles an uninstrumented private Unbound control
with base tools after that authentication gate. It records build identity; rebuilt
DNS serving and stock/rebuilt behavior comparison remain separate research gates.
The fresh-state comparison collected 27 cases per arm and measured daemon
confinement. Separate corrected host analysis verifies the evidence; both original
failed reports remain retained. The next [scoped UDP probe design](docs/milestones/M1/UDP-PROBE-EDD.md)
separates timer expiry, reply rejection and worker error conversion. Native emitter
implementation and native probe evidence remain pending. A development-only Go
record decoder/lifetime checker and scoped full-kdump envelope checker reject malformed
or incomplete synthetic probe evidence. Collector/raw-trace/summary authentication
and packet correlation remain pending. An isolated C emitter core now has portable
injected encoding/errno/fault/callback tests; placement in Unbound and actual native
emission remain pending. An in-memory research patch checker requires exactly the
six designed targets, reviewed patch/pre/post hashes and exact hunk positions.
An owned-copy adapter now has portable full-tree, link, mode, drift and failure
checks. A disposable native runner now executes those synthetic filesystem cases
under `022` and `077` creation masks; all 106 reviewed test nodes passed on
OpenBSD 7.9 AMD64 with verified cleanup. Both earlier failed runs are retained. Authenticated
official-source application and probe integration remain pending.
Production confinement and stability
remain pending.
An OpenBSD cross-build establishes
build wiring, not working DNS or native support. See the
[development guide](docs/engineering/development.md) and
[foundation status](docs/milestones/M0/status.md).
The development-only [native lab](docs/testing/native-lab.md) starts M1 functional
experiments in a disposable OpenBSD guest; it cannot establish personal-use readiness.

## Design entry points

- [Security and trust boundaries](docs/security/threat-model.md)
- [DNS backend research](docs/research/dns-services.md)
- [EdgeWall and other DHCP sources](docs/integrations/dhcp.md)
- [BSD Classic UI baseline](docs/ui/baseline.md)
- [Compatibility and evidence](docs/compatibility/matrix.md)
- [Accepted scope decision](docs/adr/0001-private-scope-and-stability.md)
- [Contribution and review](CONTRIBUTING.md)
