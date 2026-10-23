# OpenBSD 8.0 product package and commissioning source

Refs [#80](https://github.com/gonz0w/nomvium/issues/80), #65/#66 and #70/#71/#73;
source preparation in Draft219, not release/native acceptance. Bootweave owns
the stock installer and actual fresh target; this package also stands alone.
Neither a package nor this ABI requires another suite product at runtime.

## Fixed package closure

The two `Makefile`/`PLIST`/`DESCR` recipes use stock
[pkg_create(1)](https://man.openbsd.org/OpenBSD-8.0/pkg_create.1), with no custom
package format, install script, account/credential operation or service hook.
The explicit `source-package` target requires a nonroot native8.0 build and a
new private retained work directory. The default target refuses. There is no
fetch, install, overwrite, signing or cleanup target. Partial builds remain.
The initial recipe targets native amd64/arm64 and explicitly fixes the Go OS,
architecture, worker count and empty inherited GOFLAGS; shell target overrides
cannot silently produce a different package. This is not a broader board/media
support claim: each supported device still needs its exact native qualification.

- `nomvium-0.0.0.tgz`: fixed C entry and seven Go command images, plus this
  versioned commissioning contract and Nomvium/Go notices (including Go's bundled
  x/crypto, x/net, x/sys and x/text notices from the same build tool's GOROOT).
  Builds are offline with the pinned local
  Go1.27.3, readonly module graph and two workers. Every entry retains its own
  qualification refusal; source packaging is not a way to open those gates.
- `nomvium-nsd-4.15.2p0.tgz`: four fixed NSD command images and upstream license/
  source manifest. Its local input is exactly
  `nsd/inputs/nsd-4.15.2.tar.gz`; the existing preparation tool verifies the
  authenticated archive digest and all patch pre/postimages before a new source
  tree is built. It uses the approved appliance-local completion patch, not an
  upstream submission. It conflicts with ports `nsd-*` at the same executable
  paths. It neither replaces base NSD nor asserts a running backend is qualified.

The product package pins that exact NSD package dependency: the documented
`pkg_create -P` special specification `=` matches the supplied default version
exactly. Go/CC/Python are
build inputs, not new runtime package dependencies. NSD's bundled mini_event and
parser avoid a new event-library package. Base libc/crypto/ssl and loader remain
part of the native resource/security closure. Each recipe resolves a required
library only from one regular nonsymlink native-base filename, refusing ambiguous
versions, and supplies the resolved `name.major.minor` to `pkg_create -W`.
This is not a substitute for checking actual built ELF, `+CONTENTS`, matching
authenticated base/syspatch files and all library requirements on the target.

OpenBSD8.0 base Unbound is deliberately not repackaged or patched. Its retained
release wrapper1.20 installs the tools in `/usr/sbin`; current fixed Go/C command
admission now consistently binds `/usr/sbin/unbound-control`. Old7.9 research and
failed/source receipts keep their original paths and meaning. No alternate-path
fallback was added. This path correction does not select the proposed two-slot,
root-refuse, one-worker or allocator profile; that separate decision remains open.

The candidate version names are development inputs, not a released version or
positive dependency closure. Package bytes and bit reproducibility have not been
produced/verified. No package tool, native configure/build/probe or role image has
been executed. A future native build effects packet must cover actual compiler/
configure probes, owned process cleanup and library/package observation.

## Production commissioning ABI1, bounded initial stage

The exact [contract](commissioning.json) is
`/usr/local/libexec/nomvium-commission` with no arguments or input stream, invoked
as the already configured dedicated nonroot management role. It accepts no root
path, supplied FD, fixture switch, identity, secret or serialized freshness proof.
Root invocation fails the existing Bootstrap admission. The command's immutable
native qualification gate currently refuses before every file/credential call.

The real body calls the existing protected Bootstrap, then `EnrollReviewState`.
Trusted setup must first place the fixed root-owned policy/manual catalog and
management-owned verifier,0700 directory and empty permanent lock with their
existing modes. Those are per-instance private inputs, never package defaults.
The original installer must retain its actual never-started target and validate
account/namespace/input custody through this one operation and terminal cleanup.
No pathname, empty directory, hash or this contract grants that authority.

The existing exclusive owner validates principal/reference/incarnation and exact
assigned zones/manual provenance, then commits generation1 using the existing
next/write/readback/file+directory sync/lock-last path. It has **no native
acknowledgement or pending attempt**. Existing state/next refuses; uncertain or
partial output is retained, with no reset, automatic retry or repair.

The sole success line is `NOMVIUM-COMMISSION/1 PREPARED` plus LF. It means intended
review state prepared, not published DNS/filter state, serving readiness, a
transferable capability or finished appliance setup. No issuer fabricates
`native.state`, `filter.state`, filter receipts, zone settlement or a Ready DNS
result. Required initial publisher/filter enrollment, actual protected DNS policy
and service configuration, startup/readback, redacted logging/health and restart
composition remain implementation/qualification work. They must use their own
approved authority, not infer it from PREPARED.

Required acceptance still includes exact8.0 packages/base/loader, fresh target,
root/dedicated role separation, native durable-state failure, NSD queued reload,
resolver complete-load/cache/in-flight/output settlement, full-feed memory/disk/
CPU/FD, continuity/crash/recovery and observed install→protect/serve→restart.
Runtime ceiling805306367 bytes and evidence/export134217727 bytes are unchanged.
No live package, image, credential, security, DNS or deployment effect is allowed
by these source checks. No resolver fork or weaker guarantee is adopted.
