# OpenBSD 8.0 product package and commissioning source

Refs [#80](https://github.com/gonz0w/nomvium/issues/80), #65/#66 and #70/#71/#73;
source preparation began in [PR #219](https://github.com/gonz0w/nomvium/pull/219).
Native and release qualification remain open. Nomvium owns
these recipes, commissioning entries, appliance configuration and instructions.
Bootweave is an external general-purpose installer, consuming product-owned
configuration through its generic schema. Nomvium owns the
[consumer setup and protected input design](../../docs/milestones/M2/bootweave-commissioning.md).
The generic installer contains no Nomvium dispatch, roles or paths.
Another qualified installer can use the same fixed product interface.
This package also stands alone.
Neither a package nor this ABI requires another suite product at runtime.

## Fixed package closure

The two `Makefile`/`PLIST`/`DESCR` recipes use stock
[pkg_create(1)](https://man.openbsd.org/OpenBSD-8.0/pkg_create.1), with no custom
package format, install script, account/credential operation or service hook.
The explicit `source-package` target requires a nonroot native8.0 build and a
new private retained work directory. The default target refuses. There is no
fetch, install, overwrite, signing or cleanup target. Partial builds remain.
The initial recipe targets native amd64/arm64 and explicitly fixes the Go OS,
architecture, worker count and empty inherited GOFLAGS. The package preflight
requires the pinned SDK to report OpenBSD and the host architecture before
the recipe creates its staging directory. Native amd64 and arm64 developers
can bootstrap the SDK with `make go-toolchain`. The archive pins come from
the [Go release metadata](https://go.dev/dl/?mode=json&include=all).
The package recipe itself stays offline. This is not a broader board/media
support claim: each supported device still needs its exact native qualification.

- `nomvium-0.0.0.tgz`: fixed C entry and ten Go command images, plus this
  versioned commissioning contract and Nomvium/Go notices (including Go's bundled
  x/crypto, x/net, x/sys and x/text notices from the same build tool's GOROOT).
  Builds are offline with the pinned local
  Go1.27.5, readonly module graph and two workers. Every entry retains its own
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
Before invoking `pkg_create`, both recipes check their private staging tree
against the fixed `PLIST`. Every declared file and directory must exist at the
declared mode. Files must be regular and single-linked. Extra entries and
symlinks cause the recipe to refuse and retain the stage for inspection.
For the product package the staged public `commissioning.json` must also
match the reviewed source bytes exactly. The check reads at most the
reference length plus one from the staged file and reports no file contents.
It assumes a trusted checkout and an exclusively owned private stage.
The check uses only Python's standard library at build time and cannot
authenticate the resulting archive or rule out later changes.

This is not a substitute for checking actual built ELF, `+CONTENTS`, matching
authenticated base/syspatch files and all library requirements on the target.

OpenBSD8.0 base Unbound is deliberately not repackaged or patched. Its retained
release wrapper1.20 installs the tools in `/usr/sbin`; current fixed Go/C command
admission now consistently binds `/usr/sbin/unbound-control`. Old7.9 research and
failed/source receipts keep their original paths and meaning. No alternate-path
fallback was added. [#70](https://github.com/gonz0w/nomvium/issues/70)
records the stock resolver direction. The package on this branch still pins
the patched NSD dependency described above. Stock integration and native
qualification remain open.

After the inventory check and before archive creation, the
[Go image check](check-go-images.py) reads all packaged Go commands at their final
staged paths. It compares ELF class, byte order, OpenBSD ABI, executable type
and machine with the target. The pinned SDK reads embedded build information
without running the commands. Each slot requires its own main package, module,
SDK version and exact build settings, including role tags, disabled cgo,
trimmed paths and the amd64 v1 or arm64 v8.0 baseline. A mismatch stops
packaging. Inspect the retained stage and build inputs before a fresh build.
Review the expected settings when upgrading the SDK.

This detects accidental substitutions in a trusted private build. Embedded
metadata can be copied or forged. The check supplies no artifact authentication,
C entry or NSD validation, loader evidence or installed qualification.

When the source inventory includes the resolver owner or setup command,
require each listed command to be untagged. The compile-only build also checks each image
before reusing the temporary output path.

Run `make package-openbsd-go-check` for the compile-only check included in
`make verify`. It builds the ten Go commands for amd64 and arm64 with the
same role list, tags and compiler options as the package recipe. The check uses
the pinned local Go toolchain offline and discards its temporary output. Native
C compilation, packaging, and installed behavior require separate evidence.

The [native lab build](../../docs/testing/filter80.md#native-build-evidence-at-858dda8)
produced and installed both amd64 packages. Build NSD first. On an offline
builder without a ports tree, have the build owner sign, verify and install
that exact dependency with pkg_add before invoking the main source-package
target as the unprivileged builder. Verify its installed identity with
`pkg_info -e nomvium-nsd-4.15.2p0`. Preserve any failed stage and use a
fresh one after correcting a missing dependency. These steps are external
to both recipes. The development versions and disposable keys carry no
release authority. Bit reproducibility and product qualification remain open.

## First filter data for the VM

The existing source-tagged updater can [prepare an offline seed](../../docs/milestones/M3/OFFLINE-SEED.md)
as a nonroot user. Keep the per-instance plan, feeds, manual rules and resulting
files outside the public package. The [protected placement and guarded startup source](../../docs/milestones/M3/stock-startup.md) includes a separate resolver owner. Installed qualification remains held. Management enrollment alone cannot load this data.

## Bootweave setup transport

Use the [build-host adapter](bootweave.py) with the reviewed
[stock_site.site_set](https://github.com/gonz0w/bootweave/blob/304b6dc2c058af43d89306082c9a69433e8d03cd/tools/stock_site.py)
function. Pass independently authenticated archive bytes, SHA-256 pins,
trust domains, the separately pinned consumer public key tuple and the
measured setup digest to `assemble`. The root package is
`nomvium-0.0.0.tgz`. Bootweave checks its unique setup member against the
digest. No private site input belongs in the builder or public arguments.

On the trusted OpenBSD build host, supply exactly the two fixed archives
above as immutable bytes, both with consumer authority. Obtain the public
key filename, bytes and SHA-256 pin independently. The adapter runs
`/usr/bin/signify -zV` on private copies before either archive is parsed.
Budget private temporary space for both archives. Use the resulting site
in the separately signed Bootweave companion. Keep signing material off
the build path.

For final preparation call `prepare_installer` with the same inputs and the
trusted [stock ramdisk prepare function](https://github.com/gonz0w/bootweave/blob/304b6dc2c058af43d89306082c9a69433e8d03cd/tools/stock-ramdisk.py).
Use both functions from the reviewed revision in a trusted build process.
Supply the independently verified native supervisor bytes and SHA-256,
absolute paths for media, companion public key, stock install.sub and a
private output parent, plus the companion key and signed manifest pins.
The stock tool verifies the media and matches the regenerated site and
supervisor before staging the overlay. Only public artifacts enter this
step. A successful return cannot confirm target identity or permission to
boot. The signed lab pair is separate from release approval and installed qualification.

The [setup command](../../cmd/nomvium-setup/channel.go) has no arguments.
Its channel implementation checks an original supervisor admission before
requesting a single held root on descriptor 7. It verifies the chroot,
requires placement and retirement before confirmation and checks the final
echo and EOF. No live issuer binds the supervisor, fresh target and one-use
inputs yet. The installed command exits 77 before asking for a grant. It
cannot commission a target or start a service. The VM's socket-pair tests
exercise the transport separately. See the [native experiment](../../docs/testing/filter80.md).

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

## Initial publication ledger source: #65/#80

The next fixed root commissioning stage uses the already specified protected
`publisher.policy` and `publisher.enrollment`, existing root directory/permanent
lock, and the actual exclusively locked management checkpoint. It requires the
fresh generation1 Ready frame with no acknowledgement/pending attempt, exact
manual baseline, policy/incarnation/profile and explicit enrollment SOA serial.
Epoch1 is only a fresh-instance starting value; this stage is never restore,
reset, serial guessing or a substitute for original-target custody.

Source acceptance is exclusive durable creation of existing `native.state` in
**Recovery**, preserving the exact management generation/hash floor and no ACK.
Clean would incorrectly imply native baseline acceptance. Existing state/next,
wrong role/catalog/frame, partial write/rename/readback and unknown cleanup refuse
and retain the original state/ownership. The native fresh-target gate stays false
before every effect. Reuse the actual recordStore transaction, not another state
codec or proof provider. No zone file, daemon/config, DNS query, listener, timer,
credential or publication acknowledgement is created. Ordinary M/P startup must
remain blocked by Recovery until separate native baseline verification/cleanup.

Use focused pure/synthetic owned-file failure checks, scoped vet/cross-compilation
and required static hooks with independent source review. No native run or new
resolver authority follows. The selected two-slot guard still needs native evidence.

The fixed entry is `/usr/local/libexec/nomvium-publication-enroll` with no argv
or stdin input, invoked only by the actual qualified original offline installer.
It requires root, existing `/var/db/nomvium-publication`0750/read-GID and permanent
empty root0600 `native.lock`, root0644 `publisher.policy` and root0640/read-GID
`publisher.enrollment`. It creates only `native.next` then `native.state`, both
root0640/read-GID, using the existing publisher layout. Management enrollment must
already have committed its actual generation1 Ready frame; both permanent locks
remain held through the state commit. Known input closure precedes lock release;
uncertain management cleanup also retains the root lock. Failure never creates a
clean or acknowledged baseline. The sole success line is
`NOMVIUM-PUBLICATION/1 RECOVERY` plus LF; it reports ledger preparation only.
The old nonroot `nomvium-commission` ABI remains unchanged. Neither command
enables native publication, starts a daemon or selects a resolver profile.

### Failure during first enrollment

Both steps sync and close the exclusive writer, then reopen the staged file
read-only without following links. They verify its identity and exact bytes
twice before rename and check the committed file again after directory sync.
If the held inputs, permanent lock or staged name have changed, stop before
rename and preserve the evidence. An uncertain reader close retains the lock.
Publication also checks the locked management frame and its inputs before
rename and before confirming the ledger. Drift detected after rename leaves
the result unknown even when the new ledger is readable.

Each command attempts its fixed success line once. A reported write error or
short count returns exit 77. A lost reply cannot undo a durable write. Require
the exact line and successful exit, keep the target offline on any ambiguity
and never retry enrollment to recover a missing reply.

## Native package measurements

Both recipes pass the native machine to pkg_create with -A. The stock site
builder requires a matching architecture in each packing list. Record the
actual unsigned archive hashes and the staged setup digest before signing.
The [native companion test](../../docs/testing/filter80.md#native-packages-and-lab-companion)
uses separate, disposable package and companion keys. Its output is for
the isolated test only. It grants no release or target authority.
