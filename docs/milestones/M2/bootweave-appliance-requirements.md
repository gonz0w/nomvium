# Nomvium appliance requirements for Bootweave

Source/design direction, 2026-10-23: a hardened, preconfigured stock-OpenBSD
appliance with little setup and useful logging/monitoring. Prospective target is
OpenBSD 8.0 ([official release](https://www.openbsd.org/80.html)); amd64 is an
initial qualification candidate, not a product-wide limit. Existing 7.9
receipts retain their original scope. No target/image acquisition, installation,
credential/security change, native execution or deployment follows.

Bootweave owns the production installer and constrained target operations. These
are product requirements for that interface, not a private installer, manifest
schema, arbitrary root script or positive qualification provider. Nomvium runs
standalone; Bootweave is a setup integration, and Aervium/Arxwall/other suite
products are not runtime prerequisites. Optional DHCP integration cannot grant
namespace authority or become necessary for ordinary DNS serving.

## Product and supported-target acceptance

Bootweave's four appliance profiles are **Aegvium, Nomvium, Arxwall and Vectivium**.
The later Vectivium appliance selection uses its existing product code; package
and appliance distributions remain independent and Aegvium is optional. Nomvium
must deliver useful Pi-hole/AdGuard-like DNS filtering, local
authoritative records, recursive/selected-upstream resolution and caching, diagnostics
and bandwidth-saving cache behavior. Feed updates, exceptions, protected local
namespaces and failure/recovery behavior must be part of acceptance. A one-record
publisher or a tiny manual blocklist is an integration increment, not this product.
Scheduled pauses and richer policies remain M3 completion work; no proposed filtering
semantics or new publisher authority is adopted by this clarification.

Hardened defaults and minimal setup still require explicit site network/management
bindings, recursion ACLs, private namespace/upstream choices and protected per-instance
administrator enrollment. Do not expose an open resolver or assume common image
credentials. DNS must survive management/source outages without silently disabling
requested filtering. Logging/health, boot/start/use/restart, backup/recovery and both
standalone and optional integration workflows require actual installed acceptance.

VM/bare-metal amd64 and arm64/device media remain extensible supported-target goals;
positive appliance support is per qualified profile. Official versioned [OpenBSD 8.0
arm64 installation instructions](https://ftp.openbsd.org/pub/OpenBSD/8.0/arm64/INSTALL.arm64)
list Raspberry Pi 3, 3 B+, 4, 400, Compute Module 4 and 5. They describe included
U-Boot for standard Pi 3/4 and Pi 5 miniroot media, serial-console differences and
storage recommendations: USB for Pi 3/4 (NVMe on CM4), NVMe preferred for Pi 5.
The [arm64 page](https://www.openbsd.org/arm64.html) notes that Pi 400 can need an
alternative UEFI path. Bootweave must model board/firmware/device-tree/storage
operations explicitly; an ISO or an arm64 binary alone is not a device installer.
Exact model, firmware, NIC/storage, clock/time bootstrap and all peak resource bounds
need qualification. No Nomvium Pi profile or minimum-memory claim is established here.

## Concrete first-workflow needs

- Trusted 8.0 kernel/base/compiler and exact P/M/entry/helper/NSD/Unbound build,
  loader and package inputs. The appliance-local pinned NSD 4.15.2 completion patch
  has [its own provenance](../../../research/nsd-completion/manifest.json).
  Neither a stock replacement nor a point DNS query proves queued-reload settlement.
  Recheck 8.0 leaf pledge/limits, descriptor/wait semantics, filesystem durability,
  daemon compatibility and loader/resource closure before activation.
- Protected fixed entry `/usr/local/libexec/nomvium-entry`, management executable
  `/usr/local/libexec/nomvium-management`, publisher policy/enrollment below
  `/etc/nomvium`, and continuously owned management/publication checkpoints and
  locks. Preserve current root writer, incarnation, generation/revision and replay
  semantics. Matching files do not manufacture enrollment or publisher authority.
- Existing fixed DNS configuration paths `/var/nsd/etc/nsd.conf`,
  `/var/unbound/etc/unbound.conf`, and managed private zone file
  `/var/nsd/zones/nomvium.zone`, installed through the qualified typed backend.
  DNS serving must survive management failure. Management HTTP/template code
  never runs native commands; no new privileged socket or listener is adopted here.
- Model A only: operator-held administrator secret, verifier only on appliance,
  one administrator with assigned private zones. No shared/default image password,
  real verifier, key or account material is created by source work. Initial trusted
  enrollment must be per instance; cold restore/clone must exclude the old writer
  and establish fresh instance identity outside the restored image. Unannounced
  VM rollback/live cloning remain unsupported; local counters cannot detect them.
- Preserve aggregate runtime planning maximum 805306367 bytes, not a qualified
  profile, and unchanged evidence/export maximum 134217727 bytes. Installer/build
  capacity is a separate envelope. No source constant or sampled RSS proves fit.

## What remains before a low-setup appliance exists

The current connected source milestone is one authenticated private A-record
addition/same-owner replacement through the one-shot publisher and independent
query. P/M installed entrypoints still refuse. Full console transport/service
installation, filtering/block explanations, DHCP integration and complete first
release acceptance are not supplied by an installer or by this narrower source.

Logging/monitoring must expose management, resolver, authoritative publication,
validation/filtering and source freshness separately, with bounded redacted audit
and retention. Optional query history is not mandatory telemetry. Recommend base
OpenBSD local logging/rotation and explicit product health output without a suite
collector dependency; actual emission/service integration and privacy/retention
limits need the scoped Bootweave/product contract. Existing typed completion
output does not establish a complete appliance audit/health service.

Next: agree Bootweave's concrete account/placement/service/initial-input/logging
operations, then bind product-owned source to them. Before a native effects
packet, identify the exact 8.0 target and exclusive owner, close the finite resource
profile and qualify patched NSD settlement/continuity/crash/cleanup. Closed fixture
grants remain closed; no older pass is transferred to 8.0 or to a later source head.

The [product8.0 package/commission source](../../../packaging/openbsd/README.md)
now declares the two local package recipes and a fixed no-argument, nonroot
commissioning step. It reuses protected generation1 review enrollment and returns
only PREPARED, with no native acknowledgement. The gate stays closed; Boot's
actual initial input/target handoff, DNS/filter readiness, service composition and
native package/install/use/restart acceptance are not supplied by that result.
