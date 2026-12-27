# Nomvium appliance requirements for Bootweave

Source/design direction, 2026-10-23: a hardened, preconfigured stock-OpenBSD
appliance with little setup and useful logging/monitoring. Prospective target is
OpenBSD 8.0 ([official release](https://www.openbsd.org/80.html)); amd64 is an
initial qualification candidate, not a product-wide limit. Existing 7.9
receipts retain their original scope. No target/image acquisition, installation,
credential/security change, native execution or deployment follows.

Bootweave is an external third-party general-purpose installer. It owns only
reusable configuration schemas and constrained extension/target operations.
Nomvium owns its appliance profiles, package recipes, setup/commissioning code,
role/path/service mappings and instructions for consuming that generic contract.
No Nomvium name, dispatch, account or runtime dependency belongs in Bootweave.
This document supplies product requirements, not a new installer schema,
arbitrary root hook or positive qualification provider. Nomvium runs
standalone; Bootweave is an optional setup integration, and Aervium/Arxwall/other suite
products are not runtime prerequisites. Optional DHCP integration cannot grant
namespace authority or become necessary for ordinary DNS serving.

## Product and supported-target acceptance

Nomvium's profile belongs in this repository. It must deliver useful
Pi-hole/AdGuard-like DNS filtering, local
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
alternative UEFI path. Nomvium's profile must select explicitly supported generic
board/firmware/device-tree/storage operations; an ISO or an arm64 binary alone is
not a device installer.
Exact model, firmware, NIC/storage, clock/time bootstrap and all peak resource bounds
need qualification. No Nomvium Pi profile or minimum-memory claim is established here.

## Concrete first-workflow needs

- Trusted 8.0 kernel/base/compiler and exact P/M/entry/helper/NSD/Unbound build,
  loader and package inputs. The stock NSD path adopted in [#70](https://github.com/gonz0w/nomvium/issues/70)
  reports observed publication. The older appliance-local completion patch has
  [separate provenance](../../../research/nsd-completion/manifest.json).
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
limits belong to Nomvium's own configuration using generic installer operations.
Existing typed completion
output does not establish a complete appliance audit/health service.

## Bootweave handoff for the first OpenBSD 8.0 target

Cam selected Bootweave's production handoff on 2026-11-29.
[Bootweave PR #94](https://github.com/gonz0w/bootweave/pull/94) delivered
the generic installer for an OpenBSD 8.0/amd64 BIOS VM. The
[reference installation](https://github.com/gonz0w/bootweave/pull/94#issuecomment-7264603727)
used Arxwall. The [Nomvium consumer](https://github.com/gonz0w/bootweave/issues/98)
requires its own package, setup, first boot and restart evidence.

Cam selected separate protected per-instance media on 2026-12-13.
The [commissioning design and tests](bootweave-commissioning.md) distinguish
the public package from the verifier, policy and initial catalog. A third
read-only optical drive is a candidate for native review.

Use the [merged stock setup contract](https://github.com/gonz0w/bootweave/blob/304b6dc2c058af43d89306082c9a69433e8d03cd/docs/design/stock-installer-source.md)
for the consumer review. The public setup declaration identifies a package,
a package-owned executable, its measured digest and fixed arguments.
The supervisor retains the original target and offers the held mounted root
once on the private setup channel. Only the reviewed setup may retain that
channel on descriptor 7. Nomvium must verify the live handoff before writes,
complete durable writes, readback and resource retirement, and wait for the
supervisor's confirmation. Missing acknowledgement leaves a partial install.
The supervisor separately checks channel closure, original child exit and
target release. A successful reference boot supplies no authority to retry.

Nomvium's existing commission command is a nonroot, zero-argument management
operation. Selecting it directly as Bootweave's privileged setup executable
would omit target-channel validation, protected input placement and the role
transition. The [package setup transport](../../../packaging/openbsd/README.md#bootweave-setup-transport) now has a separate command. Live supervisor authentication, input placement and the role transition remain open. Bind its
package membership and digest to the actual built closure when one exists.
Keep per-instance private inputs outside the public setup fields.

| Step | Existing source or decision | Evidence still needed for #71 |
| --- | --- | --- |
| Place packages and inputs | The [package recipes](../../../packaging/openbsd/README.md) and [commissioning ABI](../../../packaging/openbsd/commissioning.json) specify images, paths, owners and modes. This mainline recipe pins a patched NSD package. The [later source checkpoint](https://github.com/gonz0w/nomvium/issues/71#issuecomment-6563868182) records the stock base-path correction in the working source. | Identify authenticated 8.0 base, packages and loaded libraries for the adopted stock backend. Trace the original installer's custody of the never-started target, accounts, verifier, policy, catalog and permanent lock through placement and cleanup. |
| Enroll intended state | The [fixed commission entry](../../../internal/adminauth/commission.go) calls protected bootstrap and enrollment as the dedicated management identity. Its qualification gate currently refuses. | Bind the privileged placement and nonroot invocation to that same target. Verify generation 1 on success. Preserve partial state on interruption. PREPARED records intended state only. |
| Start the resolver and perform an update | [#70](https://github.com/gonz0w/nomvium/issues/70) adopts stock Unbound with one worker, two policy slots and a startup guard, plus stock NSD observed publication. The [updater contract](../M3/UPDATER-OWNERSHIP.md) describes who may wait for the worker and read its outputs. | Qualify the existing foreground owner, guarded first load, original wait/Release and restart wiring recorded in that checkpoint. Bind the installed-profile producer to the actual installer inputs and original owners. Check exact login class, inherited and closed descriptors, executable identity and overlapping resource limits on the target. A PID, rc status, free lock or matching file hash cannot recover lost custody. |

The first installed demonstration is an offline seeded start, an observed
blocked query and a protected private A-record apply/query, followed by restart
and independent queries against the resolver and authority. Record loss of
custody or an uncertain wait as recovery required. Full-feed, continuity,
crash, cleanup and aggregate resource qualification belong to
[#73](https://github.com/gonz0w/nomvium/issues/73). The
[M1 profile](../M1/QUALIFICATION-PROFILE.md) sets the resolver measurement
workload. Its 2 GiB VM allocation and 256 MiB resolver RSS criterion do not
establish the appliance's separate aggregate runtime ceiling of 805306367 bytes.
