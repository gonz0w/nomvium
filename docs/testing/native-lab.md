# Isolated native resolver lab

Status: M1 research spike authorized by the maintainer on 2026-10-08.
Related: [M1 scope](../milestones/M1/README.md),
[Test Design](../milestones/M1/TDD.md), [compatibility](../compatibility/matrix.md).

## Boundary and prerequisites

Development tooling only. The harness starts a disposable OpenBSD 7.9 AMD64
snapshot, 2 vCPU/2 GiB, using QEMU TCG. Install QEMU, zstd and OpenSSH development
tools through the host's normal package process. TCG results establish functional
behavior only; performance acceptance requires the representative native profile.
Python and these host tools are not appliance runtime dependencies.

QEMU uses `restrict=on` user networking and a dynamically allocated loopback SSH
forward. No bridge, host mount, LAN DHCP, public listener or external guest route
is created. The base image remains read-only. The runner never accepts a remote
SSH target. Guest root operations are confined to the disposable snapshot.

Image provenance and SHA-256 pins are in
[openbsd-image.json](../../tools/openbsd-image.json), inherited from the reviewed
FWS lab fixture. The upstream is the anyvm OpenBSD builder, not an official
OpenBSD installation image. The public builder credential is fixture material;
the runner must replace it with a fresh private key and verify the old key is
rejected before DNS tests. Credentials and raw logs remain ignored under `.tools/`.
The fixture server is changed to public-key-only authentication and forwarding is
disabled; replacing `authorized_keys` alone did not revoke access in the inherited
image. The runner requires an explicit authentication rejection and verifies that
the new private key still connects, so a network failure cannot masquerade as revocation.

Prepare `.tools/openbsd/` with the two pinned assets from the URLs in the manifest
and decompress the pinned archive to `openbsd-7.9.qcow2` using zstd. Set the directory
to mode 700, private key to mode 600 and base disk to mode 400. An independent copy
of an existing sibling cache is acceptable only when all three digests match.
`make native-lab` checks every digest and rejects symlinked image/assets before boot.
Do not reuse a sibling's active checkpoint or process.

## Experiments and receipts

Run `make native-lab` after `make tools`. Each invocation creates a unique private
run directory, captures tool/image/source identity, rotates SSH access and streams
the fixed [native fixture](../../tools/native/unbound-smoke.sh) into the guest.
No project code is installed on the host or guest as a service.

Base Unbound listens on guest loopback port 15353 and uses its own configuration,
PID, log and private Unix control socket. The script uses synthetic `home.arpa`
records and documentation address ranges. It checks A/AAAA/CNAME/PTR/NXDOMAIN,
UDP/TCP over IPv4/IPv6 loopback, rejection of an invalid candidate, validated file
replacement/reload and restoration of the prior answer. Query postconditions,
not successful control exits alone, determine those results. Base service port
53 and `/var/unbound/etc/unbound.conf` are untouched.

Reports preserve exact OS/patch, binary digests, native version/build/modules,
raw-result digest and source identity. Every expected case must appear exactly
once and pass. A failed run retains its failure; a later pass uses a new directory.
Unverified source/image integrity or teardown prevents a passing report.

A separate supervisor owns the QEMU process group. Controller termination/EOF
initiates bounded TERM then KILL teardown and reaping. Run reports require proof
that the process group is gone. Force-killing the supervisor itself cannot provide
cleanup evidence; such an interrupted run must remain unqualified and its owned
process group must be inspected and removed before continuing.

## Limits and next evidence

This slice has no external recursion, controlled authoritative peer, DNSSEC fixture,
truncated-answer TCP fallback, unauthorized client, continuing load stream, product
controller, interruption matrix, reboot or soak. Empty `syspatch -l` means no
patches reported, not current-patch qualification; restricted networking prevents
online patch installation. A reviewed patched fixture is required for the full
profile. Load and soak budgets remain proposed. No filtering, DHCP, UI, complete
M1 qualification or personal-use approval follows from a passing functional subset.

The first inspected image reports patches 001 through 014 and Unbound 1.24.2.
On 2026-10-08, [OpenBSD 7.9 errata](https://www.openbsd.org/errata79.html)
listed patches through 034, including 023 updating Unbound to 1.26.1. This image
is an obsolete capability fixture. Refreshing it through authenticated native
patch verification, reboot and repeat testing is required before qualification.

Primary references: [QEMU networking](https://www.qemu.org/docs/master/system/qemu-manpage.html),
[Unbound configuration](https://man.openbsd.org/unbound.conf),
[native control](https://man.openbsd.org/unbound-control),
[dig](https://man.openbsd.org/dig), [syspatch](https://man.openbsd.org/syspatch).
