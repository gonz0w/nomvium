# Disposable OpenBSD filter component test

This narrowly scoped [M3](../milestones/M3/stock-startup.md) research run
checks the stock backend and the current installed **refusals** for #71.
It cannot grant installer custody, an installed profile or #73 acceptance.
Run from the clean signed PR after full verification and separate review.

## Effects and bounds

Use the [sealed 8.0 amd64 syspatch 038 image](openbsd80-scope.md#patched-pilot-evidence-2026-12-23)
as a read-only research input. The controller pins its receipt, disk, QEMU
and firmware, checks patch archives and hashes the actual kernel, NSD and
Unbound tools before fixture operations. Keep the 30 GB aggregate and 10 GB
peak clone budget, including retained test logs. One fresh 8 GiB APFS clone,
one read-only CD, 2 GiB RAM, two TCG CPUs, 1100 seconds, no NIC or forwarding.
Use separate supervised QEMU processes with serial and QMP over private
local sockets. No external accounts, keys, feeds, downloads or host changes.

Set LAB80_IMAGE to the private sealed patch run UUID and invoke
`.tools/venv/bin/python3 -B tools/filter-lab.py`. The only guest writes
are to the new clone. Boot single-user, check and mount filesystems, install
the two candidate Go commands and synthetic files, verify hashes, and require
the unqualified entrypoints to refuse. Use the product compiler, guard and RPZ
fragments in a separate loopback-only fixture. This uses fixed test ports,
a synthetic stub and no production trust anchor. Launch base NSD and Unbound
in the foreground. Compare the authoritative positive control with guarded
refusal, then blocked, excepted and protected answers. Require known waits,
sync, halt and supervisor teardown. Boot that disk cold without the CD,
repeat checks and require invalid standby reload rejection under the guard
and the expired standby observation. Terminate and wait for the original
resolver, remove only the synthetic bad standby, recheck protected bytes,
then start a new guarded resolver. Require refusal again, reload the intact
active file and require serial one and an empty standby before unguarding. No uncertain product ledger is reset.

Require matching input identities through both boots. On success remove only
the run's clone and staged media, retaining private console and teardown
records. Hold failed inputs for the lab operator until the failure is
diagnosed and teardown confirmed. Never restore a failed disk as a new base.
A failed run stays failed. No unattended startup, installer acceptance, DNSSEC,
full-scale resource, outage, upgrade or live network claim follows.

## Native diagnostic evidence

The first signed source `532aa704af637e0822f5db30d3db9bc8b2488902`
failed before installation because this target rejects `ifconfig -l`.
Teardown passed and the base was unchanged. The failed report SHA-256 is
`0b4507468ec8d4338bf9fbfcb0153a24a5a6a3f723a59c3d06f8bbf433cf853d`.
After diagnosis only that disposable clone was retired. The console, staged
inputs and failure receipt remain private.

The corrected diagnostic used signed `93303f82af4e8f30b6a1f11991e98f4a98780f79`,
tree `075530396107b006668d31a45a0c9df63b3e50fb`, after clean verification.
Both boots matched GENERIC.MP#25 and the pinned base tools. Installation and
cold readback matched the two commands, configuration, catalog, RPZ and
fixture script. Both unqualified enrollment selections and the resolver
owner refused. On each boot the authority returned the synthetic A record,
the guarded resolver refused, and after fixture loading the resolver returned
NXDOMAIN for the listed name and the expected A records for the exception
and protected name. A malformed standby reload produced the exact zone read
error. A further guarded query returned REFUSED. Both supervised halts passed.
The sealed base was unchanged and disposable media and clone were retired.
The private report SHA-256 is
`19579a00715f1c0fd55a8e8fab17dcee8548a87759771fb442b0fc556c75e544`.

That diagnostic checked only the active serial before removing the guard.
The cold console also showed an **expired standby**. The product parser
rejects that reply even with active serial one. Those eleven DNS observations
therefore do not qualify product recovery. The revised procedure above
requires a separate resolver lifetime and a clean two-slot observation.
Keep receipts bound to their executed commit.
