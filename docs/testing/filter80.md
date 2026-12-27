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
before reloading the intact active file. No uncertain product ledger is reset.

Require matching input identities through both boots. On success remove only
the run's clone and staged media, retaining private console and teardown
records. Hold failed inputs for the lab operator until the failure is
diagnosed and teardown confirmed. Never restore a failed disk as a new base.
A failed run stays failed. No unattended startup, installer acceptance, DNSSEC,
full-scale resource, outage, upgrade or live network claim follows.
