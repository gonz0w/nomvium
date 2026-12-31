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
three read-only CDs, 2 GiB RAM, two TCG CPUs, 1700 seconds, no NIC or forwarding.
Use three separate supervised QEMU processes with serial and QMP over private
local sockets. No external accounts, feeds, downloads or changes to host settings.
The normal second boot may generate standard ephemeral guest host keys
and run base startup tasks inside the clone. No keys are imported, exported
or reused. Keep the disk private until verified teardown and disposal.

Set LAB80_IMAGE to the private sealed patch run UUID and invoke
`.tools/venv/bin/python3 -B tools/filter-lab.py`. The only guest writes
are to the new clone. Boot single-user, check and mount filesystems, install
the setup, enrollment and resolver owner commands and synthetic files, verify
hashes, and require the unqualified entrypoints to refuse. Use the product compiler, guard and RPZ
fragments in a separate loopback-only fixture. This uses fixed test ports,
a synthetic stub and no production trust anchor. Launch base NSD and Unbound
in the foreground. Compare the authoritative positive control with guarded
refusal, then blocked, excepted and protected answers. Require known waits,
sync, halt and supervisor teardown. Boot that disk cold without any CD,
repeat checks and require invalid standby reload rejection under the guard
and the expired standby observation. Terminate and wait for the original
resolver, remove only the synthetic bad standby, recheck protected bytes,
then start a new guarded resolver. Require refusal again, reload the intact
active file and require serial one and an empty standby before unguarding. No uncertain product ledger is reset.

Require matching input identities through both boots. On success remove only
the run's clone and staged media, retaining private console and teardown
records. Hold failed inputs for the lab operator until the failure is
diagnosed and teardown confirmed. Never restore a failed disk as a new base.
A failed run stays failed. No unattended product startup, installer acceptance, DNSSEC,
full-scale resource, outage, upgrade or live network claim follows.

## Installer and unattended boot experiment

The public CD contains the script, Go commands, native tests, configuration
and manifest verified against an independent host measurement. A second CD
carries the fresh run identifier. A third carries only synthetic catalog and
RPZ bytes. Use the guest's MAKEDEV for cd2 if absent. Mount each read-only.
Before placement the host sends an independent digest over the three
ordered hashes of that marker, catalog and RPZ on the private console.
Reject a swapped binding, check the real binding and exclusively create
an attempt directory. Never substitute a writable disk. These are device and integrity tests outside
the installer ramdisk. They do not authenticate real site data.

Exercise the [setup transport](../../cmd/nomvium-setup/channel.go) with
local Unix socket pairs and a read-only observer. Test valid transfer,
wrong target, lost custody, extra descriptors, truncation and acknowledgement
loss. No real boot supervisor is impersonated or admitted as trusted.
The separately built recovery test runs only inside a new private chroot
on this clone. It uses synthetic inputs and actual protected placement,
enrollment, file sync and the filter writer to stop at confirmed Loading.
No process is given positive daemon qualification. Retain the exact state
digest before halt. The normal second boot has no controller input. A
clone-only rc.local runs a fresh test process that must parse the interrupted
ledger, reject startup and reject conversion to Clean without the original
writer. Require unchanged state bytes before and after the test. Keep
this refusal separate from the stock DNS exercise, which uses other paths.
Do not install rc.local, test binaries or synthetic inputs in the package.
A second private root independently prepares the same seed. The original
writer must commit Loading before asking a test parent for each of the
nine fixed startup operations. Check the actual served RPZ and catalog
against protected files before and after each operation. Require the stock
reply parser, transcript, confirmed file guards, seed retirement and real
Clean commit. The test parent uses the loopback configuration and owns
only the fixed control helpers. It cannot issue an installed profile.
The cold reader must recompile from Clean, repeat the guarded sequence
after retiring the failed standby process and preserve that ledger exactly.
The two state digests must differ. Neither ledger authorizes the other.

The clone-only rc.local captures runtime identity then returns. Require
getty and a serial login prompt without logging in. Run the cold tests
from the background worker and check a changed, checksum-verified relinked
kernel before halt. No host password or guest login is used.
Do not infer a power-loss or production recovery result from orderly halts.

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

Two fresh clones of signed, verified `6783c3b` stopped before fixture
installation. All three optical devices attached. A delayed floppy probe
interleaved with the kernel and resolver hash lines in both serial captures.
The strict runtime check rejected both frames. Teardown passed, the sealed
base was unchanged and the two clones were retired. Failure report SHA-256
values were `1fc87c3fcceef13ad272f687336c4bb56c4f49307cb95d74a1ea57b2dc2dad18`
and `fa55708e22f7ca4fb3ae2600b9271455177c96844d4e4729f1cf54fed0fb4af0`.
Wait eight seconds before the first measurement. Reject extra lines as before.

Signed `6fcb441` passed full verification. Its separate silent sleep command
let the kernel's LF-CR diagnostic immediately precede the shell status
instead of the required CR-LF. The controller timed out before installation.
Teardown passed with the base unchanged. Retired that clone and kept report
`dd7313f62addedcf5e75e767f1a40718ef4e350946efb622d996f7671dad955f`.
Run the delay within the measured command before its output begins.

The earlier signed `bb61b2e` test passed 12 DNS observations, setup
transport and interrupted Loading refusal. Its rc.local deliberately halted
during rc, so it did not establish completed startup. The sealed base was
unchanged and teardown passed. Private report SHA-256
`dad771c87a0ccf864e7cb9c20a92a5379545dae181851fabe16914a3bf4eee2c`.
The multiuser and acknowledged-state checks above require a new run.

Signed `5686a94` passed verification and first load, then booted to login.
The guest halted with no result frame visible on the inherited console.
The waiting controller was interrupted after the observed halt. Both
teardowns passed and the sealed base was unchanged. Offline diagnostic
markers for restart and relink cannot qualify that run. Retired the failed
clone, retaining report SHA-256
`dd82605f139a46f73951ebd4e9cbf065539d9fbd121078c61bc515d701128b20`.
Open tty00 afresh for the worker's result after login. Require a single
complete success frame between the prompt and the observed system halt.

## Live consumer binding and relinked restart

Use the [consumer experiment](../milestones/M2/bootweave-commissioning.md#consumer-binding-experiment-for-71)
only in this NIC-free clone. Independently pin the launch image and setup
before invoking the test. The controller checks the measured boot kernel
and observes the root from the original single-user shell. It admits
only a fixed-size challenge, never a command from the guest. A fresh
one-use host signing process has no key file. The guest receives public
verification material over the private serial link. Retain no private
key or credential. The only new guest writes are fixed synthetic seed
files in place of the former shell copies.
After each successful boot check teardown and unchanged inputs. Permit
one additional media-free normal boot on this same disk, within a total
1700 seconds and the same aggregate storage bounds. Require the exact
kernel digest from the prior verified relink, unchanged tools and patch
inventory, a new relink and both original ledger digests on each restart.

Signed `9bfdaf9` passed full verification and review. During the first
native binding attempt the test consumer exhausted its memory allowance
reading /bsd with io.ReadAll. It stopped before sending the challenge.
The host deadline expired, teardown passed and the sealed disk matched.
Retired only the diagnosed clone. Failure report SHA-256
`ddd2930a082405355cd72488d01f0c67d6768108fa456d0fe120d810add332dc`.
Stream the kernel and executable digests through a 32 KiB buffer. Keep
only the two bounded synthetic seed files in memory for placement.

## Native package and stock setup function test

Only on the private disposable clone, use base pkg_create, signify and
pkg_add for one synthetic package with a no-argument lab consumer. Generate
a fresh disposable signing pair in the clone, never export it, never use
real trust material and retain no signing key across boots. Check the
signed package before adding it. Keep its benefit limited to this
experiment. Preserve the signed archive on failure until verified teardown
and disposal. No host trust store changes are permitted.

Read Bootweave's stock hook from the separately supplied checkout at the
pinned source digest. Test its package identity, target and setup functions
as a unit, without invoking the installer or its bootstrap entry. Require
the unchanged redirections and clean environment, a separately executed
consumer inheriting only the intended setup channel, a live serial round
trip, exclusive placement, acknowledged completion and successful hook exit
with the same package member and root. Require a deliberately incorrect
setup digest to fail before any grant. Preserve prior media-free boots,
DNS, recovery, runtime, cleanup and ledger checks. A stock setup function
test cannot admit production deployment or establish RAMDISK_CD custody.

Signed `b440843` passed full verification and independent source review.
The native pkg_create completed, then signify could not find the archive
with the expected .tgz suffix. The OpenBSD 8.0 PkgCreate module uses the
supplied output name verbatim for a new package. Teardown passed, the
sealed base was unchanged and the failed clone was retired. Report SHA-256
`d73a834eec2b233a9419643a7793ac0c3a51b83672976228b23bd2ff51076497`.
Supply the complete archive filename and check nonempty output before signing.

## Stock package phase and media admission

For the build-host checks, require both Nomvium and its exact packaged
NSD dependency under consumer trust. Intercept signify at each position.
Reject absent signatures, failures, timeout, altered bytes, substituted keys,
incomplete inventories and a changed supervisor before publishing output.
Pass the same authenticated bytes through site assembly and compare the
result with the signed companion through the original stock ramdisk tool.
A build fixture cannot certify a release or grant disk access.

In the disposable clone only, verify the pinned hook before running its
separate package phase. Require the guest-signed synthetic archive to fail
with an unrelated public key and pass with its own key. Test the pinned
bw_prepare and bw_packages functions before setup. A wrong digest must
refuse without installing the member. A matching digest must install it
through normal signed pkg_add. Check the consumed attempt refuses a second
prepare. The archive fingerprint for this check is local to the clone,
not an independent release pin. Require all six markers exactly once in order.
Continue with the original host measurements, setup, two media-free boots,
DNS checks and ledger comparisons. Do not run bw_bootstrap on this guest.

The previous setup-only run at b766fc9 passed 19 DNS observations and
three teardown checks with unchanged base and ledgers. Report SHA-256
`e7e6ba5601a428d177bf24aa4317ca7a932e38853e5fd4db545e8114cc1e6ef6`.

## Native packages and lab companion

Use a separate build clone. The controller holds the authenticated OpenBSD
8.0 amd64 ISO, checks all six sets, the compiler archive and pinned native
Go SDK, and admits local development packages through normal signed pkg_add.
Use the verified Bootweave 304b6dc tree and signed Nomvium candidate. Run
the native [recipes](../../packaging/openbsd/README.md#fixed-package-closure)
as a nonroot builder. Keep the independently held digests of the supervisor
from a successful Bootweave `make verify-stock`, the two unsigned archives
and the packaged setup executable. The Go roles require the native SDK.
No product or supervisor runs in the builder.

The reviewed local layout uses an isolated 4 GiB, two CPU, no-NIC build
guest, a sealed-base clone and a separately confirmed new 6 GiB scratch
disk. Budget 30 GB allocated and 14 GB peak including retained logs.
Use supervised single-user lifetimes of at most 1,800 seconds each.
Verify halt, teardown, disk and input digests between lifetimes. Keep
`/tmp` on the private build root, separate from the scratch filesystem
mounted at `/build`. Retain `/build/builder/bw` and `/build/builder/nv`
as the two trusted source exports. No other writer or guest is admitted.

Run [companion80.py](../../tools/native/companion80.py) with native
python3.14 -I -S -B as the unprivileged builder. Supply SHA-256 values
in supervisor, backend, product and setup order. The script checks the
stock sources, signs the packages with a fresh disposable key, verifies
both through the adapter and asks the stock site builder to check package
closure and setup ownership. A second temporary key signs an embedded
manifest over the exact supervisor and site. Keep private files off the
scratch disk, never pass secrets over serial and preserve any failed output
for diagnosis. Do not reuse signing keys or publish this lab companion.

Before booting the separate test clone, seal the cleanly unmounted scratch
disk read-only at `.tools/native-build80/work.raw` after builder teardown.
In addition to the existing lab inputs, set LAB80_NATIVE to five lowercase
SHA-256 values separated by colons. Use the controller's disk digest and
the builder's output inventory, setup, publication-enroll and resolver-owner
digests in order. The controller attaches this private filesystem read-only
during installation only. The guest mounts it nodev, nosuid and noexec,
verifies the inventory and both signature domains, installs the exact pair
via pkg_add and removes the temporary package trust anchor. Check that the
installed roles belong to the right package, match the expected modes and
digests, and continue to refuse without the original installation authority.
No cross-built replacements may stand in for those package members.

The later boots use neither the scratch disk nor optical media. Keep the
test process grant exchange and separate recovery roots distinct from
the packaged setup and owner refusal tests. This run cannot execute the
stock installer or confer wd0 authority. A real installation needs separate
approved media, target and live commissioning evidence.

## Native build evidence at 858dda8

Signed Nomvium `858dda83efc6a628a45bd98d08e89270af20efc3`, tree
`57433fc523a350fcbc6bed2bce2b9933aa12eb75`, and Bootweave
`304b6dc2c058af43d89306082c9a69433e8d03cd` were exported from verified
commits. The native 8.0 amd64 build guest used the compiler set from the
verified ISO, Go 1.27.5, Python 3.14.7, PyYAML 6.0.3, ShellCheck 0.11.0
and Gitleaks 8.30.1 built offline with the original dependency checksums.
Host Nomvium make verify passed with 551 Python tests. Bootweave make verify-stock
passed with 27 native tests and a clean secrets scan. Separate review matched
the build and verification receipts. The builder was separate from the
runtime clone. No production trust material was used.

A 128 MiB single-user data limit interrupted Git package installation.
The leftover files conflicted with another attempt. The Bootweave source
check needed Git even outside a checkout. The controller retired that disposable root
after teardown. A missing mount point stopped another fresh clone before
building. The scratch hash was unchanged. A new clone with the mount point
created and a 1 GiB provisioning data limit installed the signed tools.
The first main archive attempt could not resolve its NSD dependency without
a ports tree. The failed stage was retained. The builder signed the exact freshly
built NSD with a separate disposable key, verified and installed it via
pkg_add, removed the temporary anchor and checked the installed package.
A fresh main stage succeeded. The later package pair used a new shared
package key and the companion had its own key.

| Measured artifact | SHA-256 |
| --- | --- |
| Native stock supervisor | `6d1347551a073d7ef08446663ef15919c69f300f3c47ac6a8548f1484914de47` |
| Packaged setup | `c40782e8d0ea2185e74b967a5b2bc5e755ae235b5266c192cb3a6c769f050caa` |
| Signed nomvium-nsd-4.15.2p0.tgz | `7a651cc782c8d6a31e70eb94b32f9216c1bf1324eacb186c3781f8d590254e5d` |
| Signed nomvium-0.0.0.tgz | `ecd9760fe6f92b293888adb6bbbddcd9ae31e215cd339b49bb770e8714f8bff6` |
| Site archive | `bd5ce345c00f633c6a644914413d92d9e8c1f26d60d123abd1b4f0686e7c35d2` |
| Signed companion manifest | `5cb66e0f52a150a093c9b343b269fd3916d22b55eab14b9138c7499aa424792a` |
| Public inventory | `d35ecfffb7977dd66d505a7d09076961d912866ff2fc9289e981f76d74b4352d` |
| Public tar, 72,104,960 bytes | `d41e7ca1e1f8cec7864b68b41f73cbb8d625efeb2f84724511133f25cc2a7ac8` |
| Final builder report | `2aebf229f897045b5353d5fbb0f661cabc41c28e6e72932aa7e9e594e3876c42` |

The explicitly confirmed 256 MiB export device carried only the tar at a
1 MiB offset. After clean unmount, halt and verified teardown, host readback
matched the exact length and hash. Its eight regular members are the inventory,
two public keys, two packages, native supervisor, site and signed manifest.
The site contains the same package bytes and setup measurement. These
digests describe this lab attempt only. They cannot authorize another install.

The fresh NIC-free OpenBSD 8.0 amd64 syspatch 038 runtime verified
both signature domains and installed the exact two packages through
pkg_add. It checked the package database, ownership, modes and all three
role hashes. The setup and enrollment entries refused without their
original authorizations. The installed resolver owner refused without
qualified launch, resource and reload settlement. No installed service
started. The separate lab consumer completed the test grant exchange.

The install lifetime and two unattended multiuser boots passed 5 + 7 + 7
loopback DNS checks with base NSD and Unbound. Loading stayed refused.
A rejected standby reload stayed guarded. A separate acknowledged Clean
root restored blocked NXDOMAIN, exception and private A answers. Both
ledger digests were preserved. The third boot matched the prior relink.
The sealed base and build disk were unchanged. All three teardowns passed
and the runtime clone, media and stage were retired.

- Runtime report SHA-256 `1343cb92b758dab743d4cca54d238b5d30e0badd036bd79bc64660f543816447`.
- Relinked boot `13c5e09b316a9f7e32046375c61808388b9bafadd81656f591d72fdb957f1a16`.
- Loading `f974f4c216519a97e6edd4daba1a5c346efe188ab8d7c9d845464c4bfa529ea8`.
- Clean `db395642b08196b48bbad8b356feb6ffdd07a7e404ac8b76807a3f332f8c5e93`.

The test did not run the new supervisor as the installer, acquire a blank
wd0, enroll management, repair interrupted state or qualify unattended
product operation. Keep #177 and #73 open.

## Stock installer custody on OpenBSD 8.0 amd64

The controller used signed Nomvium `0a89ceb` with the unchanged
[858dda8 lab artifacts](#native-build-evidence-at-858dda8) and Bootweave
`304b6dc`. This is a separate installation attempt. The signing keys
belong only to the lab. No production authorization follows from the run.

### Prepare and verify the installer

In a separate offline clone, check the 14 input hashes with
`sha256 -c tools.sha256`. The first invocation used `-C` without file
operands and stopped at usage. After installing the signed Python package,
the single-user guest needed `ldconfig /usr/local/lib` before the loader
could resolve its dependencies. Bootweave's stock-ramdisk.py then checked
the OpenBSD signature on all six sets and the independently pinned lab
signature on the supervisor and site. It checked the original install.sub
before patching it. The guest verified the staged files after copying,
the root-owned /install link to bootweave/stock-supervisor, the existing
rwd0c and wd0a nodes and the cd1c block node made with the ramdisk's MAKEDEV.

After unmount and detach, the re-extracted filesystem and decompressed
kernel matched byte for byte. The guest wrote the public boot image in
indexed blocks to a regular file on its clone. After halt and verified
teardown the host checked all 1,222 blocks, the compressed image and the
kernel. No transfer disk was attached. The sealed base and input media
were unchanged. The BIOS ISO used the authenticated cdbr and cdboot,
selected the custom image on com0 and kept the original signed bsd.rd
in the set tree. All payloads matched on ISO readback.

| Measurement | SHA-256 |
| --- | --- |
| Patched installer | `35e2a5bcfcad22a0ab04f00b37b6daadb8144cfddbf44daadd657da2f287f14e` |
| Seven media pins | `39690b134e5104483244219a04ac333898bbacf82d082a780808ca26c08e2280` |
| Prepared boot image | `47336b99618dec7a4d376bc24673353041713fa027a1b944c1a48fafff306759` |
| Preparation report | `99ef30b494a1d8da2c8dcdc1f1af63a3b2468ca080e22e05f0066909cc745fd7` |
| Combined ISO | `798e59965c98af24dfaea21c0a9f7fb9e7ff03581d0ecfe0120e00c52957c66b` |
| Blank target | `07d217ebccc55480b7afa191674ec5da87f2d14efbc04dbc7e40efe345f16776` |

### Interactive installation

The owner explicitly confirmed the measured new 16 GiB raw target and
exact ISO. The controller rechecked both identities before launch and
verified the three raw attachments through QMP before continuing. Only
wd0 was writable. No backing files or network were present. The same
ISO supplied read-only cd0 and cd1. OpenBSD 8.0 RAMDISK_CD reported
33,554,432 sectors on wd0 and root on rd0a. After matching that inventory,
the operator chose interactive installation and confirmed `install wd0`
at the native supervisor prompt.

SSH and X were disabled. The disposable password exchange was excluded
from console logging. The installer accepted whole-disk MBR and the
automatic layout. It passed the stock media and held-root set stages,
saved configuration, created device nodes and selected bsd.mp. Relinking
failed with filesystem-full errors on the 1,678.2 MiB /usr partition.
After the failure df reported 283 MiB available. That later reading does
not measure the peak.

The supervisor reported incomplete installation or commissioning and
returned to the installer menu. From the ramdisk shell, wd0a was mounted
as local FFS without the initial asynchronous flag. The installed checksum
list matched the verified publisher list. The one-attempt directory existed.
Both package registrations were present according to pkg_info. The two
package archives and installed setup matched the native build table. The
root-owned 0500 install.site matched the signed site member with SHA-256
`086f076cb270cb9febe0270b83f60474cfdd524524be73c1f8d8f96eaa079c9e`.

The guest synced and halted. The controller verified teardown and unchanged
ISO bytes. The private stopped target and its marker remain held for
diagnosis. Never reuse the disk for another installation.

- Attempt report SHA-256 `7f34ba7dc2ecb8d25c1a89cbe392b494f8a7539835f120f6ad21219493db7eb1`.
- Partial disk SHA-256 `ac7f475fcdb66e10077c1a64709d5383605cb06e7363bb677cb019f3fba65188`.

### Fresh target with a larger /usr

A separate confirmation covered a second blank 16 GiB raw disk and the
same read-only ISO on both drives. The controller ran at `4b5c7d6`,
a documentation-only change since the first run. The first disk stayed
detached and its digest was unchanged afterward. The same live hardware,
media and confirmation checks passed. Logging again paused for the
disposable password exchange. The controller recognized the sshd prompt
before resuming logging and answering no.

For this BIOS VM, choose whole-disk MBR and edit the automatic layout.
Check partition sizes before assigning mount points. In this run the
operator exchanged the mount points of f and j without resizing either,
reviewed the label before writing and checked the resulting mounts.
wd0j supplied 8,263.3 MiB for /usr and wd0f supplied 1,678.2 MiB for
/usr/obj. Do not assume these letters or sizes on another disk.

Stock extraction and kernel relinking completed. The target's /bsd
passed `sha256 -C /var/db/kernel.SHA256 /bsd` and /usr had 5.8 GiB
available at inspection. Bootweave again reported incomplete installation
or commissioning. Relink failure therefore cannot explain both outcomes.

The ramdisk shell showed the one-attempt marker and local FFS root
without the asynchronous flag. Both pkg_info registrations, both staged
package hashes, install.site, the publisher checksum list and the installed
setup file matched the first attempt. The main package listed the setup
path. An initial diagnostic used the wrong enrollment filename. After
checking the package inventory, the installed nomvium-publication-enroll,
nomvium-commission and nomvium-resolver-owner hashes matched the exact
archive members. No product entry was manually invoked. The guest synced
and halted, teardown passed and the ISO was unchanged. Retain this second
partial disk separately with its marker intact.

- Relinked /bsd SHA-256 `e4f56b2350d8c41e9bd8080b2892cbc056ce0003a6c5b4e7f2a8828aa9f569ca`.
- Second report SHA-256 `2e20d39b7b54e3ea508a473a0d04e16452ec2985a71a9485969a5b35dd68e964`.
- Second partial disk SHA-256 `d06d98eb136a55963a026cc0a1b152ddb36c676cfd49857a25d3c5653dd0f0af`.

### What the installer established

The supervisor's incomplete message is observable. The menu did not
expose the child exit codes or an independent record of the setup
exchange. The installed [setup entry](../../cmd/nomvium-setup/channel.go)
has no original installation provider. With that source it refuses
before requesting a target. A matching package or a mounted root does
not establish that setup was invoked or that a grant was delivered.
Keep the media and package observations separate from successful
consumer custody, completion acknowledgement and target release.

No partial target was booted, adopted or retried. Neither the earlier
base-daemon checks nor these installations qualify unattended product
startup, guarded DNS or end-to-end recovery. Before a positive run,
bind the original live installer to the authorized instance and
single-use inputs, qualify the installed owner and recovery path, then
use freshly reviewed media and a freshly confirmed target. Require
successful commissioning before media-free boots. Keep #177, #71 and
#73 open.

## One-use launch proof

Run the [bounded provider experiment](../milestones/M2/bootweave-commissioning.md#one-use-launch-provider-experiment)
on a fresh sealed-base clone only. Use the three-CD path with no build
disk. The lab controller builds a private host issuer before preparing
media. Check that the public launch pin is present in the measured test
member. Keep the private keys in the host process only. Require the
verified stock hook functions to reject an incorrect setup digest before
the measured consumer starts. Require the launch proof, independent console
challenge, G/T/C exchange, exact hook postcheck and original parent success
in that order. Stop on any missing reply. Repeat the endpoint and console
negative tests natively, then require the existing DNS and recovery checks
and both media-free restarts.

Only the test parent and test consumer perform the added exchange. The
ordinary setup, publication enrollment and owner commands must still
refuse. The earlier halted installer targets remain detached. No test
file or grant can commission those disks.

### Launch proof result at 0190160

Signed source `019016094242b1e5cfa8c5bdc9fba2d3e96369ea`, tree
`0defba4a81fc4ac3e32165d40413da03da702f6e`, passed host verification
with 552 Python tests. Focused race tests, host vet and OpenBSD amd64
vet of the tagged consumer passed. Independent review covered the
source before execution.

A fresh NIC-free OpenBSD 8.0 amd64 syspatch 038 clone ran the measured
test parent and a disposable signed test package. The stock setup
functions rejected the incorrect digest. The consumer authenticated
the original test parent's launch proof before opening the console.
The second challenge, single target grant, synthetic placement, completion
reply, stock postcheck and child wait all passed. Native rejection tests
covered early rights, truncated proof, changed assignment, wrong endpoint,
untrusted pin and lost confirmation. The installed entries still refused.

The initial lifetime and two unattended media-free boots passed 5 + 7 + 7
loopback DNS checks with base NSD and Unbound. On each restart the
interrupted Loading root stayed refused. A rejected standby reload
remained guarded. The separate Clean root restored blocked NXDOMAIN,
the exception and the private A answer. Both ledger digests stayed
unchanged. The final boot matched the previous verified kernel relink.
All three console hashes and supervised teardowns matched. The sealed
base was unchanged. The controller retired the clone and staged media.

- Private report SHA-256 `bd0b6cb71a4f35fb9f32ef409d5060075d0e5b629ccf97a2f7e06f13d8498a73`.
- Assignment header SHA-256 `611603e2d7e6921b8be12d884078f668883d5b920f31d55b5d74326b416abaa0`.
- Relinked boot `db8b8dff5de28c3155bf5e3f804dfbb5100edc682615b6473106f2579b51b7a1`.
- Loading `f974f4c216519a97e6edd4daba1a5c346efe188ab8d7c9d845464c4bfa529ea8`.
- Clean `c9484dd4a1c50f5bc06983e5a100e30af1470acb5a513e3e2f7e6292255e6888`.

This run did not start the Bootweave supervisor, authorize a production
target, create management credentials, repair an interrupted ledger or
start a product service. Both earlier installer outcomes remain incomplete.

### Stock relay component on a clone

The opt-in lab mode requires `LAB80_RELAY=1` and the exact measured
OpenBSD probe in the private relay80 directory. An absent selector
retains the Go parent experiment. Any other value or a changed probe
refuses. The controller measures the probe again after installation,
checks the endpoint commitment and compares both target numbers to the
root it measured before starting the parent. It issues a response only
after the negative setup check and the consumer challenge. A failed
exchange cannot switch to the Go parent.

Build as an unprivileged user from a clean Bootweave checkout at
`c36a475b25be77452093d051419259f13fd1e27f` with the separately
measured Nomvium adapter at the specified input path.

```sh
cc -O2 -std=c99 -Wall -Wextra -Werror -pedantic -Isrc -static -s \
    /tmp/filter80-relay.c -o ../relay-probe
```

This links the actual stock commissioning function and launch relay.
A waiting child substitutes for the installer blocked on S. Target
checks and the one descriptor grant use the held clone root. The exec
adapter admits only the extracted setup functions. The installer main,
media handling, disk selection and bootstrap are outside this experiment.
The controller supervises teardown of the entire VM. The relay waits for
its direct child and does not establish cleanup of arbitrary descendants.

The native build used adapter revision `a98e48e`, SHA-256
`11a932df0b9472fc18a23f6ccfae8207947c7cf4329d27ee8bc17445ba81c7a2`,
and Bootweave tree `243f84d4197036faf104a581cb7aa66ba3a267b7`.
The 179728-byte static probe measured
`5a0d88108ff44ac05986a98eae8bbb358529d7437ea92e76bb94650b3964cc37`.
This is a private lab input. A rebuild requires independent measurement
and review before changing the pin.

### Stock relay result at 626ac62

On OpenBSD 8.0 amd64, the offline builder produced the same probe digest
twice. The controller verified the 44 exported blocks, size and whole
digest after a supervised halt. Independent review matched the retained
binary and adapter to both pins. The private builder report measured
`e45da4b2ed35228672cd649d359491f5b10d99a5e947f7b09880cb79ee14b752`.

Bootweave's native tooling suite passed 101 tests including the relay and
default stock matrix. The aggregate remains incomplete. An earlier
inspector timed out and a later VM expired during test-plan. Automatic
filesystem recovery succeeded on the two disposable build copies. The
clean rerun passed tooling, UI, storage, handoff and payload with three
host-only skips. The retained log check then refused an interrupted store
before the entire tests/ discovery, exit 125. Native secrets did not run.
The empty unregistered log and untouched ledger were preserved with the
private logs. The owner reaped the VM and the build copies were retired.
No full Bootweave verification claim follows.

Nomvium `make verify` passed on signed source
`626ac628f5ae72b3616ce28a1aeb42ffd92e95b7`. A fresh offline clone with
`LAB80_RELAY=1` and no native package disk used the signed disposable
consumer package. The stock C parent committed the endpoint, the controller
matched the held root, and the consumer authenticated the launch proof.
The second challenge, single target grant, synthetic placement, completion
reply, setup postcheck and child wait succeeded.

The initial boot and two unattended media-free boots passed 5 + 7 + 7
loopback DNS checks. Both restarts refused interrupted Loading and held the
guard through standby reload rejection. The separate Clean fixture restored
blocked NXDOMAIN, the exception and the private A answer. Both ledgers
were unchanged. The last boot used the previous relink. All three console
hashes and teardown records matched. The base stayed unchanged and the
clone, staged files and media were retired.

- Report SHA-256 `b3984d308f85ffe64f4f7a114b00078f3aac2f57c9303b8d0c6a0a61f2e6efb4`.
- Assignment header SHA-256 `dd7b93bd3edbbdb67e5eec98d3d3462c95bd579da547e90604421d8c19e3026e`.
- Relinked boot `597ce7fc3dc5e6f4b485d9bb5345286b0d6a6d709bd8405b326d22a82e6c6fe3`.
- Loading `f974f4c216519a97e6edd4daba1a5c346efe188ab8d7c9d845464c4bfa529ea8`.
- Clean `e6c89787065a1927f7a65b04ae0a3d760f6b6f699a4377b34aa1859232b0c53a`.

This exercised a lab boot hook and component fixtures. Real installer
custody, production account enrollment, unattended product services and
repair of an interrupted ledger remain unqualified.

## Original installer experiment at f6ec0d5

Nomvium tree `c535d59a8b0ce37b436a2c85158b188db56a8d74` passed full
host verification including 557 Python tests, both package architectures,
focused race checks and tagged OpenBSD vet. The installed gates stayed
closed. This experiment uses a separate installer-only lab member.

Bootweave `c36a475b25be77452093d051419259f13fd1e27f` passed native
make verify on OpenBSD 8.0 amd64 with the patched MP kernel, qemu64-v1,
pc-i440fx-11.1, one vCPU, 1 GiB and single-thread TCG. Tooling 101, UI 13,
storage 3, handoff 10, payload 48 and discovery 114. Storage, handoff and
payload each skipped one host-only case. Secrets passed. The same patched
builder with CPU max, two vCPUs, 4 GiB and default TCG had 54 SIGSEGV
failures in the signal fixtures. The cause is unresolved. The rerun kept
the same background launcher, patched kernel, tools, source and sealed
public corpus. The default and opt-in supervisor hashes matched across
runs. Fixture executables were rebuilt.
Both logs were read back after shutdown. The passing log SHA-256 was
`4be3a2e6be6bdb765c8302de58daf690b7bbed3d6ddb082d6c6ab36d0a27f04c`.

The offline builder rejected a flattened input ISO. The corrected ISO
preserved the directories and passed host and guest readback. A multiline
console command interrupted the first packaging retry. After supervised
teardown and automatic filesystem recovery, the builder verified and
installed the previously measured signed dependency pair and removed its
temporary anchor. The lab recipe used pkg_create with the native libc
version and an exact dependency on nomvium-0.0.0. The site builder signed
all three packages with a fresh disposable key and signed the companion
separately. No release keys or live services were involved.

The first framed export hit the console deadline. QEMU was reaped without
a clean guest halt. Read-only recovery of the five public files matched
the guest's entire 43,028,480-byte archive. ISO readback checked every
file including the signed package, member, embedded pin and hook. Both
temporary build disks were retired after checking the receipts and logs.

| Measurement | SHA-256 |
| --- | --- |
| Public archive | `32b4484840710869bd59364ae6e8a2b226bee4a4c8f505afac2e37d751d8ae12` |
| Signed lab package | `f7723b618e39208587cf85df647a5c386ad14696dc07ec52cc6291b5dad12113` |
| Site archive | `132f1bbd12fdbe9b4a146871fbbddbc6a5a0241d782bddd24adb230c4debd894` |
| BIOS installer ISO | `6303dc1db1f20d17cfd95bccf44a2417e50bbc0f4987c22eec948cfcd4e4bd14` |
| Synthetic third optical input | `508eb8344d7fcc9b6e6952f95669d483a6efb3e68f93061fbc1ecd72571154a5` |
| Installed hook | `7820c9d547660915598e8667b546d7b25bc71e1c59ad0280828c4e61847db213` |
| Installed lab member | `2cdb8d0af59656aaf07215388f6f046b1e94b8aebae7819d71a7f8ecfd00c500` |
| Relinked kernel | `03313a27efcb767f6141ecb61913111f2fb779ec9a023b7cafb26d66f996a896` |
| Installer receipt | `a60d7ce1cda2e67a0859e17aeb7e8d814311f7687ac7a8796761c45cea0c98e9` |

### Partial installation only

The confirmed blank 16 GiB wd0 was the sole writable disk. The controller
checked both identical read-only ISO drives and the synthetic input.
No NIC, SSH or X. Installer CPU max, two vCPUs, 2 GiB. Whole disk MBR
with /usr and /usr/obj exchanged. After timezone selection the ramdisk
reported a failed sed write. At inspection rd0a had four 512-byte blocks
free. The installed root had 123,042 KiB available and /usr had 6,120,340.
Kernel relinking completed and the installed kernel passed its checksum.

The three package registrations, attempt directory and installed member
and hook hashes were present. The single-use controller answered both
challenges and the consumer reported `NV_STOCK_TARGET_HELD` after G/T.
There was no `NV_STOCK_SITE_OBSERVED` or C. The supervisor reported
incomplete commissioning. The temporary device was absent on inspection.
The target already had a root-owned raw /dev/rcd2c (15, 130). The follow-up
source uses that existing node. This corrects the inventory assumption.
The failed step between markers is unknown and the change needs a fresh
native run. Resolve the ramdisk capacity failure before qualification.

Clean halt, verified teardown and unchanged read-only media. The partial
target remains held without retry or boot. No account enrollment, installed
service startup, reboot DNS checks or product recovery were attempted.
The fixture boots above cannot supply those results.

## Interactive site verification at 0c772cd

The signed source `0c772cdd21d627e8a376ca0a3dfde17b2a55fccb`, tree
`0dd2712cb946f0ade0c5d5a7fe09d2c2000b7e9b`, passed `make verify`
including 559 Python tests and the amd64 and arm64 package builds.
Additional checks used the pinned Go wrapper.

```sh
sh tools/go.sh test -race -tags=nomvium_installer_lab ./cmd/nomvium-setup ./internal/installbinding
GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh vet -tags=nomvium_installer_lab ./cmd/nomvium-setup
GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -tags=nomvium_installer_lab -o /dev/null ./cmd/nomvium-setup
```

### Offline assembly

Use the [interactive lab procedure](../milestones/M2/bootweave-commissioning.md#interactive-lab-ramdisk-and-site-checks).
The offline OpenBSD 8.0 amd64 builder verified the sealed source pack
and stock sets and used the previously verified c36a475 relay. The
nonroot build could not read that file directly on the input CD. Stage a
read-only copy in the guest, then check the pinned hash before packaging.
Use the measured product and NSD dependencies, new lab package and
companion keys, and a new in-memory controller. No release signing.

The optional inventory listing looked for /etc/rc before the stock
profile created it. The mount and selectors were checked separately.
After staging, run the signed helper copied to the build CD as follows.

```sh
cd /build/prep
python3.14 -I -B -S /mnt2/ramdisk.py
df -k ram
```

The private image had 98,816 free bytes after retiring the unsupported
selectors and duplicate script. The re-extracted filesystem matched the
staged bytes. All 10,505 indexed blocks of the 43,028,480-byte public
archive passed readback after clean halt. The host checked every ISO
file, the embedded launch pin, member and package. Original inputs stayed
unchanged. Earlier tests used a different controller and disk.

| Measurement | SHA-256 |
| --- | --- |
| Builder receipt | `fe8c10a53a955ae5797244ff9c005efc8c9ae15bf4b5f2313c03f874e6d8ec12` |
| Public archive | `9186cdc6f14f6a1533b0552b449f14992239942b4ccf37e6162d0b6984fd7d46` |
| Prepared boot ramdisk | `3ec01e8f1bc8b6a50ae94b6ef32cca0e32419b30ed6f21c6445d6d1c35cf6e58` |
| Signed lab package | `07933019777368258ce7c7235d02e5f6b7b28c1d9cf72c931d8b4bc0ad1a5b50` |
| Installer ISO | `20b44b391e69f1ba5a75be9264b76d1f3d25965360a07cb2d2c9acc3fc0e797a` |
| Synthetic cd2 | `f1e49ce30c2145e377c5370bf558872f9cd846401da68db80af911647bfd64c6` |
| Hook | `42416b6d36e962277fbdb20af9fc69c16cc19cb8254dbe5e7fa767ce41dafc23` |
| Installed lab member | `67a9db04d323466f617014be7b1dee9a2ebad792e1f9d74f508108a7ae6105a9` |
| Relinked kernel | `c82da621ef320b00e17d6b803fa9df50e824a29e6d592691b411d9a9db95aa62` |
| Installer receipt | `d20de02178e0d8256ed594f3d5efba81ab12dbf33c6c0ba5a9fdbd6e889a5f24` |

### Native result

On a new confirmed 16 GiB wd0, CPU max, two vCPUs and 2 GiB RAM, the
stock interactive entry ran with the same ISO on cd0 and cd1, read-only
synthetic cd2, no NIC, SSH or X and the larger /usr layout. The stock
profile reported the missing /upgrade command before the menu. This
lab image cannot upgrade or autoinstall. The installer saved the UTC
and serial console settings without a full filesystem or failed write.
After the attempt, rd0a still had 67 KiB free.

The ramdisk lacked wc. Use `ls -l /mnt/etc/ttys`, `sha256 /mnt/etc/ttys`
and `cat /mnt/etc/boot.conf` in the installer shell. The 23,004-byte
console table matched the stock base80.tgz var/sysmerge/etc.tgz table
with only tty00 changed to std.115200, vt220 and on secure. Its SHA-256
was `629f308a2724cf0e6729baee4d8db13a256dd8fdec3cf96af0874e6aad138cc5`.
The boot configuration selected com0 at 115200. Kernel relinking and
`chroot /mnt /bin/sha256 -C /var/db/kernel.SHA256 /bsd` passed.

The three package registrations and one-attempt directory were present.
The hook and member matched their measured hashes. The controller answered
both challenges. Each of the following markers appeared exactly once, in
order, before the supervisor reported incomplete commissioning.

1. `NV_STOCK_TARGET_HELD` after the root descriptor grant.
2. `NV_STOCK_SITE_READ` after a complete read and close of the existing
   /dev/rcd2c character device (15, 130).
3. `NV_STOCK_SITE_MATCHED` after instance, lengths, both digests and
   zero padding matched.
4. `NV_STOCK_SITE_OBSERVED` after rechecking the root, channel and deadline.

This proves the positive synthetic site path for this run. It does not
isolate the earlier failure or establish production input custody. The
medium contains only the lab catalog and RPZ. It lacks the administrator
verifier, assigned policy and initial management catalog. The target had
no /etc/nomvium, /var/db/nomvium-management or /var/db/nomvium-filter.
The research entry refused completion without C. The installed management,
publication and filter gates remain closed. The target was halted, verified
and held without boot or retry. No product startup, reboot DNS or recovery
result follows from these installer checks.

### Storage for repeat runs

Stage and verify the builder and installer sequentially. Use the same
canonical stock sets for both assembly and readback. Stream the public
archive in bounded blocks. Avoid a separate export disk. After verified
teardown and readback, retire the run's disposable builder copies, input
ISO and duplicate staged sets before allocating the target. Preserve
compact receipts, logs under their retention policy and held failures.
Never reuse a partial target or retire a backing image. Follow the
[storage gates](../engineering/storage.md) and check existing holds first.

This run counted 25,152,901,120 allocated bytes plus a 17.5 GB peak
before the installer. The 43 GB aggregate budget was approved for this
run alone. The target used 2,404,712,448 allocated bytes after halt.
Three older held targets used 6,784,630,784 bytes and remain preserved.
After checking the old receipts and archive contents, the approved two
duplicate input ISOs and seven duplicate staging files were retired
(2,258,583,552 allocated bytes). Filesystem sharing can make actual
free-space changes smaller. Keep full allocation headroom for the sparse
disk until a smaller native layout has been tested.

### Protected management attempt at 67a16a7

The offline OpenBSD 8.0 amd64 build used Bootweave c36a475b and a fresh
one-use controller. Verified the signed lab package, setup and nonroot
enrollment member, then read back the installer ISO. Retired the two
builder copies and redundant staging after teardown. A sparse 14 GiB
target fit the original 42 GB aggregate budget with 26,360,315,904 bytes
allocated and a 15.4 GB peak allowance. The guest had only wd0, two
read-only installer attachments and a private synthetic cd2. No NIC,
SSH or X. Assigned 7,565 MiB to /usr and 3,072 MiB to /usr/obj.

The installer relinked the kernel and reached NV_STOCK_TARGET_HELD
after the one-use exchange. Two cd2 ATAPI timeouts reported 4,096 bytes
and zero skipped. After downgrade to PIO mode 4 the kernel panicked
with trap type 4. Disk sync gave up. The supervisor reaped QEMU and
verified teardown. This was an unclean stop. The target remains held
without boot, repair or retry (2,409,611,264 allocated bytes). Rechecked
the media and target hashes and ordered console markers. No site read
confirmation or management phase was observed. No completion, startup,
DNS or recovery result.

| SHA-256 | Artifact |
| --- | --- |
| `2adceb3c1b0b0a2cf9e4755205d4226a036a7c1f17ce07fc47275b6eef4e6b33` | Signed lab package |
| `38b6f3715b55df861244b6bbcf6885ddc03783e45d8946931d0d3f1dbf3a3dcb` | Installer ISO |
| `97a504dfa3c0c7c794b4757a3de1b007771d50a2c37c7150f567d26b80dad994` | Failed installation receipt |
| `c63877f3782df60ff92ec54cb9b27f9136f5b1e6af09465017ea84a0fc7e5649` | Held wd0 |

The follow-up source requests two sequential 2,048-byte reads through
one checked descriptor. Tests cover request sizes, offsets, lost custody,
short transfers and errors. The panic's cause remains unconfirmed.

For the two-read management experiment at caa9061, expect
`NV_STOCK_PUBLIC_MATCHED` after `NV_STOCK_TARGET_HELD` and before
`NV_STOCK_SITE_READ`. The first match confirms the public sector only.
If the trace ends there, the private read and descriptor close remain
unconfirmed. Do not infer a timeout or retry from that prefix. Earlier
images did not emit the intermediate marker.

### Management enrollment at caa9061

On 2026-12-28 a fresh interactive OpenBSD 8.0 amd64 installer reached
generation one under the [protected management experiment](../milestones/M2/bootweave-commissioning.md#protected-management-input-experiment).
Signed source `caa9061ab08c11a354c2cbc4473b03b0321a4e4b` used Bootweave
`c36a475b25be77452093d051419259f13fd1e27f`, QEMU 11.1.1 TCG, two CPUs
and 2 GiB installer RAM. The previous failed target remained untouched.

The offline builder verified the stock sets, signed dependencies, lab
package and companion. Ramdisk readback matched with 98,816 bytes free.
The first host check stopped before ISO creation because the local
parser selected the unsigned package digest. Preserve that observation.
The corrected check selected the unique signed package line from the
same measured builder console. It matched the package in the site archive.
All 12,180 export blocks, the 49,889,280-byte archive, both lab members,
hook, kernel and ISO contents passed readback. No rebuild or target
attempt occurred between the two checks.

Only the new blank 14 GiB wd0 was writable. QMP confirmed depth zero
and three read-only optical inputs. No NIC, SSH or X. The controller
confirmed the original disk and media before launch and checked the
attachment inventory again at the installer prompt and proof exchange.
The install-only image reported the absent upgrade selector at the menu.
Interactive installation used 7,565 MiB for /usr and 3,072 MiB for
/usr/obj. The relink completed and the installed kernel passed its
checksum. The serial console used com0 at 115200.

After the one-use exchange the console recorded, in order,

```text
NV_STOCK_TARGET_HELD
NV_STOCK_PUBLIC_MATCHED
NV_STOCK_SITE_READ
NV_STOCK_SITE_MATCHED
NV_STOCK_SITE_OBSERVED
NV_MANAGEMENT_INPUTS_VERIFIED
NV_MANAGEMENT_ACCOUNT_READY
NV_MANAGEMENT_INPUTS_PLACED
NV_MANAGEMENT_CHILD_PREPARED
NV_MANAGEMENT_GENERATION_ONE
```

Both 2,048-byte requests completed. No optical timeout or panic was
observed. This one pass cannot explain the earlier failure. The nonroot
child returned PREPARED and the parent verified the checkpoint. Inspection
from the ramdisk confirmed the installed hook and both member hashes,
the root-owned policy and initial catalog, and a private management
directory owned by UID/GID 27001. The 236-byte checkpoint, empty lock
and verifier had mode 0600. There was no owner.next or filter directory.

The lab entry withheld C as designed. Bootweave reported incomplete
installation or commissioning. After inspection the guest synced and
halted. The supervisor verified teardown and the media hashes remained
unchanged. Hold the partial disk without boot or retry. This result
covers synthetic management enrollment only. Installed admission,
filter preparation, DNS startup, recovery and #177, #71 and #73
acceptance remain open.

| SHA-256 | Measurement |
| --- | --- |
| `86fd9e89dd905a915aee5bc16e9ed11a240e19964f6cbec5657befff466b32c8` | Builder receipt |
| `393abe8b1c927ceeab265a6c101a11259e2f8d4928d69dca82da973ff5ea07a4` | Unsigned package |
| `c5386fd6f77c777175c807fe372422e8acc7a64f7b574411ceb11515c4e7023c` | Signed package |
| `40157702fcc590fd294bc406421cddbde8fedd7e417a315c1252733e605e84dd` | Installer ISO |
| `a7cdcd16c49562956dd14d7efd76f34e9aa7f8707397e30638d33bfb1dbc5585` | Relinked kernel |
| `9492869ac2313fdd82c9896ffed68f1620c147e889cb687fca0aca3bd1f26918` | Installation receipt |
| `c46bdb07b1ba8be4bed954ec3eace07a4c05ebb2edc75560aa255768b7d7de99` | Installer teardown |
| `c1fb63ce73e5bc6298530c3bd33666d94ce7861b0caae6ce82d14f5f3fcdb72e` | Held wd0 |

The one-run 75 GB budget reserved 38 GB peak including 15.4 GB for
concurrent demand and 409 MB for the read-only tools ISO (408,698,880
allocated bytes). Counting its entire external parent exceeded the
budget. That directory received no outputs. The measured output roots
included the native checkout, verification tools and retained logs.
Before builder launch 36,469,362,688 bytes were allocated. After verified
builder teardown and ISO readback, retired the two disposable builder
copies, input ISO and seven duplicate sets. Before target allocation
35,859,070,976 bytes were allocated with 638,935,994,368 free. The held
target used 2,378,235,904 bytes after halt.

### Guarded filter startup at 99bf92d

On 2026-12-28 signed source `99bf92d3f6d6cd97e98b41604058b6a831c30c6c`
passed the [stock relay component test](#stock-relay-component-on-a-clone)
on a new 8 GiB OpenBSD 8.0 amd64 syspatch 038 clone. The native relay
used Bootweave `c36a475b25be77452093d051419259f13fd1e27f`. The controller
ran the existing three-boot procedure with `LAB80_RELAY=1` and no native
package disk. The guest had no NIC. All DNS traffic stayed on loopback.
The base system's first-boot firmware lookup failed offline.

The one-use relay exchange and signed test consumer completed on the
clone. In a private test root the filter writer prepared the protected
seed, enrolled generation one and recorded Loading. The test parent
compared the catalog and RPZ with the loopback fixture before each of
nine stock Unbound control commands. The writer checked the responses
and committed Clean. A separate root held an interrupted Loading record.

| Observation | Initial boot | First media-free boot | Relinked boot |
| --- | --- | --- | --- |
| NSD control for ads | 192.0.2.10 | 192.0.2.10 | 192.0.2.10 |
| Unbound before load | REFUSED | REFUSED | REFUSED |
| Exception after bad standby reload | Not exercised | REFUSED | REFUSED |
| Replacement resolver before load | Not exercised | REFUSED | REFUSED |
| Blocked name after load | NXDOMAIN | NXDOMAIN | NXDOMAIN |
| Exception after load | 192.0.2.11 | 192.0.2.11 | 192.0.2.11 |
| Protected private name after load | 192.0.2.12 | 192.0.2.12 | 192.0.2.12 |

Both unattended lab boots refused the interrupted ledger. Each rejected
an invalid standby under the guard, retired the original resolver, then
reopened the separate Clean state with a replacement process. Both
ledger digests stayed unchanged. The third boot matched the second
boot's verified kernel relink. All three console digests and supervised
teardown records matched. The sealed input was unchanged. The controller
retired the disposable clone and staged media after the final halt.

| SHA-256 | Private evidence |
| --- | --- |
| `bd983ca63656c5f733b59138da1fe98f9772841783e5ee7a69590eb4c222f247` | Run report |
| `13ea6a569125a6e45cbbafb1a302f8052afe86fca80395c1880371d444efe3b3` | Assignment header |
| `f974f4c216519a97e6edd4daba1a5c346efe188ab8d7c9d845464c4bfa529ea8` | Interrupted Loading |
| `9006775548418e5291da66c78a8a1bc06599ad34404f358c98087dd3bdef1e15` | Clean |
| `9a6e759470b2630330ed57b4832a7ea4772a7a9295981265f01e894fd9e7b396` | Third boot kernel |

The 60 GB aggregate check counted both worktrees' tool directories and
retained logs. Before staging it measured 38,248,349,696 bytes with a
20 GB allowance. After staging read-only inputs it measured 40,416,886,784
bytes with 18 GB remaining in the plan. The unchanged 30 GB runner gate
counted 3,410,210,816 bytes plus 10 GB peak. Before retirement the run
used 2,275,463,168 bytes with 632,104,136,704 free.

This test used a clone-only boot hook. The installed setup, seed enrollment
and resolver owner entrypoints still refused. The prior management
installer disk stayed held. The two experiments do not demonstrate a
continuous original-installer handoff, installed service startup, feed
refresh, recovery of interrupted state or LAN/VPN acceptance.

### Continuous handoff procedure

Use a new controller, media and confirmed blank target for the
[combined lab profile](../milestones/M2/bootweave-commissioning.md#continuous-disposable-handoff-experiment).
Build the signed lab member with the explicit `handoff` argument to
`tools/native/stock_lab_build.sh`. Omitting the argument retains the
management-only stop. Verify the signed package digest from the site
builder, the embedded setup and child measurements and all media before
launch. Keep the guest offline with exactly one writable disk.

Select the installer shell and run the original supervisor directly with
`/install; echo NV_SUPERVISOR_STATUS:$?`. Require the measured ramdisk,
original one-use exchange, successful completion of every phase and the
supervisor's actual exit status. Sync and halt. Require the recorded
[installation checks](../../tools/native/handoff_evidence.py), known
teardown, unchanged media and a fresh disk measurement. Any uncertainty
holds the disk without further boots.

On that disk alone, without media or a NIC, boot single-user, check and
mount the filesystems, run ldconfig and verify the installed kernel,
member, enrollment child, driver and loopback configuration against the
original measurements. Run `/bin/sh /root/handoff-boot.sh`. Require the
controller to check both ledger digests and all five DNS outcomes with
the serving checks. Halt and verify teardown before the second boot.
Require the same Clean digest across the second boot. Keep the resulting
disk private. No supervisor, installer entry or DNS driver is installed
as an automatic service.

### Continuous handoff at 266b7a1

On 2026-12-28 the signed lab build at
`266b7a170ac5431dcdf577e08da25948d7bce3e5` completed the procedure above
on OpenBSD 8.0 amd64. The builder used Bootweave
`c36a475b25be77452093d051419259f13fd1e27f`. The installer had one blank
14 GiB wd0, three read-only optical attachments and no NIC. Neither
previously held target was used. SSH and X were disabled.

The original supervisor delivered the one-use exchange. All fourteen
phase markers occurred once in order, including management generation
one, filter preparation and the handoff acknowledgement. The supervisor
exited zero. Before halt, the two installed members matched their build
measurements, the relinked kernel passed its checksum and the controller
recorded the Prepared ledger digest. Both media remained unchanged.

Each media-free single-user boot ran GENERIC.MP #84 on the same disk.
The controller checked the preceding disk identity and SHA-256 before
launch and verified the kernel, both members, driver, configuration, RPZ,
catalog and ledger before invoking the driver. On first load the writer
persists Loading before the nine controls and acknowledges Clean after
checking their replies. The observed ledger changed from Prepared to
Clean. The next cold boot reopened Clean and left it byte-identical.

| Loopback A query | First boot | Cold restart |
| --- | --- | --- |
| NSD ads, port 15455 | 192.0.2.10 | 192.0.2.10 |
| Unbound ads before load, port 15353 | REFUSED | REFUSED |
| Unbound ads after load | NXDOMAIN | NXDOMAIN |
| Unbound except after load | 192.0.2.11 | 192.0.2.11 |
| Unbound private after load | 192.0.2.12 | 192.0.2.12 |

Both drivers stopped and waited for both daemons and returned zero.
The installer and both boots halted with verified controller teardown.
The disk and private evidence remain offline. The 65 GB aggregate gate
included both tool roots and retained logs. Before restart it counted
41,845,522,432 bytes plus 21 GB planned peak.

| Evidence | SHA-256 |
| --- | --- |
| Builder report | `505a760e3dd1b021b363a6d0c4d177f152ba403a40db0c9872df4f314757ca69` |
| Installer ISO | `28313b8f5d73f6686e8a4dd3c35b46fc81bff44dea9fcc1e5a41eeba122c6cc3` |
| Installation report | `4ce12dcdc94e93b46f9d6ed13512f0afd5d5d75240bde1c713966d41feb47763` |
| First boot report | `756e15d86663639d1fa6292dc087d615454262b4d91d4a751453d7d4f1389074` |
| Restart report | `ec44294d1eb47fbd7f9f9af75ff73f7ef40d3a51e3a764a21fe3baa9658fc6b6` |
| Installed kernel | `529f63650715410bd50cdb62c30814ab55a54a41a4d54fd0f3ac99e83586dfc9` |
| Prepared | `0d0d4dcd56d1f53d851350a045b1445b1c37cf9598d2a17ec77b3b8c1c7353dd` |
| Clean | `49a241a9bdf0e32f7e885113a240476dce73166eedcf12ce90c901f192f4aa77` |
| Final disk | `0d2b342cde31cdf1dc7aa20b482f767fdb89bcef428d178e5f66c7ba8bc7fa1d` |

This result covers a synthetic seed and manual guarded startup only.
Automatic service startup, interrupted-load recovery on this disk, feed
refresh, LAN/VPN operation and acceptance of #71 and #177 remain open.

### Automatic guarded startup procedure

For the [automatic lab profile](../milestones/M2/bootweave-commissioning.md#automatic-guarded-dns-experiment)
repeat the fresh continuous installation with the explicit `automatic`
builder argument. Require the original supervisor checks. Before halt,
record the kernel, Prepared ledger, root-only startup manifest, driver
and rc.local measurements. Compare the manifest with the independently
measured package members, configuration, catalog, both RPZ copies and
the two scripts. Do not boot a partial installation.

For each of three lifetimes verify the prior teardown and disk hash,
attach only that wd0 with no NIC, then resume without any serial input.
Require the login prompt, a single successful automatic frame and a
clean halt. Pass the frame contents and the previous kernel, manifest
and ledger hashes to the automatic serving checks. Check every answer,
including the repeated blocked query after relink. Require fresh kernel
continuity and the first Clean digest on both restarts. Stop on failure.
The automatic profile is a bounded lab service. Its observer ends the
run after testing. Never enable this halt path on a deployed system.

### Automatic startup at f8135f4

On 2026-12-28 the signed automatic lab build
`f8135f46e01768d67a18b1d72a6b3f42bafda045` passed the procedure above
on OpenBSD 8.0 amd64 GENERIC.MP #84. A new one-use issuer and native
builder supplied the measured package for a fresh blank 14 GiB wd0.
The original installer completed all fourteen phases and exited zero.
The installed scripts, package members, startup manifest and kernel
matched before halt. Both media were unchanged. The earlier manual
installation was left offline.

Each default boot used that same wd0 alone. The host resumed the guest
without sending serial input. OpenBSD ran the lab service from rc.local,
checked the kernel and eight immutable files, and reached a login prompt.
The host required the prompt before accepting the observer's frame.
The first load advanced Prepared to Clean. Both cold restarts reopened
Clean with exactly the same digest before and after loading. Each
restart's kernel matched the preceding boot's verified relink.

| Loopback A query | Initial boot | Restart 1 | Restart 2 |
| --- | --- | --- | --- |
| NSD ads on 15455 | 192.0.2.10 | 192.0.2.10 | 192.0.2.10 |
| Unbound ads on 15353 before load | REFUSED | REFUSED | REFUSED |
| Unbound ads after load and getty | NXDOMAIN | NXDOMAIN | NXDOMAIN |
| Unbound except | 192.0.2.11 | 192.0.2.11 | 192.0.2.11 |
| Unbound private | 192.0.2.12 | 192.0.2.12 | 192.0.2.12 |
| Unbound ads after relink | NXDOMAIN | NXDOMAIN | NXDOMAIN |

All three runs checked both child processes after relink, stopped and
waited for the daemons, reported success and halted. Each disk identity
and digest matched the next launch input. The controller verified
teardown and child reaping after each lifetime. Before the last boot
the 68 GB aggregate gate counted 45,198,651,392 bytes plus 22 GB peak
across both tool roots and retained logs. Temporary builder disks and
redundant staging copies were retired after verified export. The final
disk is private and offline.

| Evidence | SHA-256 |
| --- | --- |
| Builder report | `ac697a4acb67ca9a5a0127f2b9865d8297fee8e45d96fa44725362a956c34690` |
| Installer ISO | `40730a67e14054da521ca956fab4a6d04cf7709f2297addc119f3ca905feb402` |
| Installation report | `4e9dbd022771d43b38370f903abacbb2ce2f53df512035ef9a1a8057cb3332ed` |
| Startup manifest | `69c4ad0ce36c6288e62468edb08dd500864fb5414b2e2ff9aa585033200fa711` |
| First boot report | `3ee57f56778adfe00b0831eac6b93702873c8ce8635637fc913d3d2bd68a8428` |
| Restart 1 report | `79d828bdda84aa2bc60e1b99180cb7de0c5bf1db64ead4828b974d914f6d27cd` |
| Restart 2 report | `bda9dd341f2c40f0764f2cda64ebd7f71d376e3b106711f34069c3559421464f` |
| Prepared | `fb85378b591b06061af06edc1c21efec8d4e2151fc9c6865f89d7c027d713f77` |
| Clean | `30c60361f77c6fdbaca0fdd5990967625bf991945e70fe1da4900ccdcbe43140` |
| Final disk | `c00847780549a3a52f1980973c573c46bca1599f670130deeb02d9477ec72bd3` |

The NIC-free guest could not resolve external update hosts. The 18
observations establish loopback behavior at the sampled points only.
The observer intentionally halts this disposable profile. Continuous
availability, deployed service admission, connected bootstrap, live
feeds, interrupted-load recovery and LAN/VPN operation remain unqualified.

### Persistent service procedure

Use the [persistent experiment](../milestones/M2/bootweave-commissioning.md#persistent-guarded-dns-experiment)
with the automatic installation and boot checks above. The `persistent`
build starts the parent and daemons without a timed stop. Select
`observed` for this test only. Its rc.local contains the same service
script followed by a separate observer. Measure the concatenation and
compare the installer manifest before boot. Each invocation has a fresh
private status directory. No stale readiness file can signal recovery.

On each boot require login, one successful observer frame, halt and
verified teardown. The frame contains the service log followed by the
observer log, not a merged chronology. Check it with `persistent` in
[handoff_evidence.py](../../tools/native/handoff_evidence.py). Require
the supervisor to reap the original resolver before starting a different
child and verify refusal before both loads. The observer uses the fixed
Unbound control socket to request a clean resolver exit. Only the final
stop sets the supervisor's shutdown flag.

A sample is a completed group of three loopback A queries. Check every
status, answer count and address in the guest before recording the
group. Sleep two seconds between groups. Measure elapsed time in guest
wall-clock seconds, including query overhead. Report the maximum gap
within each window and the interval from the stop request to the first
complete group after replacement. This interval includes detection and
probing. It is not a measurement of exact downtime. Do not count the
offline interval between boots as serving time.

### Persistent service build at 90200b9

The signed source at `90200b96726df53e7d3dfe2b32c64ab2e7802364`
passed full make verify including 563 Python tests. Focused race tests
and OpenBSD amd64 vet and cross-builds passed. Inspection of the two
cross-built setup binaries found the same service script and driver in
both. Only the observed member contained the observer script and its
interruption marker. The service script alone has no scheduled halt.
The lint gate checks both the standalone service and the concatenated
rc.local used by the observed build.

The offline OpenBSD builder selected `observed` and signed the package.
The controller checked 12,264 blocks in the 50,232,320-byte export and
verified all public ISO files. The installer measurements below bind the
scripts and both members. The builder halted and was reaped before its
deadline. Temporary builder disks and redundant staging copies were
retired after readback. The aggregate preflight counted 46,780,162,048
bytes plus 22 GB planned peak under a 72 GB budget. These builder checks
establish media identity only.

| Evidence | SHA-256 |
| --- | --- |
| Builder report | `5e5ea1d093a4007e1896a27de8a960ee64d73704d5dc23f1905f627d74290d2b` |
| Signed package | `35bdbd6e54783fec5bc5a7d200fc5997e86e591652d9a2c07f055163ed7bc5a4` |
| Installer ISO | `c2cf205a2021956ebe2f7561d7aa54352e7f716e6184ccdf9e6f1cf6273b1f0b` |
| Expected startup manifest | `241bed663b622896b1aaa702a6733ab4371ef9cba6ece4df3f5d1a920a286256` |

### Persistent service recovery at 90200b9

On 2026-12-29 UTC the observed build above completed the persistent
service procedure on a new 14 GiB wd0 under OpenBSD 8.0 amd64. The
original installer completed all fourteen phases and exited zero. The
startup manifest matched the independently calculated eight-file digest.
The kernel checksum passed and the media were unchanged. Each default
multi-user boot had the same disk alone, no NIC and no serial input.
Each reached login and produced one complete successful observer frame.

| Boot | Before stop, groups / seconds | After replacement, groups / seconds | Largest gap before / after (s) | Recovery (s) |
| --- | --- | --- | --- | --- |
| Initial | 56 / 121 | 29 / 61 | 4 / 3 | 2 |
| First cold restart | 57 / 122 | 29 / 61 | 3 / 3 | 2 |
| Second cold restart | 56 / 121 | 28 / 60 | 4 / 3 | 1 |

All 255 groups passed. Each group checked NXDOMAIN for ads,
192.0.2.11 for except and 192.0.2.12 for private on loopback port
15353. The 765 sampled answers exclude three direct NSD controls
and six pre-load REFUSED responses, which also passed. All windows
met the minimum durations and stayed within the 15-second gap bound.
The first group on each boot preceded the kernel change. Sampling
continued past verified relink. Both subsequent boots matched the
preceding relink.

Each controlled Unbound exit returned zero. The parent reaped the
original child before launching a different resolver, checked the
immutable files and ledger, and repeated guarded loading. All three
recovery intervals met the 60-second bound. The first load changed
Prepared to Clean. The Clean digest remained identical through all
three replacements, both restarts and each final service stop.
The observer requested final shutdown separately. All four guests
halted and their owners verified reaping before deadline. The final
disk digest matched readback and all twelve process IDs were absent.

| Evidence | SHA-256 |
| --- | --- |
| Installation report | `aa308c493b5f0eccda15749435f7b5a236129d9f62c54c40d03e6436f66db142` |
| Initial boot report | `5edec7813c0075bccb24f79abd2d490a5a39374fed7e2e508fdb19528fca7244` |
| Restart 1 report | `8eb260245ef46fd77d741a8bf3d2119b8c6859ada09e5983dad7b7de184e9326` |
| Restart 2 report | `7f3ce7b709b209228df739bd9f974d6da84c4a9a2ed059a4330ec82e31dd338c` |
| Prepared | `4d7db0ea5bcb0cdb27f1c7488912636e3ec4bddfb119b97e62fc1ffceb23dd2e` |
| Clean | `e1bbe147b695bd9ceccaf9a21a23f343eedf937b17a1cfcb4789aa635b0a4432` |
| Final disk | `e9e6bc7efcfd927fc0c2b258e6f87e913d76ca4dd27242bf29577bc14797d4b3` |

The shared host slot covered installation and all three boots. Host
idle CPU samples were 87–91% before launch and 34–41% after teardown.
No competing VM was visible at either check. No run was retried.
The last aggregate gate counted 48,611,876,864 bytes plus 22 GB
planned peak under 72 GB. The retained disposable disk is offline.

These observations cover 546 guest seconds of sampling across six
windows with a synthetic seed. Recovery uses whole guest seconds from
a controlled stop request through the first complete correct group.
The test does not establish uninterrupted service during replacement,
availability while powered off, crash or interrupted-publication
recovery, connected bootstrap, feed refresh, live network operation or
the [personal-use stability gate](stability-gate.md).

### Resolver crash procedure

Use the [crash experiment](../milestones/M2/bootweave-commissioning.md#resolver-crash-experiment)
on a new target. Select the explicit `crash` builder argument. The startup
manifest measures the crash selector followed by the persistent service
and observer. Keep the original one-use installer completion, custody,
disk and kernel checks. Start three default boots with no media, NIC
or console input. Require known teardown before each subsequent boot.

The crash-only launcher starts the first foreground Unbound process.
The observer creates a fixed request after the first sampling window.
The launcher sends SIGKILL to its own unreaped child, checks the kernel
wait status and probes the resolver port before reporting the loss.
Require port refusal or timeout, a matching launcher receipt, exit 137
and a second successful NSD control. The supervisor must recheck the
configuration, immutable files and Clean digest before a single direct
replacement. Both loads require REFUSED before activation.

Pass the combined logs to the persistent evidence checker with
`crash=True`. Reject controlled stops, ambiguous process identities,
missing probes or an incomplete window. Count the intentional outage
separately. Report whole guest seconds from request through the first
complete three-answer group, including outage detection and verification.

### Resolver crash recovery at 3f7dd5d

On 2026-12-29 UTC we built the explicit crash profile from
`3f7dd5d0c707bed1b79b60746d4b893b19d5dd89` and installed OpenBSD
8.0 amd64 on a fresh 14 GiB wd0 under QEMU 11.1.1. The installer
had three read-only optical inputs and no NIC. It completed all 14
phases, measured the installed files and exited zero. The media
digests were unchanged. We checked the disk identity and SHA-256
between launches. Each default multi-user boot used that disk alone
with no NIC or console input.

| Boot | Before crash, groups / seconds | After recovery, groups / seconds | Largest gap before / after (s) | Recovery (s) |
| --- | --- | --- | --- | --- |
| Initial | 53 / 122 | 29 / 61 | 5 / 3 | 3 |
| First cold restart | 55 / 120 | 29 / 60 | 3 / 3 | 3 |
| Second cold restart | 56 / 121 | 29 / 61 | 3 / 3 | 2 |

All 251 groups passed over 545 guest seconds of sampling. Each
checked NXDOMAIN for ads, 192.0.2.11 for except and 192.0.2.12 for
private on loopback port 15353. The 753 sampled answers exclude
six successful direct NSD controls and six required pre-load DNS
REFUSED responses. Sampling continued across each kernel relink.
Both cold restarts matched the previous relink.

On every boot the launcher confirmed SIGKILL of its own Unbound
child by wait status. The subsequent UDP probe got a port refusal
before replacement. This was an observed outage. The supervisor
reaped the launcher, checked NSD, configuration, immutable files
and the Clean ledger, then started one guarded replacement.
The first load advanced Prepared to Clean. The Clean digest held
through all replacements, both restarts and each orderly final stop.

Recovery includes loss detection and the first complete correct
group after the request. The gaps between the last and first
successful groups across each crash were also 3, 3 and 2 whole
guest seconds. All recoveries met the 60-second bound and all
within-window gaps met the 15-second bound.

| Evidence | SHA-256 |
| --- | --- |
| Builder report | `54084ca78c3896e7983951322323a1af6a8978634669f492911dd8e2a5dea176` |
| Installer ISO | `8954b7601b00b30b939754c8b6ef122977e079be25553bddc83b89cea25c0ac5` |
| Installation report | `a7b7fbc94365cf0718a4ec5767b4bfc143dfc55a70793b7375fb22d1a926c1d3` |
| Startup manifest | `c208ff12a9daf08a1ebed62f299a9c88c26c25d303d81dadaceaf64591db0ee3` |
| Prepared | `502b41449598ff828776a10fda063a7b51581ca468866b909b2149eeabe0a38d` |
| Clean | `f042012d6c597264f3fc719652c5a897534ffa943fdb90c497f608c593a364cd` |
| Initial boot report | `88928c7bcb735f519c1d537c8d633f8f76746b94d5fb88a8fda8013b92464bcf` |
| Restart 1 report | `4e4aa13011ded1748eec493e681de7159fedc81d023a973fbcee9b2fd07daa94` |
| Restart 2 report | `30900460a665369d1c4d9e4db812da7efb982648b83212452caf2dce4024642a` |
| Final disk | `d4f6719b3a98bbbb7cc56d41d50ec8e6f2c5d1755b7683c560c4546c7f6b0617` |

An earlier scheduling check ended before launch. One shared host
slot covered the builder, installation and three boots without
retries. Three unrelated application VMs remained running. Host CPU
idle samples were 88–92% at acquisition, 61–62% during installation
and 84–92% after guest teardown. These were spot checks. The final
pre-boot storage check counted 52,043,907,072 bytes plus 22 GB
planned peak under 76 GB. All five guests halted and their owners
verified reaping before deadline. All 15 process IDs were absent.
Console replay and offline disk readback matched the reports.

This isolated lab result covers one deliberate resolver crash per
boot. It does not establish uninterrupted availability, recovery
from power loss or interrupted publication, deployed supervision,
connected bootstrap, LAN/VPN operation or the
[personal-use stability gate](stability-gate.md).

### Offline replay of persistent service evidence

After checking console hashes, installer completion, disk continuity
and teardown receipts, extract each successful automatic frame after
login. Pass the three frame bodies in boot order to
`persistent_sequence` in `tools/native/handoff_evidence.py`. Supply
the installed kernel, manifest and Prepared digests as `boot`. Select
`crash=True` only for the abrupt-loss profile. Compare every returned
ledger pair, relink, sample series and recovery interval to its report.

The checker requires the manifest and initial ledger before the first
authority query, a Clean measurement between each activation and
readiness event, and the final ledger after sampling and before
observer completion. It carries the relink and Clean digest forward
with the original manifest. The service and observer logs are separate
streams concatenated by the guest. Their order within each stream
does not establish a common timestamp for every event.

Offline replay of the six retained boot frames above reproduced all
255 controlled-stop and 251 abrupt-loss groups and all six recovery
intervals. This adds no new guest run or deployment evidence.

### Repeated crash procedure

Select the explicit `repeat` builder argument on a fresh target for
the [repeated crash experiment](../milestones/M2/bootweave-commissioning.md#repeated-resolver-crash-experiment).
Measure `repeat-mode.sh` followed by the persistent service and observer.
Keep the one-use installation and custody checks above. Each boot must
record two distinct launcher and child pairs, two port-loss probes,
three authority controls and three refusal guards. The last resolver
must exit normally on the separate stop request.

Pass `repeat=True` to `persistent` and `persistent_sequence`. Require
three sampling windows per boot and compare both recovery intervals
in order. A single-crash frame cannot qualify. Report both intentional
outages separately from the sampled answers.

### Repeated resolver crashes at f5248f4

On 2026-12-29 UTC we tested the explicit repeat profile from
`f5248f4a91afad42ec85259950587387558dfdfd` on a fresh 14 GiB wd0
under OpenBSD 8.0 amd64 and QEMU 11.1.1. The installer completed
all 14 phases and exited zero. All three optical inputs remained
unchanged. Installed members, startup scripts, manifest and kernel
passed readback. Each unattended multi-user boot used the same disk
alone with no NIC, installation media or console input.

| Boot | Before first crash, groups / s | Between crashes, groups / s | After second crash, groups / s | Max gap per window (s) | Recovery 1 / 2 (s) |
| --- | --- | --- | --- | --- | --- |
| Initial | 56 / 120 | 29 / 61 | 29 / 61 | 3 / 3 / 3 | 4 / 2 |
| First cold restart | 56 / 122 | 29 / 61 | 29 / 61 | 3 / 3 / 3 | 4 / 3 |
| Second cold restart | 56 / 122 | 29 / 61 | 29 / 61 | 4 / 3 / 3 | 3 / 3 |

All 342 groups passed over 730 guest seconds across nine windows.
Each group checked ads for NXDOMAIN, except for 192.0.2.11 and
private for 192.0.2.12 on loopback port 15353. The 1,026 answers
exclude nine successful direct NSD controls, nine pre-load DNS
REFUSED responses and six intentional outage probes.

Each launcher confirmed SIGKILL of its own foreground Unbound child
by wait status. Every outage probe observed a UDP port refusal before
replacement. The supervisor reaped the launcher, verified authority,
configuration, immutable inputs and Clean, then repeated guarded
activation. A separate stop ended the third resolver normally.
Recovery spans each request to the first correct three-answer group
in whole guest seconds. Gaps across each crash between successful
groups matched those intervals. The six recoveries met the 60-second
limit and all within-window sample gaps met the 15-second limit.

The first load advanced Prepared to Clean. The Clean digest remained
identical across six replacements, three final stops and both cold
restarts. Both restarts matched the preceding kernel relink. Offline
replay from the installer pins reproduced every sample and interval.
All five guests halted and were reaped within their deadlines. All
15 host process IDs and guest media handles were absent. The final
disk digest matched offline readback.

| Evidence | SHA-256 |
| --- | --- |
| Builder report | `379ee5b55fe6a940230715b4bf8c6aad17614f027ea97fe49d2dbb122134c4c0` |
| Installer ISO | `05f51d9734cf3db508bcc6dd5a7629036e37317c05a33d941bc15fbad808b39f` |
| Installation report | `c7afc142c80f4c5ba77fc619dd495b969afa97ad4ea60b76773e44363f2ccebf` |
| Startup manifest | `1d0a20ab33240dbf8f17beab71501804cd6301008339aa9eca479ff2e8ccaf89` |
| Prepared | `eb98d12ce508d584d7e6989d89afd62483c133cd322d8551763ab7e1d491cc6b` |
| Clean | `cd425380d934b6607a64486f71faae1ed936ec1d2d86c0d72abcdd46442f4fa5` |
| Initial boot report | `d3a5c40ee50ab8e561301b4a0a50adda4f02ad51b20ef15377f05e7c96e98800` |
| Restart 1 report | `a83e69fc16d094bbe277203689c2090f50ae6c688394e660189f817160269797` |
| Restart 2 report | `44fc07a63892c75d96735d665152f1b7431323c09f3a8b66be6d20b8488873e5` |
| Final disk | `7891e09fc9cec84e2157ff9ec13dd6c5c1655110c940e293f965dc535516f068` |

An earlier reservation ended before launch. One exclusive validation
slot covered the campaign without native retries. Three unrelated
application guests remained running. CPU idle spot checks ranged
from 74–85% at acquisition and 83–85% after guest teardown.
Before export, storage preflight stopped at 59,491,790,848 bytes
allocated plus 22 GB planned peak against 80 GB. After checking
both builder outputs and teardown, we retired the temporary builder
disk and retained its hash receipt. The unchanged gate passed at
56,857,837,568 bytes allocated. All 12,278 export blocks verified.

The result covers two deliberate crashes per boot with observed
outages. It does not establish uninterrupted DNS, further replacements,
power-loss recovery, interrupted publication, connected bootstrap,
deployed supervision or the [stability gate](stability-gate.md).

### Sustained recovery procedure

The unobserved `persistent` installer profile uses the continuing
recovery loop. It has no injection or automatic halt. It retains
only the initial readiness marker and replaces the recovery log
on each restart. The delay increases from 1 to 2 to 4 seconds and
then stays at 8 seconds for the remainder of the boot. A failed
guard, drift or uncertain retirement stops supervision.

Use the separate `sustained` profile for the
[persistent recovery experiment](../milestones/M2/bootweave-commissioning.md#persistent-recovery-beyond-two-crashes).
Measure `sustained-mode.sh`, the service and the observer in order.
Use a fresh offline installation with the same custody checks as the
repeated crash test. Require five guarded activations, four separate
SIGKILL receipts, four port-loss probes and four backoff records
per boot. The observer stops the fifth resolver normally after its
sampling window. Check `persistent_sequence` with `sustained=True`
and compare all five windows and four intervals per boot. Keep the
legacy profiles and their evidence separate.

### Sustained recovery at baa2259

On 2026-12-29 UTC the sustained observer exercised the continuing
supervisor from `baa22594ca3604e8bde6cd4b707898e200312602` on a
fresh 14 GiB wd0 under OpenBSD 8.0 amd64 and QEMU 11.1.1. The
installer completed all 14 phases and exited zero. Installed members,
startup files, manifest and kernel matched their checks. The optical
inputs were unchanged. Each default multi-user boot used the same
disk with no NIC, media or console input.

| Boot | Initial groups / seconds | Groups / seconds after each of four recoveries | Maximum gap per window (s) | Recovery intervals (s) |
| --- | --- | --- | --- | --- |
| Initial | 57 / 122 | 29 / 61 each | 4, 3, 3, 3, 3 | 4, 5, 6, 11 |
| First cold restart | 56 / 120 | 29 / 61 each | 3, 3, 3, 3, 3 | 4, 4, 7, 10 |
| Second cold restart | 56 / 121 | 29 / 61 each | 4, 3, 3, 3, 3 | 4, 4, 7, 10 |

All 517 groups passed across 15 windows totaling 1,095 guest seconds.
Each checked ads for NXDOMAIN, except for 192.0.2.11 and private for
192.0.2.12 on loopback port 15353. The 1,551 sampled answers exclude
15 direct NSD controls, 15 pre-load DNS REFUSED responses and 12
outage probes. All windows met the 15-second sample gap bound.

Each launcher confirmed SIGKILL of its own Unbound child by kernel
wait status. All 12 outage probes observed UDP port refusal. The
supervisor reaped each launcher and recorded delays of 1, 2, 4 and
8 seconds per boot. It rechecked authority, configuration, immutable
files and Clean before each guarded activation. The observer stopped
the fifth resolver normally. Whole guest seconds from request to
first complete correct group include backoff and verification.
The gaps between successful groups across each crash matched those
intervals. Every recovery met the 60-second limit.

Prepared advanced to Clean once. The digest held across 12 replacements,
three final stops and both cold restarts. Each restart matched the
preceding kernel relink. Offline replay from the installation pins
matched all samples and intervals. All five guests halted and were
reaped before deadline. All 15 process IDs and guest media handles
were absent. Final disk readback matched the last report.

| Evidence | SHA-256 |
| --- | --- |
| Builder report | `73d33c5ba350b838641104a69b80b697aab0792f13fcbec5a0f4053e7b102dfa` |
| Installer ISO | `f529f9e30f7564e295c0575ef525a992405af96309b3fbad006cc0210e01ad52` |
| Installation report | `d9005cc9ea6d85e9b2f4ce8644443012bd4a1940365267b12fcebbe38328e5f0` |
| Startup manifest | `53ed524802ecb0c2fae0e371c44db4e82ab81ffd83c721bbdb5ee6cd1d67b47e` |
| Prepared | `9fdc5501c931ded41a5111b11ce76fac56930c6c4afc298f81021aee18bc82b7` |
| Clean | `165f0102004947681cdf64ff4f4856f2e8fadf0017bcde733c5e2e9453b26adb` |
| Initial boot report | `47ca5648e69a81767251dc5df82c5692e1de26045cf04520be24317256300cd5` |
| Restart 1 report | `dc91ec1dbef328124416d371d29905d61c58d5ab9c4cefe3260fe03ed5788f6d` |
| Restart 2 report | `39acb13ead91e33919cdb8c7f55e9c047eaa8629df47d320451031b3ca02aa01` |
| Final disk | `69c6d4ca9a4788f062b75bc017e3d4d265e2cde621c90bc0196ab98522a725e1` |

One exclusive validation slot covered all launches without retries.
Three unrelated application guests remained running. Host CPU idle
spot checks were 86–89% at acquisition and 83–86% after teardown.
The pre-export gate counted 62,863,396,864 bytes plus 22 GB planned
peak under 86 GB. All 12,278 export blocks verified.

The service has no lifetime replacement count. Native observations
cover four injected crashes per boot in the observed profile.
An intercepted shell test separately exercised six replacements and
the continuing eight-second cap. Neither establishes uninterrupted
availability, indefinite uptime, deployment, connected bootstrap,
interrupted publication or the [stability gate](stability-gate.md).

### Guarded DNS failover procedure

Select the separate `failover` builder for the
[failover experiment](../milestones/M2/bootweave-commissioning.md#guarded-dns-failover-experiment).
Add the standby configuration immediately after the boot driver in
the startup manifest. Derive it from the primary fixture by changing
only the listening port to 15354 and control socket to
`/var/run/nvstandby.sock`. Measure `failover-mode.sh`, the persistent
service and observer in that order. Preserve all installation checks.

After independent activation and direct standby checks, send all
sampled queries to the same UDP listener at 127.0.0.1 port 15355.
Use one client attempt without EDNS or AD. Keep querying during the
primary backoff and guarded reload. The listener records P or S for
each answer. The observer marks a complete group as covered only
when it starts and finishes inside a confirmed primary outage.

Replay with `persistent_sequence(..., failover=True)`. Match exactly
three routes per successful group, require all primary routes during
normal windows and all standby routes during covered groups. Require
coverage for every crash and enforce the transition gap limit through
the first subsequent primary group. Report transition samples
separately. Recovery intervals here measure the return to the primary,
not client outage duration. The listener handles only the three lab
questions. No TCP, general forwarding or redundant-host claim.

### Guarded failover at 5725a08

On 2026-12-30 UTC we installed the failover profile from
`5725a08d5f19bead3e0abd35501d858f672d8a27` on a fresh 14 GiB wd0
under OpenBSD 8.0 amd64 and QEMU 11.1.1. All 14 installer phases
completed and the original supervisor exited zero. The binaries,
primary and standby configurations, scripts, nine-file manifest and
kernel passed readback. All optical inputs were unchanged. Each
unattended multi-user boot used the same disk alone without a NIC,
installation media or console input.

**All 2,895 single-attempt client queries succeeded** through the
same UDP endpoint at 127.0.0.1 port 15355. Every group required
NXDOMAIN for ads, 192.0.2.11 for except and 192.0.2.12 for private.
The primary answered 1,568 queries and the standby answered 1,327.
These counts exclude direct resolver checks and outage probes.

| Boot | Normal groups | Transition groups | Standby answers | Sample span (s) | Primary return (s) |
| --- | --- | --- | --- | --- | --- |
| Initial | 173 | 157 | 464 | 393 | 4, 5, 7, 11 |
| First cold restart | 171 | 143 | 424 | 390 | 3, 5, 6, 9 |
| Second cold restart | 172 | 149 | 439 | 391 | 4, 5, 7, 10 |

Each boot included four kernel-confirmed primary SIGKILLs. All 12
direct probes observed UDP port refusal on the primary. During
the transitions, the observer sent 449 three-query groups without
waiting for primary readiness. Of these, 282 started and finished
inside confirmed primary outages and used the standby for all three
answers. The counts of those groups per crash were 6/12/26/53,
5/12/25/49 and 5/12/25/52 respectively. The largest gap between
completed groups across each transition was one whole guest second,
including the adjacent normal groups. Each primary return interval
runs from request through the first normal group after readmission.
It includes 1/2/4/8 seconds of backoff and guarded reactivation.

All 516 normal groups used the primary. The initial windows spanned
122, 121 and 121 seconds through relink. Each post-recovery window
had 29 groups over 61–62 seconds. The largest normal gap was four
seconds. Normal windows totaled 1,098 guest seconds. The three
first-to-last spans including transitions totaled 1,174 seconds.

All 18 activations refused before loading. The standby passed direct
policy checks before listener startup. Prepared advanced to Clean
once and its digest held across standby loads, primary replacements,
stops and both restarts. Both cold boots matched the previous kernel
relink. Console replay matched every interval, route and sample.
All five guests halted and were reaped before deadline. All 15 host
process IDs and guest media handles were absent. Final disk readback
matched the last report.

| Evidence | SHA-256 |
| --- | --- |
| Builder report | `863be4c5e405aa510a5c31af1c19e591f40f7b68d7680ee17c7085cbfa5c0fb9` |
| Installer ISO | `322d6d6b38396a7ca316f6966a38112763a1901ddf8a521684f9df73c38df0d5` |
| Installation report | `ca77f213b890909dbec0a5ffd1ba42b50d84c0921452735ca8fa7326c7fcdbd2` |
| Startup manifest | `8c0bce43919a8067bc73f72d5ce10ba2a9047311da45596af11f3e78add5cd65` |
| Prepared | `bbb4c55d3d8c93517a9fa334a32943109632f9e7cc3e3890ba517ec8969bbd2c` |
| Clean | `67b4f9a3abb2204f0a637d777abd5454c7de436be315a6144797c92d44814872` |
| Initial boot report | `794431ba2c6de8c7564466930ac8d4a578162dd70fb35315c7c9d091bdc8f7fc` |
| Restart 1 report | `b5304119ae985eda68363e228830d87009ffdbd7d024d9f380451e8e0a8f6d31` |
| Restart 2 report | `869387b9a742cb801ddadbd01b919b7468442f5a975aa7527431cdf04d75c7ec` |
| Final disk | `d33d058c5ada1d5fa7ecea70b4f21435bfaef831a8ad730ccf5518bf878126e8` |

One exclusive validation slot covered the campaign without retries.
Three unrelated application guests remained running. CPU idle spot
checks were 79–81% at acquisition and 84–86% after teardown.
Pre-export storage was 66,295,324,672 bytes plus 22 GB planned peak
under 92 GB. All 12,283 public export blocks verified.

This establishes uninterrupted sampled answers during primary
crashes on each boot. It cannot exclude gaps between observations or
establish availability while rebooting, simultaneous failures, host
redundancy, TCP, general DNS traffic, connected bootstrap, LAN/VPN
operation or the [stability gate](stability-gate.md).

### Bidirectional failover procedure

Select `bidirectional` on the isolated builder and replay all three
installed boots with `persistent_sequence(..., bidirectional=True)`.
Require six fresh guarded admissions per boot, distinct launcher and
child identities, and confirmed loss on ports 15353, 15354, 15353 and
15354 in order. Require P/S/P/S/P in the five ordinary windows, with
no switch back during each transition. Require a complete three-query
group on the survivor strictly inside every confirmed outage. Retain
the previous sampling bounds, single client attempt, kernel handoff,
unchanged Clean state and orderly shutdown gates. Restart measurements
begin after each multiuser startup. The single target cannot serve
queries while halted.

### Bidirectional failover at 17adbfc

On 2026-12-30 UTC, a fresh 14 GiB OpenBSD 8.0 amd64 installation
from signed `17adbfc2f67e6b31dd8c1c43887f87d776a0553c` passed the
14 installer phases and supervisor exit check. Readback matched the
binaries, both configurations, scripts, nine-file manifest and kernel.
All three unattended multi-user boots used only that disk with no NIC.

**All 3,087 single-attempt client queries succeeded** at 127.0.0.1
UDP port 15355. The primary answered 1,948 and the standby 1,139.
Every group checked ads NXDOMAIN, except 192.0.2.11 and private
192.0.2.12. Counts exclude direct checks and loss probes.

| Boot | Primary answers | Standby answers | Transition groups | Groups inside each outage | Span (s) | Rejoin intervals (s) |
| --- | --- | --- | --- | --- | --- | --- |
| Initial | 656 | 379 | 172 | 6/14/28/56 | 392 | 4, 4, 7, 11 |
| First cold restart | 635 | 379 | 165 | 7/14/28/56 | 391 | 4, 4, 6, 9 |
| Second cold restart | 657 | 381 | 173 | 6/14/29/57 | 392 | 3, 4, 7, 11 |

On every boot the active resolver crashed in P/S/P/S order.
All 12 SIGKILLs had kernel wait confirmation and direct UDP port
refusal. The survivor served all 315 groups bracketed by confirmed
outages, with 104 groups on S and 211 on P. Across 510 transition
groups, the largest recorded gap between group completions was one
guest second including the adjacent normal groups. Each rejoin
interval measures request to first normal group after guarded
readmission, including 1/2/4/8 seconds of backoff. The survivor
remained preferred until the next crash.

The 519 normal groups followed P/S/P/S/P. Each initial window ran
122 seconds through kernel relink. Each subsequent window ran 61–62
seconds. Normal windows totaled 1,100 seconds with a maximum recorded
gap of three seconds. All 18 admissions passed pre-load refusal and
direct policy checks. Prepared advanced to Clean once and remained
unchanged. Both restarts matched the previous relink. Replay matched
every group, route, kernel, ledger and disk handoff.

| Evidence | SHA-256 |
| --- | --- |
| Builder report | `aecc9cd6228dbc72c8a75b5afc3defa5dd788f606f89e03aed6f5dee4dfd68c0` |
| Installer ISO | `6aa06416d8b238182328c7fc90fc5b094044476028c0599da6ba96c1909f6420` |
| Installation report | `4286d2122beb986a286f53e8e42a6771270363ef45c863e49a5ee7f825d4d834` |
| Startup manifest | `721323cf20fb74817a2547b82f52457e303a88d8fefd2cc0e686516909a6dd54` |
| Prepared | `748a9f22d038d7bc78bf993d4e80262bf3e0ee9e2c1055bc9175f2fb7abc5b55` |
| Clean | `302cd5abe02f177bd1b3e7fa846c10747e28264bef0c72fa9edb29096fd4436d` |
| Initial boot report | `d05a1e9e8a9d2e98777e285a08e9ee97cdbb9d0c46a6690c6c628feee52e28f0` |
| Restart 1 report | `90a73ef58bbddbdb78c73bbf326bdc747c52dc736c1dc03531aba99f1714adfe` |
| Restart 2 report | `2fc7d16549258af7f6adf6a487d7f549299d93b6fdb1575df37b295bd90803d4` |
| Final disk | `efb6f3453b8d602aae92951ee2d5bbf14eaca103115d638b452d398e1c80e1fa` |

All 12,283 export blocks verified. Pre-export storage was
69,689,860,096 bytes plus 22 GB planned peak under 96 GB. The
exclusive campaign ran once alongside three unrelated application
guests. CPU idle spot checks ranged from 81–86% at admission and
84–88% after teardown. All five guests halted and were reaped within
deadline. All 15 host processes and guest media handles were absent.
The final disk matched the report.

These samples cover individual resolver crashes on each boot.
They cannot exclude gaps between observations or establish service
while this single host is rebooting. Loss of both backends, the
front or authority, general DNS, TCP, connected bootstrap, LAN/VPN
operation and the [stability gate](stability-gate.md) remain outside
this result.

### Cross-host procedure

Prepare two independent signed `crosshost` installations. Pin both
eight-file manifests, binaries, disks, Prepared states and kernels before
either installed boot. Run the source-matched `tools/crosshost` endpoint
in a fresh private directory with two QEMU Unix stream links. Attach
only one respective installed disk, one fixed-MAC virtio link and a second
private serial channel to each guest. Keep every guest under the ordinary
bounded owner. Verify inventories before resuming. Do not reuse a failed
attempt or substitute a clone.

Run `tools/native/crosshost_witness.py` with the measured owners. For
each of three rounds, observe both online for at least 120 seconds, then
crash P and S in sequence with at least 60 seconds after each guarded
return. Before the next round stop and cold boot P, then S, maintaining
a fully reaped interval of at least ten seconds each. Require all six
kernel-confirmed losses and four complete cold outages to have whole
three-query groups on the survivor. Require uninterrupted sampling
through startup, a two-second maximum completion gap, one stable UDP
destination, unique IDs, correct policy and exact route accounting.
Reject early switches, reversion, missing groups or incomplete logs.
Replay each guest's relink and ledger chain with `crosshost_boot`.

### Cross-host attempt at e9fa4de

**Failed on query 5,063.** The single 2026-12-30 UTC campaign used
`e9fa4def47d2b44275e1d31f72668b9eb1ac157a` on two fresh OpenBSD 8.0
amd64 guests. Both NIC-free installations completed all 14 phases
and exited zero. Each used its own issuer, package, ISO, 14 GiB disk,
kernel and Prepared ledger. Both eight-file manifests matched. The
two installed guests each had a single private virtio segment, no
installation media and no route beyond the synthetic client.

The 5,062 completed queries over 362.515 seconds matched their IDs,
routes and expected policy answers. They include 1,687 whole groups
and the first answer of the next group. The external client used one
UDP destination and no retry. Another 27 direct health answers passed
separately. Both first-boot logs passed activation, wait, UDP loss,
guarded reactivation, ledger, relink and shutdown checks.

| Interval | Duration (s) | Whole client groups | Survivor |
| --- | --- | --- | --- |
| Confirmed P resolver loss | 6.012 | 25 | S |
| Confirmed S resolver loss | 6.010 | 26 | P |
| P fully reaped before boot request | 10.132 | 47 | S |
| P boot request through online check | 64.349 | 308 | S |

The route trace was P × 1,707, S × 963, P × 978, S × 1,407 and
P × 7. After P returned and passed direct checks, the controller
requested S shutdown. P answered queries 5,056–5,062. The last took
513 ms. The next single-attempt query timed out at the two-second
client limit. The front exited nonzero without a corresponding route.
Its terminal diagnostic was not retained. The exact cause is unresolved.
S halted normally. The bounded owner reaped P during failure cleanup
without a clean guest halt. Its restart has no passing boot receipt.
No second guest restart or subsequent round ran. No retry was attempted.

| SHA-256 evidence | P | S |
| --- | --- | --- |
| Builder | `3104bcef1e0a10170543e12812871b1c1a281b38c1000cd78dc6bb394bc6f5bd` | `5e6462463bf767aef2e74cf502db2c71616cba41e9362dcc75cc30aca6d38edd` |
| Installer ISO | `97023f7b00dcae0f3019ec61d0ade3d98cd8f4633cca92c812c66d00c925e0f2` | `847df04ee8b26d9a438a0f7fd6629186cba8277d8aa887573129b35af4d9c9e6` |
| Installation | `2e0037730c776df6f0f0609b24f99746324afe152428a275cfc7593a439fe502` | `27c44a8078ac9f3ab4441c2b6b5987dd271f550c64c0316b8ead999482e0a432` |
| Startup | `aec853bd1015354b4f9b095cd21c9e5df4125fefd120d7bfcec6f256b04969dc` | `b7e450a60a36fa371ea7212fbc0dc3cb4bfef3c7852e74ea27383d6ffd9062dd` |
| First boot | `458fddca3e864e18567ed9d56f16d453df11cc8882f4fefb56f74ae22000b4f4` | `2bfa1bd2c67ba92a97ab6e3225b1cb283a7363d74ee78a16e44bfd31121bed19` |
| Retained disk | `361eb9ae1795c55c8688d5d65712878fb01bdd44eb450ffa18af9d438807adaa` | `b4ac8f34fc4f5d68277dcc6828a9fd352c1f2c55829ad020592b98c6bc2b1308` |

| Additional evidence | SHA-256 |
| --- | --- |
| Aborted P restart | `ad00734bdfa26a347337bf6af9324ecdf7e525e8998d0d4ef5b33221d36d950f` |
| Client replies | `e35a7dbceb4806d34ca2c3ca446b5cdb4c76bda77aad5c365b0df39a54427a7f` |
| Routes | `1bdd37a8e8acf77cd7ac52d07ee2adebad906952ae4fc5e5d0286b386203784b` |
| Timeline | `dac7ee3b3c6f66cad21b3a76f8b158db9ec141d04258db6aaa10c8757dd295c5` |
| Direct probes | `f28f344ae702d8ddb82d894215bfe2918a2c9ad6356e983f80fd38647e1810fb` |

The exclusive slot covered seven guest lifetimes. Three unrelated
application guests remained up. Host CPU idle samples ranged from
74–80% at admission with a busy filesystem event process, and 80–81%
before paired execution. Pre-export allocation peaked at 76,476,538,880
bytes plus 26 GB planned peak under 110 GB. Both 12,283-block exports
verified. All 22 tracked processes and media handles were absent at
release. Temporary builder copies were retired. The #396 lab owner
retains the private failure evidence and disks pending resolution and
review of the failure.

The follow-up changes require a returning guest to complete kernel
relink and fresh direct checks before its peer can stop. Sampling must
continue through relink and at least ten more seconds. This adds four
three-question health checks to a complete run, for 78 direct answers.
The front now records a missed ID and backend timings and stays
available for later requests. A missed reply still fails the witness.
These changes have host-only coverage. A fresh independently reviewed
campaign is required for cross-host acceptance.

### Cross-host attempt at 7036604

The one-shot OpenBSD 8.0 amd64 follow-up at signed
`7036604c90a313b876d755bceae7c62ff04e3530` **failed**. It used two
independent fresh 14 GiB installations. Both 2 GiB, two-CPU builders
completed all nine operations without a NIC. Both installations passed
public-media review, private readback, enrollment, kernel, eight-file
manifest and non-login observer checks. These are component results.

The witness hit its 1,650-second controller deadline during the last
11-second post-relink pause after S returned. The clock began before
either host started. First paired preflight to both online took 145.243 s.
The next 1,488.855 s reached the fourth settled event. Even without
recovery time, another 121 + 61 + 61 s of observation would have exceeded
both the controller limit and the separate 1,600-second client limit.
The 175-minute overall approval and individual 1,800-second guest owners
had time remaining.

Independent replay verified 21,060 matching replies, 7,020 complete
triples and a largest consecutive completion gap of 809,464,209 ns in
that prefix. Four confirmed crash intervals each had 26 survivor triples.
Four fully reaped intervals had 48, 47, 49 and 47. Only 66 of 78 direct
replies were recorded. The third crash round and end marker were absent.
The final two guests were reaped without orderly halt. All ten guest
lifetimes had verified teardown. The front exited zero.

On exception the old stack unwound guest owners ahead of client stop.
Query 21,061 logged MISS and timed out. Its send began 7.048 s after
S teardown completed and 27.392 ms before P teardown completed. This is
a real unanswered request during cleanup. Exact transport failure times
were unavailable. It does not establish an earlier interruption or
explain the prior query 5,063 timeout. Neither attempt qualifies.

| Retained local receipt | SHA-256 |
| --- | --- |
| First failure and release | `73ee2e92d9c17c5d308e8ede73cda640369595d8587df50c1096110ccb7488ff` |
| Second failure and teardown | `19b91f0330267a8f25e21a3117634c55e69ea99c2b98fc6ca089fb588ad11f84` |

### Cross-host witness timing

The proposed fresh attempt has a 10,500-second outer limit. Reserve
5,400 s for preparation, 3,300 s for the paired controller and 1,800 s
for evidence and closure. Retain 1,710 s builder and installer limits,
1,800 s per guest and the 1,810 s admission reserve. Refuse a launch
that cannot fit the remaining preparation or outer budget. Never borrow
cleanup time. Preserve the private evidence, source and storage gates.

Within the pair, allow 360 s for initial startup, 2,700 s for the single
continuous client and 240 s for shutdown. The sampling allowance includes
three rounds at 390 s each, four rolling windows at 360 s each and 90 s
of margin. Keep shorter operation limits. A launch adapter receives
`(host, cycle, lifetime_deadline, remaining)`. Use the live remaining
seconds to cap or refuse blocking setup, connection, inventory and
readback work. Bound cleanup independently even on failure. Record phase
deadlines, the abort latch and join outcome alongside socket, direct,
route, event, guest and owner evidence.

An abort must block new sends, retain the result of an in-flight request
and join the observer before exceptional owner cleanup. A normal stop
finishes the current triple. Planned rolling stops are always sampled.
Require the complete original three rounds, six active crashes, four
rolling reboots and 26 ordered direct triples in one run. Retain the
two-second timeout and completion-gap limit, including the observation
edges. Any miss, deadline, missing join, missing receipt or incomplete
ledger fails. Prior runs confer no credit. The timing change alone grants
no new native attempt.

### Cross-host result at 9077ba8

On 2026-12-30 two fresh OpenBSD 8.0 amd64 installations on one Mac
completed all three rounds in a single attempt. The signed candidate
`9077ba891a353710cb97c07a9051259c5ad607da` used base
`bebe2ea97732c413de168420254c52918ee319ad`. The [#396](https://github.com/gonz0w/nomvium/pull/396)
squash `ac5b48e` has the same tree, `edbb49ecff360dee7e02c612894206253d21387a`.

The client received 22,083 correct single-attempt UDP replies over
1,565.602 seconds. P served 12,973 and S served 9,110. The largest
completion gap was 811,178,291 ns against the two-second limit. All
78 direct checks passed. Each count below includes only complete
blocked, excepted and private query triples on the surviving guest.

| Round | P resolver down | S resolver down | P guest fully stopped | S guest fully stopped |
| --- | ---: | ---: | ---: | ---: |
| 1 | 25 | 25 | 48 | 47 |
| 2 | 25 | 26 | 48 | 47 |
| 3 | 25 | 25 | No reboot planned | No reboot planned |

Independent review replayed all six boot chains. The client joined
before final shutdown. All ten guest lifetimes closed and all 26 tracked
processes were absent. The one-use attempt and temporary storage allowance
ended. Both earlier failures remain on record. The cause of the timeout
on query 5,063 is still unknown.

For offline verification, check the 44 file hashes in the retained
campaign receipt. Pass the decoded query and event rows and the route
lines after the endpoint header to `crosshost_witness.replay` in
`queries, routes, events` order. Compare every returned field with the
report. Validate the direct replies separately starting at index 60,000.

| Retained local file | SHA-256 |
| --- | --- |
| campaign-receipt.json | `42d2496d5a8b727e21aef8385ec3e24deca5a49d4f436173a10a182d7d6b9d31` |
| report.json | `0138f75f44b90071139e67c66c4a8c4ca3ba885607b4f08a85d1d570b0911f37` |

The two guests shared one lab front end and one physical host. These
samples cover synthetic policy responses during individual failures.
Connected bootstrap, loss of the front end or physical host, daily feed
updates and deployed availability remain unqualified.
