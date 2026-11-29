# Official native-input installation construction

Scope: disposable M1 research, [#177](https://github.com/gonz0w/nomvium/issues/177).
Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01, M1-09.
The [accepted input-root ADR](../adr/0002-native-bootstrap-input-provenance.md)
and [adopted provenance Test Design](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md)
authorize this input-artifact experiment. The complete
[native bootstrap contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
and its original limits remain unchanged.

## Observable construction boundary

The host acquisition and Go verifier now authenticate 79 fixed assets, including
all previous 76 and three official installer prerequisites. The signed amd64 release
manifest, checked with the independently pinned base key, covers:

| Input | Bytes | SHA256 |
| --- | --- | --- |
| miniroot79.img | 5,832,704 | `7f0ba80ce491008cce01bbefe34f1ecf820b93eb32565c3c708f5c50ea619b75` |
| INSTALL.amd64 | 44,889 | `28c272da41fa8d6f9ff1399ec4b7748368438c86e4a516e302cad1f16e657807` |
| bsd | 32,976,428 | `5d576c453f78a48dbb20f9e7d26eeacabb2a4e0b814e5cb578c52489a6ab1030` |

The stock installer requires both bsd and bsd.mp for its two-CPU sane-install
check; it selects the MP kernel and performs its own stock random relink. Neither
input is taken from the previous third-party installed image. Historical
[76-asset audit receipts](bootstrap-input-authority.md) remain bound to their
original candidates and are not rewritten as later 78/79-asset checks.

`--prepare-media` is a host-only read-only-bundle operation. After full signature,
asset and archive validation, it emits an exclusive private raw installer copy
and a deterministic flat ISO-9660/Rock Ridge image. The image contains exactly
base79.tgz, bsd, bsd.mp, comp79.tgz, INSTALL.amd64, the signed SHA256.sig and the fixed public
install.conf. The Rock Ridge name preserves SHA256.sig case. Read-only POSIX file/directory attributes are explicit. No links, device
nodes, continuation areas, host directory, additional config or executable site
set enters the image. Lengths, extents and namespace derive only from the fixed
allowlist, not from supplied media offsets. Held source hashes, full image bytes,
metadata and zero padding are checked on write/readback. Existing outputs are
never overwritten. A failed partial output is retained without a digest receipt.

The fixed construction program independently owns QEMU through the existing
1800-second bootstrap-bound owner, with a shorter original controller deadline
and reserved cleanup. It starts halted, attaches only a new 8-GiB sparse raw disk,
the read-only signed miniroot and read-only set CD, and uses no network adapter,
SSH credentials, host sharing, bridge or guest egress. Its private UNIX QMP/serial
namespace is created exclusively under a short 0700 temporary directory. This
avoids a loopback-port/SSH-key identity assumption. These control channels belong
to construction research; they supply no native factory/entry permit.

The host accepts fractional monotonic samples across floating-point precision
boundaries. It compares the computed deadline with the exact sum and rounds
down if the floating-point deadline would extend the budget. The work cutoff keeps at least 20 seconds for teardown. Launch
and teardown receipts must match the same computed deadline.

The fixed PC firmware display read is 4,000 bytes at the VGA text buffer, used
only to observe the stock bootloader prompt and select com0 with fixed virtual
key events. It does not infer kernel structures or profile facts. The signed boot
media is not modified. The only serial program mounts the fixed CD read-only,
runs the stock installer with the fixed response and requests halt. There is no
user command/PID/target argument. The root password is disabled, no account/key
is added and sshd is disabled. QEMU, its explicit private BIOS/VGA/option-ROM
inputs, the full tracked source and the read-only media have recorded identities
and post-run drift checks. Firmware is existing host QEMU data, never committed
or presented as OpenBSD-signed content; this initial research runner uses the
existing macOS/Homebrew QEMU location.

Only successful installer completion and status, halt, original deadline,
independent owner result, SIGKILL/sole reap/absence and unchanged inputs permit an
artifact digest. A console success string cannot override controller or cleanup
failure. The resulting disk is sealed read-only only after QEMU teardown. Every
failed run remains failed; a later fresh VM cannot resume its authority.

## Reproduction and validation

```sh
make lab-sources lab-patches lab-bootstrap-inputs
make lab-bootstrap-construction
```

The native runner requires a clean signed/DCO candidate and runs make verify
first. Public assets and transient disks/logs remain ignored. Fixture inputs are
synthetic; do not retain production configuration or host inventories. The
standalone host media preflight uses the same `bootstrap-authority-review
--prepare-media BUNDLE BASEKEY SYSPATCHKEY NEW_DIRECTORY` operation. It retains
the original 120-second read-only verifier window; no native prep budget grows.

Behavioral checks cover the fixed ISO namespace/extents/case and every payload,
exclusive publication, bit-flipped metadata/data/padding, missing/extra/oversized
inputs, source mutation and deadline rejection. Real socket-pair tests cover
fragmented QMP/event/request-ID framing, error/oversize/EOF, serial prompt
consumption and command-echo ambiguity, immutable deadline/output caps and honest
owner/cleanup aggregation. Portable tests establish these host components only.

Initial working checks exposed a tuple/socket context-manager error and a blocking
large-frame test writer; both failed before any VM existed and were corrected
with explicit joined bounded socket ownership. They are not native failures or
successful qualification evidence.

## Remaining authority

An official unpatched installation artifact is not a qualified runtime image.
Complete signed patch application/reboot, current versus next kernel binding,
source/Go/include/tool/account/writer closure, all generated-object lineage,
fresh boot and authenticated restricted once-only entry, retained images and
FD11–12, real profile/clock/ownership guards, typed original-failure qualification
and four-compile/quarantine/replay/probe campaigns remain necessary under #177.
No compiler admission, constructor/eight-arm, DNS, performance, stability, release
or personal-use gate follows from this artifact. The general DNS lab image pin
is unchanged. No base patch, ASLR disabling, copied/chmodded base tool, product
service, new runtime dependency, Actions workflow or live-system change occurs.

## Original failed native construction

Candidate `355131283b0b77b81af419e9e79fb2e9994123b6`, tree
`8638b60d6b046349ff57a3606157268bfc3aff2c`, run
`7f116fde-5023-4ff2-b3b8-df7cdad26214`: clean make verify passed 339 Python tests,
Go checks and configured cross-builds. All 78 official assets and their signatures
passed host verification, and the fixed media passed readback. QEMU booted the
unmodified signed miniroot, selected the expected 8-GiB sd0 and read-only sd1,
and mounted the CD. OpenBSD reported `RRIP without PX field?`; reading install.conf
failed and the stock installer returned 1. The controller was interrupted while
waiting for its overly narrow success marker. Original error text was empty
because KeyboardInterrupt has no message; no completion, halt or artifact seal
was reported. Independent owner returned 0; QEMU SIGKILL/sole reap/group absence
passed in 32.673406166 seconds, with no expiry/signal error and unchanged inputs.
The run remains FAILED, with no disk digest or bootstrap admission.

The corrected writer supplies required PX attributes for each directory/file and
even-length directory records. The authoritative installed-reader source was
reviewed from authenticated sys.tar.gz: sys/isofs/cd9660/cd9660_rrip.c, 19,441 bytes,
SHA256 `f3d2151cb09e435910c0f2663f25b6424c2385d72cb571822fc0532d9b4ef22f`.
The controller now reads the actual status marker first, retains typed exceptions,
bounds individual console stages within its original epoch, and checks candidate
cleanliness/head again before VM birth and after teardown. These fixes do not
repair or reuse the failed VM. A later successful run requires a fresh signed
candidate, new disk and independent owner.

| Original retained file | SHA256 |
| --- | --- |
| report.json | `5346730cc95063b700c7c8797b4ed3a7b4687885efee947e4682ae44e5edede5` |
| console.log | `598e7528913383cddf4b774db1a32dc00fa67d2035cd6ad4def4044f9e46f27d` |
| teardown.json | `fc40b4a4db82f6262ddf0a1a53eb5b386f3b42e6e02cf5261f4c54564c7340ca` |
| verify.log | `19f5028f9ea1798c53dbef8a0162d7539956459943cac2a6dc2abe58b246f954` |

A separate earlier workspace make verify passed its 339 Python tests but failed
existing UDP bind tests under the restrictive sandbox. The clean native runner's
subsequent authorized preflight passed those same tests with loopback access.
Neither result grants native admission or changes the original failed audit.

A second fresh run, candidate `9ed47a61ffb32749d869b4ca1bb545859d31c740`,
run `51498b2a-b136-4605-a00a-4caf6c94b9e6`, removed the PX warning but still
failed reading install.conf. The corrected controller recorded installer status 1
and `ValueError: stock installer returned failure` promptly. No install, halt or
artifact seal passed; owner 0, SIGKILL/sole reap/absence and unchanged inputs passed
in 26.650578416 seconds without expiry/signal error. This remains a failed native
namespace observation, not a qualified filesystem. A fixed bounded public-media
namespace listing is added before installation to diagnose the remaining failure.

Original report.json SHA256: `ba7711131fc11d75458d94a0a108bf5751a5dba04adf0f5fc74a9379473d84a9`.

Original console.log SHA256: `82a4d35858855dfe7fe5b0f6f0a0cb35b33662d2d5cd60822160ebffa3067fc9`.

Original teardown.json SHA256: `2a3f82b289211dcc487aacfe148125788bebc89679ce012d8bc43dffba09cec7`.

Original verify.log SHA256: `d91c3c6834ae0395da79cfd0a50e4469affb20ab37c59b6e9a65c8a00d0c5583`.

The authenticated installer source resolves the second failure: install.sub runs
`umount -af` before copying AI_RESPFILE. Passing a path on the mounted CD therefore
loses that source even when its namespace is readable. The fixed program now
copies only the fixed public response to the RAM filesystem before calling the
stock installer; a failed copy prevents installation. It does not modify signed
media or skip set verification. The PX warning and the failed response read are
distinct observations; neither failed run proved their causal equivalence.
The fixed namespace listing remains useful evidence of the actual filesystem
reader, rather than relying on a matching host writer/readback model.

Reviewed distrib/miniroot/install.sub: 107,378 bytes, SHA256
`517ff57809632e8106c267483d766f3901d98b2e9ae06fa95949f7e21a824df7`, from authenticated src.tar.gz.

A third fresh run, candidate `0507b038b3aab4aba4a59fab633f88ea1cd63a2e`,
tree `1e2495904778aa53d85b5bb177a8ddcbd87d7e0d`, run
`bcac6b99-d9ef-4f55-9048-8ee892cfed74`, proved the fixed namespace listing and
RAM response read worked and initialized only the expected sd0. The stock
installer then correctly refused the set location because INSTALL.amd64 was
absent. Default refusal and sane-install checks remained in effect; installer
status 1, no completion/halt/artifact digest/admission. Owner 0, SIGKILL/sole reap/
absence and all source/candidate/media/firmware/QEMU drift checks passed in
30.777038625 seconds without expiry/signal error. That failed disk is not reused.
The media now includes the actual signed INSTALL.amd64, with its measured length
and manifest digest above; no dummy marker or bypass answer is used.

| Third failed run file | SHA256 |
| --- | --- |
| report.json | `2a5accb09ba590867d96cb6696cd931e7175fb2e1ba21c5d3f1915304a3c0f66` |
| console.log | `656604faa8dbad3535f53c25e0452a98e5037f1f4fabed0ff305876ccad086dd` |
| verify.log | `2a5ede9be77c9ef65e5a41a938ba337bdb2a5275a0fe6b3b686ea49a782aeaad` |
| teardown.json | `e3581ecddbf3e0bb9e04f3268f59357bf4987eca2d861f17a84857bf50c71001` |

The expanded-inventory working tests also caught the old fixed 78-name directory
read ceiling before another VM existed. Both initial and subsequent namespace
checks now read at most the exact frozen inventory plus one name, rejecting extras
and late growth; a real private-file regression covers growth after authentication.

Final review added an explicit finite, non-boolean, nonnegative measured owner
lifetime at or below 1800 seconds to artifact eligibility, in addition to the
owner's independently enforced expiry/cleanup fields. Boundary/reversed/missing/
non-finite timing regressions cover rejection. The `4a9b799` construction attempt
(run `323639ce-6400-48f7-bd2f-d9077cfbb4c3`) was interrupted during preflight to
include this guard before VM birth; it established no native construction result.

## Successful candidate-specific native construction

Signed/DCO implementation candidate `2514e0c51120fbb49d5cb09558b46bba8aae564e`,
tree `220aff3db2ed84bb9931dc431fa21c0cacd92a9e`, based on canonical PR179 merge
`5aab126efe7622bbbca062b1ba16dbef2100c432`. Fresh run
`cd47ec3a-c4d2-439b-b8f0-82dade96e8e8`, OpenBSD 7.9/amd64 stock RAMDISK_CD
installation under QEMU 11.1.1 TCG, 2 declared CPUs and 2 GiB RAM. Clean preflight
make verify passed 339 Python tests, Go fmt/vet/tests and all configured OpenBSD
cross-builds. All six contributor signatures and author DCO passed separately.

The host verified all 79 assets / 1,028,171,603 bytes and the original 37 signatures
before VM birth. Complete media generation/readback took 7.319382333 seconds in the
original 120-second host verifier window. The actual native filesystem listing
showed the fixed seven-file namespace, including readable install.conf and exact
INSTALL.amd64/SHA256.sig case. The copied RAM response survived the installer's
initial unmount. Stock installer signature and checksums passed; exactly bsd,
bsd.mp, base79.tgz and comp79.tgz were selected and installed. The installer chose
the MP kernel, reported no firmware additions/updates, completed its own stock
unique-kernel relink and returned status 0. No verification/location/sane-install
refusal was bypassed. No project C compilation occurred.

The guest synchronized and halted. Independent owner returned 0, QEMU was killed
with SIGKILL before the sole terminal wait, and process-group absence passed.
Measured VM ownership was 416.776896708 seconds, without expiry, escalation or
signal error. Full tracked source, clean head, QEMU, explicit firmware and both
read-only media identities remained unchanged. Only after that verified teardown
was the 8,589,934,592-byte disk hashed and changed to host mode 0400. Construction
passed; native_admission remained false.

| Artifact | SHA256 |
| --- | --- |
| Fixed read-only install.iso | `db9fa1e8fdd13084935300665df5b14fdeac2df98cdb985c662648aa65de61db` |
| Official raw miniroot copy | `7f0ba80ce491008cce01bbefe34f1ecf820b93eb32565c3c708f5c50ea619b75` |
| Sealed installed disk.raw | `8d8e327bc432df44962743db3a9c73e51af9fd8376b8ed23469c8b7d1f330b0d` |
| Host QEMU executable | `25afcb2986e4a0f2c567de17273f55de3c99792b78a07c99e923bb62024c088f` |
| Host BIOS | `ae6f6aa973aaccc143f57aa960fb035fd9de4daee4ad0cd713322f8c259e7650` |
| Host VGA ROM | `e8fc9e55790dbe3cb31f019a3deb57206ba6c54f5e581adb2ab2677a9d391472` |
| Host option ROM | `cdf057a71b07e3b52b19cbe210bdefa59250d01a9810b960f7fe1f98eed95a27` |

The disk is a single observed unpatched construction artifact, not a repeatable
bit-for-bit output, accepted native factory input or stable release. Stock
installation creates randomness and a unique kernel. This experiment booted the
signed installer, not the resulting installed disk. The installed disk still
needs its own fresh boot, full signed patch/source/runtime/kernel/account/entry
chain and actual bootstrap qualification. Its stock auto layout and available
space are not accepted for that future full admission. No old PID, clock,
kernel/profile, serialized result or observed generated hash authorizes a new VM.
No soak/performance or repeated-construction claim follows from this one run.

| Original successful run file | SHA256 |
| --- | --- |
| report.json | `61531e765ddd37b6fedd25a6c0cc1b20ecccac34d90dc34e3d08e198bdf3dbe0` |
| console.log | `cc2f0b5590f863445c82de73dbb3cce5e1d5832fd3c970dfb06e680e81f3db04` |
| teardown.json | `cfea87386fe50073b7a7adc52b4157ec5da24f8c5450a3950c828fd746aef6ed` |
| verify.log | `5b6ed8c8166a38f10c6395360482961178d6a60ef35b80263d8fe4068313a27c` |
| media.json | `07669460620e01da0976b404d1952741e9f2713573a70fdce189b4ad5a425ec2` |
| qemu.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| firmware-vga.bin | `36029dd6788d200bd479f39c4c54c366a8af64d70348f10c35e62b210a498861` |

The final evidence/documentation update is a docs-only descendant. It does not
rebind this original receipt; every executable implementation input remains
identical. Earlier failed constructions, the interrupted preflight and the
original read-only libc refusals remain separate and failed/unqualified.

Focused race passed on candidate `4a9b79983231185e36d7dedafa31b78e2713bf15`
(package 2.909s, CLI 1.138s). Its Go input files match this native candidate.
Fifteen-second/two-worker archive fuzz passed 468,012 executions in 16.146s;
signature/manifest fuzz passed as recorded below. Commands:

```sh
sh tools/go.sh test -race -count=1 -timeout 30s ./tools/internal/bootstrapauthority ./tools/bootstrap-authority-review
sh tools/go.sh test ./tools/internal/bootstrapauthority -run '^$' -fuzz '^FuzzInstalledArchive$' -fuzztime=15s -parallel=2 -timeout=45s
sh tools/go.sh test ./tools/internal/bootstrapauthority -run '^$' -fuzz '^FuzzBootstrapSignify$' -fuzztime=15s -parallel=2 -timeout=45s
```

Signature/manifest fuzz: 729,752 executions, 15.211 seconds, PASS.
