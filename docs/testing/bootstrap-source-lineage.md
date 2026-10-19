# Signed source reconstruction for the installed-input audit

Scoped disposable research for [#177](https://github.com/gonz0w/nomvium/issues/177),
Refs [#55](https://github.com/gonz0w/nomvium/issues/55) and
[#22](https://github.com/gonz0w/nomvium/issues/22). Requirements LIMIT-02,
LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01 and M1-09. Authority remains the
[adopted provenance amendment](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md),
[ADR0002](../adr/0002-native-bootstrap-input-provenance.md) and
[complete integration contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md).
PR182 merged at `753e0b1ec76c844a29f63e087de5bb4d699eb746`; its known-key canonical
signature, author DCO and reviewed tree were independently verified.

## Outcome and boundary

The earlier [installed-input audit](bootstrap-installed-inputs.md) authenticated
signed source archives and patch bodies but did not interpret their combined
contents. The new source profile reconstructs the complete non-X errata footprint
and the 18 source files selected by the earlier release-source review, in memory.
It then compares eight reconstructed source headers against the independently
authenticated binary-set header inventory. Native installed comparisons follow
in the same diagnostic window. It never modifies installed OpenBSD software,
extracts source archives, invokes patch(1) or runs a guest project C compiler.

This is selected source lineage, not complete source/build dependency closure,
running-kernel/source/ABI agreement, generated-runtime provenance, writer/account
approval, installed Go authority, retained native factory or compiler admission.
All native_admission and writer_approved fields remain false. Descriptors close
after observation. The complete #177 criteria and broader gates remain open.

## Interpretation and limits

The existing two joined readers retain complete compressed SHA256, gzip trailer,
archive framing, route and original deadline checks. The source profile additionally
interprets src.tar.gz and sys.tar.gz during those same reads; the legacy
VerifyBundle and strict CheckInstalled behavior is unchanged. No cached index or
earlier serialized report substitutes for current authentication.

All 34 signed source patch bodies are parsed. Exactly 001_xserver, 020_xserver
and 032_xserver are excluded from reconstruction because this base/comp profile
installs no X sets and has no authenticated xenocara source archive. Their X-server
and libXfont2 paths remain explicit exclusions, never a successful reconstruction.
The other 31 patches apply in frozen lexical/numeric order. The resulting selection
contains 490 files and 5,171 hunks, including the affected kernel, libc, LibreSSL,
Unbound and NSD sources. It does not imply adoption of any project resolver patch.

The inert unified-diff interpreter requires canonical Index paths, identical old/new
header routes, bounded ordered nonoverlapping line ranges, exact old and new line
coordinates and every context/removal byte. It performs no search, offset, fuzz,
reverse, already-applied fallback, rename, creation/deletion or no-newline extension.
Unexpected syntax, ambiguous duplicate paths, unsupported patches or mismatch stop
the profile. Signed human instructions are data and are never executed.

Source bounds: compressed assets retain their fixed pins and 512 MiB ceiling;
expanded archive 2 GiB, 200,000 members, selected route 512 bytes, selected count
1,024, individual file 4 MiB, selected bytes 128 MiB per archive and reconstructed
aggregate 128 MiB. Each patch retains the existing 16 MiB signed-input ceiling,
200,000 lines, 1,024 file deltas and 10,000 hunks. Reads stay at most 128 KiB and
all readers join before failure returns. No parser output supplies a filesystem
target, shell argument, executable or observer PID.

A versioned ordered SHA256 transcript binds both signed source-archive digests,
all 31 signed patch digests and each selected route's source family, original hash,
final length/hash and ordered patch chain. The report exports only the aggregate
digest/counts, three exclusions and final hashes for the 18 reviewed files.
It exports no account contents or host inventory. Eight source headers (sha2.h
and sys/{event,proc,siginfo,sysctl,types,ucred,wait}.h) must match the authenticated
binary-set contents. Complete installed include/resource-header and alias checks
remain independently required by the installed audit.

The fixed host --review-sources profile permits read-only review without a VM.
The existing --prepare-audit-media profile includes the fresh source reconstruction
in its expected observation data. The no-argument native construction audit must
independently reproduce the exact typed counts, exclusions, reviewed hashes and
transcript before its direct installed comparison can pass. Missing, additional,
promoted or different data rejects the host diagnostic; equality supplies data
corroboration only. Its actual VM/owner and construction provenance remain separate.

## Test Design and evidence

The same implementation batch tests:

- Exact insertion/deletion and multiple hunks; changed context/old/new coordinates,
  offsets, already-applied input, truncation, overlap, overflow, malformed framing,
  duplicate routes, traversal, unsupported rows and expiration all reject.
- Source archive duplicate/traversal/family routes, selected links/special files,
  unsafe selected modes, missing files, compressed corruption/trailer and deadline
  failure reject before a usable lineage is returned.
- Signed synthetic full-bundle reconstruction, deterministic repeated results,
  ordered dependent patches, missing footprint, report-map independence, held asset
  drift and source/binary header mismatch. Fixture signatures use ephemeral keys;
  they establish synthetic behavior, not installed native authentication.
- Host report validation rejects changed counts, Boolean/float integer aliases,
  missing/additional fields, foreign reviewed paths, exclusions, digest differences
  and promoted native authority in either expected or guest data.
- Bounded source-patch fuzz, relevant race tests, complete repository checks and
  OpenBSD cross-build. Those gates establish their respective host/build behavior.

The initial host working attempt rejected patch-family classification: signed
020_xserver includes libXfont2 as well as xserver. The correction recognizes both
fixed xenocara families without excluding any non-X patch. The original failure
is retained in ignored source-host-working1.json/.stderr. Subsequent fresh host
working reconstruction passed 490 files, 31 patches, 5,171 hunks and 19,229,322
final selected bytes; all eight signed source/binary headers agreed. Transcript:
`52d93608b771cb80b14b2344090fef28fb8ced5f2c4f47fcb81e91aefeb3e92d`.

An independent host scratch-tree comparison used /usr/bin/patch
2.0-12u11-Apple, all 31 authenticated official diffs and fuzz level zero. Every
hunk applied without offset or fuzz, and all 490 final file results reproduced
the exact ordered transcript above. Only ignored scratch source files changed;
no installed base software or runtime was patched. This is a host reference
comparison, not native OpenBSD authentication or a tracking/runtime dependency.
Raw output remains in ignored source-reference-patch.log, with the comparison
summary in source-reference-result.json.

Candidate-specific native evidence below remains failed. Host results do not
substitute for unfinished native reconstruction/comparison. Earlier failed native
receipts, including the three 120-second machine-default audit failures and stock
firmware/startup limitations, remain preserved in their original documents.

Use the existing `make lab-bootstrap-installed-inputs` runner for the next fresh
candidate. Keep preparation 120 s, four compiler invocations/188 s, guest 1080 s,
host VM 1800 s and complete construction cutoff 1700 s unchanged. A standalone
source/installed audit does not establish remaining qualification fit. A deadline
failure stays failed and cannot resume, borrow time or authorize compilation.

## Preparation cost diagnostics and bounded allocation

The original expanded native audit below expired before completing source
verification. This same review batch reduces allocation in owned source/header
scanners without changing compressed bytes, signatures, archive checks, source
selection, patch interpretation, the two joined readers or any deadline.

Each serial installed scanner/comparison owns one lazily allocated 128-KiB
hash scratch. Hash state starts afresh for every file; the scratch is never
shared across workers, pooled globally or used to cache bytes/digests. Selected
source files allocate their already bounded signed tar length once and require a
complete read. Patched source output reserves its checked final length while
retaining all context, coordinate and intermediate/final bound checks.

The expanded source profile exports at most 79 sorted diagnostic work rows:
asset name, elapsed monotonic duration, bytes read, compressed-reader call count
where applicable and failure text. Partial and cancelled reads keep their rows;
failed work cannot publish complete signature/source authority. Legacy profiles
omit these rows. Durations overlap between the existing two readers and must not
be summed as wall time. Read counts measure underlying compressed-reader calls,
including EOF/error attempts; they are not guest device operations. These inert
facts neither restart a window nor grant admission. Reports remain below the
existing 64-KiB native output ceiling.

Whole-parser resource regressions verify all 1,024 distinct 32-KiB installed
members below a 16-MiB allocation ceiling and all 192 distinct 64-KiB selected
source members below 24 MiB. The same tests against prior parser source through
an ignored Go build overlay fail at 43,249,376 and 26,870,240 allocated bytes,
respectively. An initial overlay build failed because the older reader lacked the
new diagnostic field; the retry adds only that unused field to the ignored old
source. Neither failed run is represented as a successful candidate test. The
current parser checks pass, including byte/hash independence, sorted/complete
work accounting, caller report mutation, failure retention and bounded JSON.

A read-only Go test overlay profiled the same real 79-asset bundle on Darwin/arm64
Apple M5 Max with GOMAXPROCS=4, one iteration and the unchanged 120-second guard.
Baseline signed head bf3932c9ca54e107b03e8a6f748d9a81500616bc allocated
597,130,944 bytes/5,055,139 allocations in 7,562,493,750 ns. The changed working
parser allocated 465,328,904 bytes/5,042,742 allocations in 6,658,655,333 ns.
Both required all 490 files and the same exact source transcript. About 22% fewer
allocated bytes is a host observation; one profiled timing pair is neither a
performance comparison nor native qualification. CPU samples are dominated by
Go gzip/flate and buffered input; allocation samples also identify source-buffer
growth and repeated hash/output buffers. No base or standard-library patch, extra
reader, dependency or cached-authority shortcut is introduced. Ignored cost-before/
cost-after CPU, memory and test artifacts retain the measurements. Fresh native
candidate evidence must separately determine whether the fixed window fits.

The initial sandboxed make verify failed on prohibited localhost UDP bindings
and ps child-state observation; its raw output remains cost-working-verify.log.
The unrestricted working candidate passed make verify: 349 Python tests, complete
Go fmt/vet/tests, configured OpenBSD cross-builds, ShellCheck, Gitleaks and repository
checks. Relevant race checks passed. Two-worker/15-second source-patch fuzz passed
690,064 executions; source-archive fuzz passed 362,604. These host checks supply no
native result. Exact frozen candidate and subsequent native receipts are separate.

## Original IDE-media failures and separate SCSI-media profile

Signed candidate `5b0a3fa393dbfabd91ffaa4d1b2142cd2e90cd8f`, tree
`fc6c4297155adaf210d161575af41a94f07f1952`, failed twice before the project
source/installed auditor could run. These are failed stock-installation results,
not successful source diagnostics or qualified hardware support:

- Run `d1d4dc51-c315-417c-9252-933149611101`: official installer verified its
  manifest/kernel files, then panicked during base79.tgz verification at about 9%.
  Raw console retains `wdc_atapi_start: not ready, st = 50`, fatal protection fault,
  trap type 4/code 0 and pc `ffffffff810071a1`. No installation artifact was sealed.
- Independent fresh run `aeff27b0-4b97-4b3f-9ea2-d0d72805925e`, same signed
  candidate/profile: the same warning and panic occurred around 84% of base79.tgz
  verification. Its different disk/VM did not resume the first failure.

Both used the explicit max CPU, two CPUs/2048 MiB and IDE read-only CD. Each
controller retained `EOFError: owned VM channel ended`; owner returned 0, QEMU
returned -9 with sole reap/group absence verified, no expiry/signal error.
Media/source/candidate/QEMU/firmware checks all passed. Owner durations were
67.062738917 s and 124.128217167 s respectively. Neither reached patching, reboot
observations, source reconstruction or installed comparisons. The cause remains
unresolved; the preceding ATAPI warning does not establish causality.

The next fixed functional profile presents the fixed read-only CD layout through
virtio-scsi-pci/scsi-cd on both independently owned VMs. Both pinned installer
RAMDISK_CD and GENERIC configurations include vioscsi and SCSI CD support. CPU,
core/memory/read/asset/time limits, public asset bytes/allowlist, private disk, owner and
no-NIC/no-share policies are unchanged. Normal legacy construction/boot entry
points retain their IDE defaults. The source/installed audit entry selects the
new explicit profile and records media_bus=virtio-scsi. Every media/auditor image
is bound to its fresh candidate and independently hashed. Typed selectors and
both complete command vectors are regression-tested; no supplied device, path,
command or writable media selector is introduced.

This is a separate profile experiment, not repair of either failed VM, a proven
root-cause diagnosis, retrospective IDE qualification, adoption of accelerated
hardware under #53 or a stability/performance claim. No base patch, ASLR change,
new driver or guest kernel rebuild is applied. An eventual source-audit success
would still leave both IDE failures and complete native acceptance open.

Signed sys.tar.gz source references (host review only):

- sys/arch/amd64/conf/GENERIC: `1eb0f47fa7eae400ff130c60813ee612a5696a312830a1403b59ffc7526d7147`.

- sys/arch/amd64/conf/RAMDISK_CD: `7b9c3b64e95725518a92992b9ecd57f21f8adb710dc0e4e20c768096bde4a1aa`.

Original raw record SHA256 values:

| Run | Record | SHA256 |
| --- | --- | --- |
| d1d4dc51-c315-417c-9252-933149611101 | report.json | `5b64c49043c99fd26c1e2d4a58c499d34bab9572018d062907b0092df951991f` |
| d1d4dc51-c315-417c-9252-933149611101 | console.log | `b2817ca4105f4ef4c6888701f9bd160e046a4d200dbec65c50b9bc9ec12e7f0d` |
| d1d4dc51-c315-417c-9252-933149611101 | qemu.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| d1d4dc51-c315-417c-9252-933149611101 | teardown.json | `f5f4cad067c86af4e0ab99f15d1d652fe686990aadeb973ed95de3314a687a38` |
| d1d4dc51-c315-417c-9252-933149611101 | verify.log | `6c560d2dbc82d6dc417368b7d0cf51dd2ed6070f5cf110c1b29b890068285506` |
| d1d4dc51-c315-417c-9252-933149611101 | media.json | `1b8180032119503de2862f873bb586cfcbb383a6b8de89f9ab4ab0b040f0cdef` |
| aeff27b0-4b97-4b3f-9ea2-d0d72805925e | report.json | `3b9667dcc33054827848931ca166f028214863428291e42ab4d82c64bb7a90bf` |
| aeff27b0-4b97-4b3f-9ea2-d0d72805925e | console.log | `4c7961ec369be41441936740ab0b208e21aefd96c915f581ac455fdf62d4fe3d` |
| aeff27b0-4b97-4b3f-9ea2-d0d72805925e | qemu.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| aeff27b0-4b97-4b3f-9ea2-d0d72805925e | teardown.json | `f3c56526069f0402a70446fe9595e54f969324f0e8a6973095e90883f4459ec1` |
| aeff27b0-4b97-4b3f-9ea2-d0d72805925e | verify.log | `33f7b8a0bcf16a2f39831a42b3efe53d140cfdaf358b0041188cfb4da0026450` |
| aeff27b0-4b97-4b3f-9ea2-d0d72805925e | media.json | `8c9a91768d47fdd9bc6c3eb8187a2c799c486cc2440dd8a3b30959a982b65fd4` |

## Fresh SCSI-profile native receipt: deadline failure

Candidate `49dec8fcb5c30c979bb367f188cfc79ddc73aa6a`, tree
`873c7380f1167d122fe83ce39ec7ea073efe4d3b`, base
`753e0b1ec76c844a29f63e087de5bb4d699eb746`, run
`c80fb263-b262-42a9-8782-913612dd287c`. Exact profile: OpenBSD 7.9/amd64,
QEMU 11.1.1 TCG/max, two CPUs/2048 MiB, fixed virtio-SCSI read-only CDs on both
fresh VMs. This is a new functional profile; both IDE failures remain unresolved.

The first stock installation, unique-kernel relink, status 0 and OS halt passed.
Its independent owner returned 0; QEMU -9/sole reap/group absence were verified,
with no expiry/signal error, in 804.045768334 s. All source/candidate/media/QEMU/
firmware checks passed. The 8-GiB input disk was sealed mode 0400, SHA256
`afb699a9ae018ab95da4ce8518fe739ac1c6e31dd77ee5d77d26c87519ec7889`.
No kernel/process/clock/permit authority transfers from that VM to its clone.

The second VM authenticated all 34 official patch payloads; exact 31 applicable
patches installed and pending lists were empty before/after the real reboot.
Stock kernel relinking completed. The fixed 85-file audit media independently
reproduced the host source transcript/eight header matches. Its SHA256 is
`81df8fb596e875cf383a4ac01693bce4da6be1e2888a6ffbedf1335bfda6cf1d`;
the source-bound auditor is
`491b33c4c8603cf841e1b79fbd8bea287b7de016c1a0f3c63e90aa20e5aaba7f`.
Actual vioscsi0/scsi CD attachment appeared in the guest console. Boot time changed
from 1792073278 to 1792073742, observed GENERIC.MP#16. Selected, /bsd.booted and
pre-KARL /bsd hashes agreed:
`ccfcf8d8e5027d38045d1d2000fc8c8d4c0e42f3e782fea94c5b01008bfbdf38`.
These are boot/file observations, not independently qualified running-kernel/ABI facts.

The native audit **FAILED**, status 1: `sys.tar.gz: context deadline exceeded`.
Verify time was 119947430999 ns; total 120020786999 ns. It completed only 42
asset digests/371,018,638 bytes before cancellation; base79.tgz, sys.tar.gz and the
later digest-report rows were incomplete. The signed patch bodies/manifests had
been checked, but complete bundle signature_verified remained false. Installed
inventory/count/compare were zero, no source_lineage result was published, and
native reconstruction, the eight source-header comparisons and direct installed
comparison did not run. No project C compiler ran. No generated-file observation,
writer approval, native factory or compiler admission is supplied.

The outer controller retained `ValueError: native construction audit failed;
original output retained`. This failed second guest did not reach its requested
OS halt or final disk seal. Its owner returned 0; QEMU -9/sole reap/group absence
were verified, no expiry/signal error, duration 668.739641500 s. Candidate, source,
media, QEMU, firmware and original sealed disk remained unchanged. Aggregate
through independent teardown/drift checks was 1610.807595625 s, within the original
1700-second construction cutoff and 1800-second ceiling. Verified cleanup does
not make the failed audit pass. Both VMs are destroyed; the failed disk is not
resumed. Stock firmware lookup also failed in the network-isolated guest.

The native failure is an active preparation-time blocker for #177. Resolve that
cost on an appropriate qualified fixture before connecting the native factory or
compiler. Do not replace native authentication with an old JSON/index, borrow a
window, reduce checked input coverage or raise the adopted limits to claim success.
A changed qualification premise requires its reviewed Test Design; no alternative
budget or hardware acceptance is adopted here. The earlier 95-second audit did
not reconstruct sources and cannot satisfy this expanded profile.

Clean candidate make verify passed 349 Python tests, Go fmt/vet/tests, configured
OpenBSD cross-builds, ShellCheck, Gitleaks and repository checks. Relevant race
passed; two-worker/15-second patch fuzz passed 635,423 executions, and source-archive
fuzz passed 568,249. Those Go checks ran at
`5b0a3fa393dbfabd91ffaa4d1b2142cd2e90cd8f`; Go package/embedded/module/toolchain
inputs are identical in the later SCSI-profile candidate. The latter changes
Python control/tests and evidence only. Publication receipt updates do not rebind
any native candidate. Signatures and author DCO are independently checked for
review. All five #177 complete-bootstrap criteria remain unchecked; broader
constructor/eight-arm, DNS/security/recovery/performance/stability/release and
personal-use gates remain open.

Native raw record SHA256 values:

| Record | SHA256 |
| --- | --- |
| report.json | `2ef4cdf75cdaef37dceb565fb0e88ab5980b6f4c8aea2d5629553f28e03d214f` |
| console.log | `aee4d90ce1bd8f061d53feb79640ce4c0267378b4b80ea658fc189a439a54a72` |
| teardown.json | `5dc53a7193ddd065dd99c8fa34101a4ae7f95a62a6ec6941351a53596bd96dd5` |
| verify.log | `1feb4451e9d9c8eb650f426c0315b8685da1e384b29bb97c045bc68f0c092148` |
| media.json | `bc47942e7c6a8fd06258dd136245852d72dd75ef0dbd3bc113b694e06bc8ada5` |
| boot-chain/report.json | `1b9456cd36c743d80805a8fe204d199117dff6f95b177d95d34649975a6e38ff` |
| boot-chain/console.log | `8ebb43a0302fcaa8b0beeb9b8244dd8e7f3937fc3cfe4fda9872e5153bdd17f3` |
| boot-chain/teardown.json | `d8d77113018d1f53379d44fcf8bb7a8201d1972b4a1ea4887a7b05befa5f9d68` |
| boot-chain/media.json | `bd7838140a9771bdfed284df09ed2fa68238eee99d2fee73993625c2e358907f` |
| boot-chain/audit.json | `2a1bf21fdeb5c85e36ad2476838bf9a4a254482322b0c34bda388628851bdc92` |
| boot-chain/source-bound-audit | `491b33c4c8603cf841e1b79fbd8bea287b7de016c1a0f3c63e90aa20e5aaba7f` |

## Frozen allocation candidate: native deadline remains failed

Signed candidate `2c483b48924dcbb71d16c174531a0e7bbfa0fb6b`, tree
`7dda76ba22a8e38322b22d5b8bd5f6f6034b88a3`, base
`753e0b1ec76c844a29f63e087de5bb4d699eb746`, run
`392e1cea-a7eb-42b5-8dbe-67ca06536905`. The fixed OpenBSD 7.9/amd64,
QEMU 11.1.1 TCG/max, two CPUs/2048 MiB and virtio-SCSI media profile is unchanged.
No asset/read/time limit or authentication/namespace check was relaxed.

Clean frozen-candidate make verify passed all 349 Python tests, Go fmt/vet/tests,
configured OpenBSD cross-builds, ShellCheck, Gitleaks and repository checks.
All four contributor SSH signatures and author DCO trailers passed separately.
The frozen host review authenticated all 79 assets/1,028,171,603 bytes, retained
490 files/31 non-X patches/5,171 hunks/19,229,322 final selected bytes and all eight
source/binary header matches. Its exact source transcript is unchanged. The 79
sorted work rows fit in the 15,729-byte complete JSON output, below 64 KiB.
Frozen host report SHA256:
`2c45a0e2dadb806ce68a57f81c02409570942f32047c8e5e4dbfbb5653f4c3e7`.
Relevant race and source patch/archive fuzz checks above use identical Go inputs.
An additional two-worker/15-second installed-archive fuzz passed 589,899 executions.

Stock installation, unique-kernel relink, status 0, OS halt and disk sealing passed.
Its owner took 468.473015167 s; the sealed 8-GiB disk is mode 0400, SHA256
`58264bd2ad75a536aea1f376b2d07020c2b88e160e7416850d3db8a907423126`.
The second fresh VM authenticated all 34 official binary payloads, installed the
exact 31 applicable patches, observed empty pending lists, completed stock relink
and reboot/file observations. The fixed 85-file media SHA256 is
`d28606a7a5fdbe9fc2390ff3b82cebb32bfd610267350b94768445f940388345`;
its source-bound auditor is
`e05d04222599fc0d9235a88a0dba388abda94b1da1b6f008c668fe74b7a770b6`.
Boot times changed from 1792076717 to 1792077075, observing GENERIC.MP#16.
Selected, booted and pre-KARL file hashes agreed:
`46c00d4b8715097dc8b155005fb644f93f5adb0f70e893910d13499496729ed7`.
These remain file observations, not qualified running-kernel/source/ABI authority.

The expanded native audit **FAILED**, status 1, with
`syspatch79-030_uidrange.tgz: installed object length` followed by
`context deadline exceeded`. Verification took 119993145999 ns; total elapsed
120049474999 ns. It completed 73 asset digests/944,343,207 bytes and retained 78
attempted work rows. Complete signature_verified and native_admission remain
false; no source_lineage result was published, installed inventory/count/compare
remain zero and no project C compiler ran. In particular, completed source-archive
reading is not the complete reconstructed source/header result.

The new diagnostic rows expose overlapping reader work, not independent device
measurements or a controlled comparison with earlier runs:

| Asset | Elapsed ns | Compressed bytes read | Reader calls | Result |
| --- | ---: | ---: | ---: | --- |
| base79.tgz | 107792151999 | 535342217 | 4085 | complete pinned bytes |
| src.tar.gz | 82851733999 | 204451355 | 1560 | complete pinned bytes |
| comp79.tgz | 23912968000 | 91020082 | 695 | complete pinned bytes |
| sys.tar.gz | 11327276000 | 38797312 | 296 | deadline failure |
| syspatch79-030_uidrange.tgz | 1465872000 | 5767168 | 44 | deadline failure |

The sys source archive stopped at 38,797,312 of 68,411,189 compressed bytes;
uidrange stopped at 5,767,168 of 9,649,703. Three subsequent patch jobs retained
zero-byte deadline rows, and the final wsdisplay job was not attempted. Both
readers joined before return. The outer controller preserved its original
ValueError. The failed second guest did not reach OS halt or a final disk seal.
Its independent owner took 550.311286667 s. Both owners returned 0; QEMU -9/sole
reap/group absence passed, with no expiry or signal error. All candidate/source/
media/QEMU/firmware/original-disk drift checks passed. Aggregate elapsed time was
1130.230428042 s, below the original 1700-second cutoff and 1800-second ceiling.
Both VMs are destroyed, the failed disk is not resumed and no native authority
transfers. Stock network-isolated firmware lookup also failed as before.

A subsequent ignored host-only overlay probed buffering expanded gzip output.
Initial paired runs overlapped and are not timing evidence. A sequential isolated
one-iteration pair produced 6,660,583,917 ns/464,940,408 bytes for the frozen parser
and 6,697,925,584 ns/470,419,264 bytes for the probe, each requiring the unchanged
source transcript. This supplies no useful measured improvement and no native
result; the probe was not adopted, committed or run in a VM. No base/Go standard-library patch, new parser dependency or runtime service
is introduced.

The current native preparation-time blocker remains unresolved. Preserve every
older failure; neither host allocation savings nor the larger partial completed
asset count supplies a performance claim or native acceptance. Resolve full
current authentication cost within the original window before factory/compiler
wiring. Complete input/dependency/kernel/source/ABI/Go/account/writer/entry closure,
VM-bound factory/profile/clock/permit authority and real four-compile/quarantine/
replay/probe qualification remain required. All five #177 criteria stay open;
#55/#22/#53, DNS/security/recovery/performance/stability/release and personal-use
acceptance remain separate. This review batch closes no issue.

Raw candidate-specific record SHA256 values:

| Record | SHA256 |
| --- | --- |
| report.json | `434a166b7578cfb89739b0637480c18a09843fa99c1daad3e8d5ba92bbc9f4ec` |
| console.log | `105d8b5cf606dd3c3496503e0486ba166bbd0dab80d8cc4d20942412d0afc5fe` |
| qemu.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| teardown.json | `8943ba4b2e8c51408564cd1305370ae84e86098661146e62a47036076aa9f7f8` |
| verify.log | `f6037bddf3f098457444257b5d896344e920b957c9e703ba60ea962a38c22781` |
| media.json | `0a19298e3a13a64958bb3de89f8d4e70f01160df94a650ed509d850289436c6f` |
| boot-chain/report.json | `ced6680b9956dcc89732de08c2f66814844d1bd9a75699ec709a704a01446a1d` |
| boot-chain/console.log | `e7f3bd66f645792559b4d052eaae9a21f0f9a2958d81f0416e503fb2410bf3f5` |
| boot-chain/qemu.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| boot-chain/teardown.json | `e04eba34894651be87b2a81ba07292bf90374f0602141c270d21d6927ba88009` |
| boot-chain/media.json | `d124c0eb5c480a949f7dd2a44559c30e9fe948db6343ebf62e365de36a4ab37f` |
| boot-chain/audit.json | `25490293a7dbd0a8764597f4551e743168c8200b93a57c82485cd9b5598fa0e9` |
| boot-chain/source-bound-audit | `e05d04222599fc0d9235a88a0dba388abda94b1da1b6f008c668fe74b7a770b6` |

## Reproducible compiler-guided cost experiment

PR183 merged at b623fbfa05d509ab798dfbcb3a296034426529ea. Known-key canonical
signature, author DCO and the unchanged reviewed tree were independently checked.
Its failed 120-second source audit and all earlier failures remain authoritative.
This follow-up stays within #177's adopted disposable research and original bounds.

The profile description and original measurements below remain historical
Go 1.27.1 evidence, with their exact artifacts retained at
`13d290e9fa7d06265fc40e4eae6b5a9bd7ab33af`. The current explicit development
profile was freshly captured for Go 1.27.2 under the unchanged full host fixture;
[SC-E01's compatibility record](single-c-envelope.md) and current `pgo.json`
separate that refresh from every original native/performance receipt.

The retained host benchmark makes complete fixed-corpus cost measurements
repeatable. A frozen Go 1.27.1 PGO profile is available as an explicit build/test
experiment at tools/bootstrap-authority-review/audit.pgo. It is not automatically
selected: there is no default.pgo. Default host/native auditor compilation is
unchanged. The experimental candidate below used automatic PGO, but its native
audit was not reached; automatic selection was therefore removed pending evidence.
No native result, performance gain or optimization adoption is claimed.

The profile is compile-time data, not an executable, runtime library, authenticated
input index, permit or native receipt. Go gzip/tar and every project parser,
digest, signature, namespace, metadata, alias, guard, read/worker/time bound and
native caller are unchanged. Compiler output for both Darwin and OpenBSD confirms
conditional inlining of bufio.Reader.ReadByte inside flate.huffSym/moreBits; an
unmatched concrete receiver retains the original call. No base/Go source is patched.

Provenance is in tools/bootstrap-authority-review/pgo.json. The original CPU profile
came from signed bf3932c9ca54e107b03e8a6f748d9a81500616bc, pinned Go 1.27.1,
Darwin/arm64 Apple M5 Max, GOMAXPROCS=4, one complete public 79-asset verification
through an ignored Go test overlay and the original 120-second guard. It required
490 files and the unchanged source transcript. This host profile is a compiler
hint, not an OpenBSD workload/ABI/performance qualification. It contains no query
history, operator data or generated fixture credential.

A bounded one-off transformation replaced 81 absolute source/executable path
strings in the pprof string table. Go's preprocessed compiler graph is byte-identical
before/after. audit.pgo.txt is its readable 6,440-byte review representation; the
CPU profile is 13,043 bytes. Repository checks bind profile/graph hashes, the public
catalog and pinned Go version, and reject accidental automatic selection or
promotion of the development-only annotation. make verify regenerates the compiler
graph and compares it byte-for-byte with the review copy. Go/catalog changes need
explicit profile refresh and affected requalification. No profile data authorizes
catalog, runtime or compiler admission.

The Go build -pgo flag requires CPU pprof input. An initial attempt to supply the
internal preprocessed text failed before execution; text remains review data only.
An initial sanitization assertion rejected a remaining temporary executable path
before writing a profile. Corrected path stripping preserved the compiler graph.
A separate byte-cursor prototype showed no useful host gains and was not adopted.
Original failed/rejected probes remain ignored, separately from successful checks.

Host samples varied widely: unprofiled 7,668,200,209 / 7,451,988,542 ns, original
profile 7,114,804,542 / 6,801,876,375 ns, sanitized profile 7,925,331,958 /
7,914,536,667 ns. The retained benchmark later passed both modes: off
13,951,550,667 ns / 465,030,880 allocated bytes, PGO 10,510,303,125 ns /
464,722,296 bytes. The serialized graph is identical. These limited samples are
not a controlled performance comparison or a prediction of native fit.

### Test Design and refresh

Ordinary tests need no downloaded assets. Prepare the existing pinned public lab
assets before running the explicit host benchmark; missing input fails. OpenBSD
benchmark execution is skipped as outside its host-profiling scope, never counted
as a successful native observation. Every benchmark iteration independently
verifies all 79 assets, source reconstruction/eight header matches and the exact
source transcript; it closes owned files and retains the 120-second guard.

```sh
sh tools/go.sh test -pgo=off ./tools/internal/bootstrapauthority -run '^$' \
  -bench '^BenchmarkReviewSourceCost$' -benchtime=1x -benchmem \
  -cpuprofile .tools/audit-refresh.cpu
sh tools/go.sh tool preprofile -i .tools/audit-refresh.cpu \
  -o .tools/audit-refresh-graph.txt
sh tools/go.sh test -pgo=tools/bootstrap-authority-review/audit.pgo \
  ./tools/internal/bootstrapauthority ./tools/bootstrap-authority-review
```

Refresh deliberately: strip absolute source/executable path strings, reproduce an
identical compiler graph, retain original/raw hashes and update profile/graph/
catalog/Go provenance together. Do not edit sampled weights to obtain a favorable
result. A future default-optimization proposal needs its own exact native evidence;
current tests reject silent default.pgo selection. Keep full native and broader
release acceptance separate from this host compiler hint.

Working checks passed 350 Python tests and the Go suite with PGO off and with the
frozen profile. Drift/authority mutations reject; graph reproduction passed.
Profile-guided race checks passed. Two-worker/15-second patch/source/installed fuzz
passed 539,672 / 547,135 / 556,237 executions using identical non-test Go/profile
bytes before the added nonexecuted host benchmark. Both retained benchmark modes
passed. OpenBSD build information on the experimental candidate records
-pgo=default.pgo, CGO_ENABLED=0 and amd64. Those are cross-build facts only.

### Exact native experiment: construction timeout before audit

Signed experimental candidate da6797c7dbb56bb98d15739f76f9fe07fc6f8c9b, tree
f5bdf762f2f2d46f64f22fcd27f2c19ba9e0e726, base
b623fbfa05d509ab798dfbcb3a296034426529ea, run
5c3879f4-7cf1-41f0-92ae-aab65cc65424. Fixed OpenBSD 7.9/amd64, QEMU 11.1.1
TCG/max, two CPUs/2048 MiB, virtio-SCSI read-only media and every original bound
were unchanged. This candidate included automatic PGO; subsequent removal of that
default and final host tooling checks do not rebind this failed receipt.

Clean frozen-candidate make verify passed 350 Python tests, full Go fmt/vet/tests
with PGO off and on, exact graph reproduction, configured OpenBSD cross-builds,
ShellCheck, Gitleaks and repository checks. Signature and author DCO passed
independently. Stock installation/relink/status 0/OS halt/seal passed in
953.200925542 s. Sealed 8-GiB disk mode 0400, SHA256
4b16d2f2352e3427116ba9970375558609acd450142896f193a84c949bd5b1d3.

The second fresh VM authenticated all 34 official binary payloads, installed the
exact 31 applicable patches, completed stock relink, checked installed/pending
lists and returned patch-stage status 0. Preboot observations were recorded;
the controller sent reboot. It then failed with
TimeoutError: fixed construction console stage bound. No reboot observations,
source-audit status, native audit JSON, native source/header reconstruction or
installed comparisons were obtained. This is a construction/boot-stage failure,
not a successful or failed measurement of the new auditor's 120-second work.
No guest project C compiler ran, no runtime/writer/factory/native admission exists.

The 85-file media SHA256 is
b6a8fa2978c55258aae596262e91456c3427c94a6f0a2e003fe3b142ffab12a2;
its source-bound PGO auditor SHA256 is
27bc4d3eb3e5c714c213066d18676bfcf76424ef6b78878f189a5d08f1cd8932.
The host media preparation reproduced the complete source transcript/eight header
matches; that supplies no native result. All source/candidate/media/QEMU/firmware/
original-disk drift checks passed. Both owners returned 0; QEMU -9/sole reap/group
absence passed with no expiry or signal error. Second owner duration
594.271696625 s. Total through teardown and final drift checks was
1706.513922958 s: the 1700-second controller cutoff was exhausted; cleanup finished
under the independent 1800-second ceiling. aggregate_bound=true in the raw report
means only the latter ceiling; it does not turn this timeout into a pass.
The failed second guest did not halt or seal its disk. Both VMs are destroyed and both owned PIDs are absent;
no failed VM/disk is resumed. No source verification window or construction limit
was extended to obtain a result. Setup time is not evidence of a PGO gain or cause.

All five #177 criteria remain open. Resolve full construction and current source/
input authentication cost within original bounds on an appropriate fixture before
factory/compiler wiring; do not use old JSON/index authority or borrowed windows.
No accelerated target is identified or accepted under the proposed #53 profile.
Its hardware/load/performance gate, complete kernel/Go/account/writer/entry/clock/
qualification, DNS/security/recovery/stability/release and personal-use acceptance
remain open. Host compiler hints and functional TCG receipts cannot close them.

Raw experimental-candidate record SHA256 values:

| Record | SHA256 |
| --- | --- |
| report.json | `fb64f26a6dd664c88c40833b359a3bc206a22576b28151e87d7bd078e549dd67` |
| console.log | `72bbd0ba6a09a7d3c19cdd88a8178f2dcba0a1eb4f29fbc9df1be48650d39ec3` |
| qemu.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| teardown.json | `4b993b64e81d44a06de0f25b2392c5b801156aa9fa566f4bbfa532ef202cb852` |
| verify.log | `d7fdb49732653a843c641f6779728c04bed113c946683b7a74fbe6a70226bb2b` |
| media.json | `88761ebae7a8d5ae83a4d2f7edc4434a1ba8ec2a3f4e09925e446e6f2a343edf` |
| boot-chain/report.json | `99794d616ad5b05bd60664cb07bac46cfaba7e8df470513553b684523e2c1b7a` |
| boot-chain/console.log | `b465ac377560a43ae666553c3a771fade70d3a4695fa4436b4bb9b3c1caffa5a` |
| boot-chain/qemu.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| boot-chain/teardown.json | `3105bdc232354913f77de242e16c8a0880549337f05497ec01eb14747afd965d` |
| boot-chain/media.json | `3a81b37d5853d703e7fe3a12a589110ef45774d7ee462af89be70e705c1753f8` |
| boot-chain/source-bound-audit | `27bc4d3eb3e5c714c213066d18676bfcf76424ef6b78878f189a5d08f1cd8932` |

## Construction stage accounting and terminal deadline failures

PR184 merged at `dcc6d073a3f9ae4bc5f6f6e987213ffa01fe2124`, tree
`cf1ab5f01cf0bc70a18e607bf918ccf8a637e1c1`. Known-key canonical signature,
author DCO and equality to the reviewed tree were independently verified. Its
native experiment still failed before audit; the older source-audit timeouts,
installation panics and all original raw hashes above remain unchanged.

This follow-up addresses LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03 and M1-09 within
[#177](https://github.com/gonz0w/nomvium/issues/177)'s adopted disposable research.
The [generated-input Test Design](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md)
and [integration Test Design](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
remain authoritative. It improves failure accounting before another expensive
native campaign; it supplies no optimization, new native run or acceptance.

The fixed image-chain controller creates a private ignored
`.tools/bootstrap-construction-traces/<fresh-id>/stages.jsonl` before preparation.
The header identifies the observed Git commit/tree and explicitly denies native
admission; the existing clean-candidate/signature/DCO checks still run separately.
Every host stage flushes a begin and returned/failed event, with monotonic elapsed
time and remaining original controller time at entry. Preparation failure can now
leave a diagnostic even before a construction/boot-chain report or VM exists.
Returned means the operation returned, not that its receipt passed. The separate
controller-return event retains its actual return code. An interrupted trace may
end with an unmatched begin; it is incomplete, never a successful receipt.

Stages separate candidate verification, official-media authentication, stock
installation/relink, input-disk sealing/cloning, auditor cross-build, patch-media
authentication, input hashes, boot/patch/reboot/audit waits, final drift checks and
final disk sealing. Owner cleanup is attempted before writing its timing event;
a diagnostic write cannot prevent that attempt. The independent teardown receipt
and its actual process/group/reap observations remain required.

Eight fixed fully framed guest progress markers distinguish verified patch inputs,
completed patch application, audit-input copy begin/end, preboot completion,
reboot observation and auditor call begin/end. The host records the first complete
occurrence in actual stream order, across receive fragmentation. It never exports
arbitrary guest text in this journal. Guest markers are shell call-point/console
observations, not proof of Go context entry, elapsed guest CPU time, authentication,
reboot identity, completion or compiler permission. Existing result/status/frame
and cryptographic/installed/source checks retain those responsibilities. There
are at most 64 host stages, 16 first-occurrence progress events across both serial
connections, two owner-cleanup events, one header and one controller-return event:
at most 148 fixed-size JSON rows. The console/read/buffer caps stay unchanged.

A console wait distinguishes its local stage limit from the original controller
deadline, including when the latter clamps the former. Equality to either bound
fails; the original deadline takes precedence. Late or already buffered prompts
cannot pass a deadline check. Progress markers do not restart a wait or create a
new window. The original 1700-second complete-construction cutoff, independent
1800-second VM ownership/aggregate ceiling, 120-second preparation/audit context,
188-second four-compile and 1080-second guest bounds remain unchanged. There is
no additional reader, reduced input check, cached authority or changed default PGO.

Previously the aggregate flag expressed only the 1800-second ceiling, and a
terminal disk-hash deadline could raise out of finalization before report writing.
Finalization now retains deadline/hash/I/O/interruption failure in the failed
report. A successful chain additionally requires a completed disk seal and a
finite, correctly typed complete elapsed time strictly below 1700 seconds,
including owner cleanup, drift checks and final disk hashing/sealing. Final disk
hashing checks the same original deadline between its existing 128-KiB reads; it
never finishes a full hash after expiry merely to reject it later. The separate
`construction_bound` and historical `aggregate_bound` fields show those distinct
limits. A disk hash or chmod result cannot override the complete deadline; a
partially sealed file or observed hash alone conveys no artifact acceptance.
Historical reports are preserved, not reinterpreted under the new predicate.

Observable host regression cases cover local/controller/clamped exact deadlines,
late and buffered prompts, EOF, retained failed preparation, bounded trace rows,
every fragment boundary, marker ordering/duplication/command echo, unchanged wait
epoch, invalid/missing/boolean/nonfinite elapsed values, missing seal, and deadline
or I/O failure before/during/after final hashing/sealing, with interruption between
fixed-size disk-hash reads. Synthetic clocks and
private temporary files test controller behavior only. They establish no OpenBSD
runtime, performance or native bootstrap result. Fresh native execution of the changed controller/guest marker bytes is recorded
separately below for its exact candidate. Complete #177/#55/#22, #53's
unidentified/unaccepted accelerated
AMD64 fixture, factory/compiler/profile/clock/replay/probe, DNS/security/recovery,
stability/release and explicit personal-use acceptance remain open.

The first working-tree make verify retained a failed environmental run: the
restricted sandbox denied existing UDP loopback test binds (operation not
permitted) and process-observation fixtures. Those failures do not establish a
regression or a passing suite. Final candidate verification must run with the
existing local socket/process fixture permissions and is recorded in the PR.


## Fresh stage-accounted native receipt: source audit still fails

One fresh campaign ran the exact signed/DCO candidate
`9b52127a662370297588b0e159e6e5f9e3b11608`, tree
`2308d0b122ac23e6cc09c2a509f08aa53dc62a9b`, on canonical main
`dcc6d073a3f9ae4bc5f6f6e987213ffa01fe2124`. Original clean candidate verification
passed 359 Python tests and the full configured repository, Go, explicit-profile,
OpenBSD cross-build, ShellCheck and Gitleaks checks. Trusted contributor signature
and matching author DCO were independently verified. Its standalone verify log
SHA256 is `1b481d120379e73f0bec6671320ee63ee2a6da079fc9a6752c2d7e4626ce7d0f`.
The controller also reran clean verification inside the original construction
clock; its separate log hash appears below. A later documentation descendant does
not rebind these native bytes or supply another native result.

Run `6f039733-64f9-4068-8796-ebfd9014a6df` used the unchanged fixed OpenBSD
7.9/amd64, QEMU 11.1.1 TCG/max, two-CPU/2048-MiB, read-only virtio-SCSI media,
no-NIC/SSH/share construction profile and fresh independently owned VMs/disks.
All original preparation/audit/compiler/guest/controller/owner bounds stayed fixed.
Default auditor compilation had no automatic PGO. This is a functional diagnostic,
not an accepted hardware/profile/load/soak or controlled performance comparison.

Stock installation, kernel relink, status 0, halt and first disk sealing passed.
The first owner lifetime was 664.116384792 seconds, owner return 0. The sealed
8-GiB, mode-0400 disk SHA256 is
`bf0e63f5d4e654f23c5f52c4053adbaeff47edc2fe64e05fada45663c1d6a83e`.
Only a new clone was used by the second VM. There all 34 patch payloads were
authenticated, the exact 31 applicable patches installed, stock relinking completed,
installed-list/pending checks passed and patch-stage status was 0. New/current boot
observations and the selected-versus-booted kernel comparison passed before the
read-only source auditor was called. No project C compiler was invoked.

The 76-row host trace is
`.tools/bootstrap-construction-traces/e8f44b7d-7c4c-494f-8a7b-42efd921b768/stages.jsonl`.
It contains all eight distinct progress markers, matched stage starts/returns and
a terminal controller return 1; no unmatched begin remains. Its SHA256 is
`6e0624bfe8dd024118be1de975f6d3d3414d8756c35106378dee5d2bd03b5907`. Selected durations below are host monotonic observations. Parent
and child stages overlap: do not add the complete installation stage to its
nested verification/media/install stages. Guest call-point intervals include
transport/scheduling overhead and are not isolated CPU or device benchmarks.

| Observed interval | Seconds |
| --- | ---: |
| Candidate verification within construction | 83.285880 |
| Installer media authentication | 11.706695 |
| Stock installer/relink wait | 624.479354 |
| Complete first installation operation, including preflight/seal | 767.043407 |
| Held sealed-input clone | 14.077559 |
| Auditor cross-build | 0.519701 |
| Fresh patch-media authentication | 11.965963 |
| Patch inputs verified to patch application/postchecks complete | 314.156272 |
| Auditor-input copy begin to end | 209.095954 |
| Reboot command to observation begin | 133.184962 |
| Boot observation frame | 5.283151 |
| Auditor call begin to end markers | 120.412696 |
| Final input/candidate drift checks | 6.935320 |

The earlier approximate 212-second copy estimate included subsequent preboot work;
its exact marker interval is 209.095954 seconds. Reboot observation began with
321.898802 seconds remaining. At the native-audit wait, 183.430521 seconds remained
on the original complete-construction clock: the audit's own 120-second context
was independently limiting, rather than a shortened parent window.

The native audit **FAILED**, status 1: `src.tar.gz: context deadline exceeded`.
Verification took 119951554999 ns; total auditor elapsed was 120029550999 ns.
The two archive readers joined after failure; base79.tgz retained its separate
context-canceled partial row. The report contains 46 attempted work rows, only
41 complete assets/166567283 complete bytes, and `signature_verified=false`.
Partial bytes are not promoted into that completed count. Selected work rows:

| Asset | Elapsed ns | Bytes read | Compressed reads | Result |
| --- | ---: | ---: | ---: | --- |
| base79.tgz | 118641030999 | 341835776 of 535342217 | 2608 | context canceled, incomplete |
| comp79.tgz | 45406281999 | 91020082 | 695 | complete |
| src.tar.gz | 70811759000 | 138543104 of 204451355 | 1057 | context deadline exceeded, incomplete |
| sys.tar.gz | 523000 | 0 | 0 | deadline, no bytes |
| syspatch-manifest.sig | 71000 | 0 | 0 | deadline, no bytes |
| syspatch79-001_xserver.tgz | 377000 | 0 | 0 | deadline, no bytes |

The remaining binary payload jobs were not attempted by this audit. Catalog
source_patches/binary_patches fields are not evidence that those binary assets
completed authentication. No reconstructed source lineage, eight-header comparison,
installed inventory/comparison or generated-runtime/writer/entry/factory/compiler
admission was obtained. The second guest did not reach its halt path or final
artifact seal; `disk_sealed=false`, and the chain remains failed.

Both independent owners returned 0. Their receipts record QEMU -9, sole reap,
verified group absence, no expiry and no signal error. Current owned PID and
process-group absence was independently checked after exit for both VMs. The
second owner lifetime was 836.022324333 seconds. All source/candidate/media/QEMU/
firmware/original-disk drift checks passed. Complete aggregate time was
1644.202733416 seconds; construction_bound=true and aggregate_bound=true retain
the distinct 1700/1800 limits, but neither can override the failed audit. Both VMs
were destroyed; no failed VM/disk was resumed and no limit/window was extended.
Native execution exercised the new trace/progress markers and failed-report path;
terminal final-seal deadline/I/O behavior remains host-regression evidence because
the failed audit correctly prevented that seal from being attempted.

This separates setup cost from actual current-authentication failure in this run;
it establishes no causal explanation, optimization gain or qualification fit.
Faster copying alone would not remove the auditor's observed 120-second limit.
The older allocation/default runs and automatic-PGO setup failure remain separate,
uncontrolled historical failures. Next work must resolve complete current-source
verification within original limits on an appropriate fixture before native factory
or compiler wiring. Keep all five #177 criteria and broader gates open; no cache,
old JSON, extra reader, relaxed check, base/Go patch or borrowed epoch is adopted.

Raw source-bound record SHA256 values:

| Record | SHA256 |
| --- | --- |
| report.json | `c8e1caad0b246136d9a69207bb2299a82f7c9c8f16442cf90dd69c1b67b311c9` |
| console.log | `de5f5980023ee02cbfb83c528452292174a414152d739b6e06f29670ab0f16b7` |
| qemu.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| teardown.json | `097e80ef21b83e109d5eb0d8e5a4a67aa36ae097b0ed56e6f0af0980581edbdb` |
| verify.log | `cad70a0b1dc5838cb81a8415b2b3373dba9858f2d5f527794abc5ef09cd26a87` |
| media.json | `7d76ab9215d0476beb98dfbfb80256bc505e1145f56c17488bafec042919a6b2` |
| boot-chain/report.json | `04979304dd2dc17b8a5ddd6c87783dd92d0b7c9c760c71f93ee020764ecf0197` |
| boot-chain/console.log | `12ee1e9bb30ad6cbc935479ee097ba8e16f423e30531c19b9a6d16f89b4fb643` |
| boot-chain/qemu.log | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| boot-chain/teardown.json | `99846d865f91cce676a9d0a21115b308bb0a3ea7a113d456b39240088d616866` |
| boot-chain/media.json | `66a09ec545be6d5e5afb619698d9332117bcc3ae0404d424928f120601f5dc72` |
| boot-chain/audit.json | `531e22d175951815f803623be9e52597b7b99f61821f69243aa84319471f0760` |
| boot-chain/source-bound-audit | `0ccc59e1699afb9d77aad230e6543a3ce2d65222b8f09ee6fd5cd85197ca61bd` |
