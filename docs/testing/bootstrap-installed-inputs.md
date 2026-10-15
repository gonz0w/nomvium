# Official installed-input construction audit

Scoped disposable research under [#177](https://github.com/gonz0w/nomvium/issues/177),
requirements LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01 and M1-09.
The [accepted provenance ADR](../adr/0002-native-bootstrap-input-provenance.md),
[adopted generated-input Test Design](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md)
and [complete integration contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
remain authoritative. PR181 merged at `e2823bca13485ac5ccc9a2a01f4c80e1159504cd`;
its known-key canonical signature, author DCO and unchanged reviewed tree were
independently verified. Its original [patch/reboot receipt](bootstrap-image-boot-chain.md)
remains bound to its own candidate and scope.

## Observable outcome and limits

Connect the existing installed-key/signed-bundle comparison to a freshly constructed,
patched and reboot-observed official disk. This remains a read-only diagnostic of
selected compiler/header/link/relink inputs. It does not grant compiler or runtime
admission, approve possible writers, authenticate generated output from observed
hashes, or establish the complete stock boot/tool/source/Go/account closure.

The original `Inventory.CheckInstalled` retains its strict byte/shape/alias checks
for every object, including generated outputs. Its prior libc/libcrypto failures
remain failed. The separate fixed `ObserveConstructionInputs` diagnostic checks the
same closed namespaces and direct-object identities, but records exactly three
known generated candidates independently: /usr/libexec/ld.so, libc.so.103.0 and
libcrypto.so.57.2. These require their signed regular-file inventory and four known
script/object-archive inputs. It still checks the signed owner/mode, single-link
regular type, 1–64 MiB size, held/route identity and read bounds; size/content are
observations, never approved replacements for signed bytes. Even byte equality
leaves generated candidates unqualified. Other paths cannot be excluded by callers.

All direct regular content, header/resource-header namespaces, library search names,
link/relink inputs, directory/symlink metadata and compiler hard-link graph remain
strict. Foreign inputs, extra library versions, changed bytes, copied aliases,
missing generation inputs, route/profile drift or expiration reject the diagnostic.
Its partial counts/observations remain partial on failure; direct_inputs_compared
is set only after the complete selected comparison returns. writer_approved and
native_admission remain false. Descriptors close after observation: no retained
native factory or subsequent-use authority is supplied.

The selected inventory includes signed UID 21 build-owned header/relink metadata.
Comparing that fact is not approval of the account or possible writers. Complete
source-patch/kernel/include/tool/Go/account/writer closure and running-kernel/ABI
agreement still precede native compiler admission under #177.

## One bounded fresh experiment

```sh
make lab-sources lab-patches lab-bootstrap-inputs
make lab-bootstrap-installed-inputs
```

The no-argument host runner reuses the construction/patch/reboot controller rather
than adding another VM transport or shell API. It starts from fresh construction,
not an old disk or JSON receipt. It inherits the original parent 1700-second cutoff,
1800-second complete-chain ceiling and both independent VM owners. Existing native
preparation 120 s, four C compiles 188 s, guest 1080 s and host VM 1800 s remain unchanged;
this is offline input-artifact research, not another native preparation window.

After fresh construction and teardown, the host cross-builds the exact current
read-only Go auditor to a new private candidate output. No guest project C compiler
runs. Fixed OpenBSD/amd64 ELF header, size ≤32 MiB, owner/access/single-link and
held/hash/route/readback checks reject an accidental foreign or changed audit image.
Those host checks are not full ELF/native factory or installed Go authentication.
The host build source, image digest, media and candidate are bound to this actual
construction operation; a supplied image/observed hash is not a native run permit.

The fixed flat CD now has 85 files: all 79 authenticated public assets, the original
patch manifest alias, expected applicability list and research script, plus the
project auditor, its checksum and the 79-name asset list. The internal maximum
inventory is 96; per-file 512 MiB, total 2 GiB, directory 16 sectors, name 64 and full
write/readback/padding checks stay intact. No supplied media parser, extraction,
new dependency, host mount/share, NIC, SSH or guest egress is introduced. Original
seven-file installer and 37-file patch modes remain available and tested.

The fixed patch-audit setup installs only the project auditor as mode 0500, checks
its media digest, and copies exactly 79 basename-validated public assets to a new
mode 0700 directory under /home, mode 0600 per file. It neither copies/chmods base
executables nor changes their ownership/aliases. The new source copy fits /home;
the default installation layout remains unapproved for complete future bootstrap
input storage. It retains stock syspatch's all 34 authentication/exact 31 applicability,
source-backed offline relink data-limit setup and bounded failure diagnostics.

After the actual reboot, stock rc's firsttime observation records the same seven
boot/generated-file values as before. It then executes only the fixed copied Go
auditor with --native-construction-audit, using installed public keys and the complete
79-asset directory. The auditor starts its immutable 120-second diagnostic window
before parsing, authenticates all assets/signatures and builds the selected installed
inventory, then checks direct inputs and records the three generated candidates.

The host retains bounded original JSON/stderr/status, rejects duplicate/nonfinite/
malformed/incomplete/promoted claims, compares the full signed digest inventory and
host-derived object/direct-file counts, and matches generated observations to that
same boot's earlier values. A nonzero/late/failed audit cannot be hidden by successful
patching or halt; no final accepted disk seal occurs. A required audit cannot silently
fall back to legacy observation-only success. Source/media/QEMU/firmware/original-disk
checks and both actual independent teardowns remain mandatory.

This still halts during rc.firsttime before background KARL. Stock firmware failures
and init's halt/abnormal-rc messages remain in the original transcript. Startup
completion, login readiness, firmware update, next KARL, native bootstrap, constructor/
eight-arm, DNS/security/recovery/performance/stability/release and explicit personal-use
acceptance are separate and remain unfinished.

## Test Design and evidence boundary

Portable behavioral tests use real private files for the strict and observational
paths. Changed generated bytes must still fail the original strict API, while the
separate report leaves them unqualified. Same-size tool/header/object-archive drift,
foreign headers/libraries, copied aliases, missing scripts, wrong modes/links,
symlinks, replaced routes and expiration must fail. Tests independently walk all 85
CD records/extents and all 79 asset payloads, bind the cross-build/checksum and reject
foreign/redirected/expired builds and output replacement. Legacy media checks remain.

Host observation tests reject false signed/direct/writer/admission claims, unknown or
changed generated facts, wrong counts, late time, duplicate fields and oversized JSON.
A guest success without its required audit stays failed. These portable cases do not
qualify native tamper/escape/ownership/profile/clock behavior or resolve prior failures.
Native evidence must separately identify the exact clean signed candidate, full raw
hashes, original failed/skipped observations and both VM teardowns. A documentation
descendant cannot rebind any original native result.

## Original native failure

Candidate `28d610653d9363a21ef524b4b60d486adce32b34`, tree
`469138229a2e1c84e88478ea1f58b4aa3901b254`, run `da66d4ac-f33f-4293-9269-677cec73a288`
on 2026-10-15 UTC: clean 345-test preflight, fresh installation, stock patch/relink,
full 85-file media and private 79-asset copy, reboot and boot-file observations passed.
The actual read-only audit failed at `base79.tgz: context deadline exceeded`:
verification 120,000,853,999ns, whole audit 120,055,864,999ns. The partial report had
76 assets/491,971,449 bytes; base79 and patches 033/034 were not completed. Installed
comparison did not run; installed_objects=0 and installed_compared=false. Status 1
prevented observation completion, controlled halt and final disk seal. Both owners
returned 0 with QEMU SIGKILL/sole reap/group absence, no expiry/signal error, unchanged
inputs/source/candidate and aggregate 1278.095401375s. The
failed disk is not resumed, and no complete bundle/comparison/admission is claimed.

Source review found that every tiny selected header allocated a 128-KiB hash buffer.
The corrected helper bounds small-object scratch to min(128KiB, cap+1), preserving
all byte/EOF/overrun/no-progress/clock checks. A whole-parser regression exercises
2,000 synthetic one-byte headers with an aggregate 64-MiB allocation ceiling; the
old implementation allocated 250 MiB in scratch alone. This removes observed
avoidable allocation, not a proven causal diagnosis or permission to relabel this
failed native run. A fresh full campaign is required; no deadline/cap is increased.

| Original failed artifact | SHA256 |
| --- | --- |
| `report.json` | `bdebee8d71497e94b148471d8c27e684a147ffb3e88b0657e6d48ad1a8893c1d` |
| `console.log` | `7b7581ebc800e5ccdeea2d6513f7ed26241d8d61708a49a6e6cc9d364b37ad1e` |
| `teardown.json` | `66745ae86351c67df39191bf630befd44628e2f0124fa56197814b4c785f5a20` |
| `verify.log` | `2b3b3eaff8b37bed96a1a3977bbaf752a86669a9da8426ac7ed73ec29bb97231` |
| `media.json` | `61acbcb8091b0b47e9b14ace0b7cd75e8e5152b3ac551b64ca2c60acc8c1b1b6` |
| `boot-chain/report.json` | `65fff9fc3a3c7b59c33cf31d577869792241cace32f364aee170d112d6ab08d5` |
| `boot-chain/console.log` | `b3a3f370339aec534d05471b00d1a39220057f63658f280bd49ce4636833c56e` |
| `boot-chain/teardown.json` | `e67ba7ae8c75008a85d75a5d95be855f39461d163d93dcd0ffd3d88d1bc27c7c` |
| `boot-chain/media.json` | `c1fc204129d66c235f48b66e03b747414f763eb50f140bb2dd26802e0cd07dfc` |
| `boot-chain/audit.json` | `1615b175b8b5d9c8d79306c4e88d72b71b66b47ea6277847f393ff82689e6f01` |

Candidate `71be3ddeb8e662d328ae69e86a2504dbaed18bfb`, tree
`e265e1b1ef7f53c3f6fd2556ece69e5a385692e8`, run `641bc8e8-c77e-4815-8651-0a9ff6e21fb3`
on 2026-10-15 UTC also failed at the unchanged 120-second audit window, again
`base79.tgz: context deadline exceeded`. Verification 119,961,349,999 ns;
whole audit 120,014,679,999 ns; partial 78 assets/492,829,386 bytes, with base79
not completed. Installed comparison never ran. Fresh construction/patch/relink/
private-copy/reboot observations passed, but audit status 1 prevented final
observation/halt/seal. Both owner returns 0, QEMU SIGKILL/sole reap/group absence,
no expiry/signal error and all source/input checks passed; aggregate
1153.966790459 s. The allocation correction was not sufficient;
this failed disk is not repaired, resumed or promoted.

Pinned Go source `compress/gzip/gunzip.go` uses bufio.NewReader for inputs without
ReadByte, and bufio's default is 4096 bytes. The next correction supplies a fixed
128-KiB compressed buffer, keeping the existing maximum checked-read chunk, both
joined readers and every complete compressed SHA/gzip-trailer/expanded/time check.
A whole-archive regression uses deterministic incompressible 4-MiB content and a
counted Reader without ReadByte. It rejects excessive small reads, verifies the
complete member digest, and bounds every underlying request to 128 KiB. This is a
source-backed reduction of avoidable reads, not native success or a relaxed window.

| Original second failed artifact | SHA256 |
| --- | --- |
| `report.json` | `2def1460bd6c107c235e90fbf67189651749c36e414eb6d9ebaeb2750e4708c3` |
| `console.log` | `cf74726f502812f04411b114c705496c1f93b6b26f7a35f89a03ef3865b7f845` |
| `teardown.json` | `8fa0449b928144c39b9df9076e43d296a0b35940f67e08a71a285c1cd498f421` |
| `verify.log` | `db5d89275756096ec68e1618dbd1eb26bcc7330284fef0c6de0472ea0a42f0bb` |
| `media.json` | `1dcfc6d6673d12aab3699ddeb596b2129ffd6bec7730eb1b80373485cf47d064` |
| `boot-chain/report.json` | `f5a4bb5cd7d59add61e5f98b8660770c3aba8040e84176314d704171fd1cdbde` |
| `boot-chain/console.log` | `efc84070bfeb47924ed31d8b932bc11de75f6fcb8b0e208c1528f7ff3342aca6` |
| `boot-chain/teardown.json` | `9107d3b605eb160e1ae568e724dc5ff247f23c16afff51e7089285fed180df32` |
| `boot-chain/media.json` | `d13d4c976dc6fad11d8cfc2ee742f9ff768d507fc910d5851e62c80e79d0d605` |
| `boot-chain/audit.json` | `3847bacac583c39e4b3a462e01d3c3496453f3e568f73df0fc7941f322181fc5` |

Candidate `78899b352d2b6fa3dc70370379fab1a0647ac4d5`, tree
`67c167d1421b2c9658c9770e80ddcc6cfc61fec3`, run `c8eb4c0f-18be-4207-b9d7-dc0793da5c12`
on 2026-10-15 UTC also failed native base79 authentication/indexing at 120 seconds:
verification 119,977,067,999 ns; whole audit 120,027,323,999 ns; partial
78 assets/492,829,386 bytes. Installed comparison never ran. Both independent
teardowns/source/input checks passed, no expiry/signal error, aggregate
914.036827709 s. No final accepted disk or native admission.
The measured read-buffer correction did not establish native completion; all three
original legacy-profile failures remain failed and their disks are not resumed.

| Original third failed artifact | SHA256 |
| --- | --- |
| `report.json` | `25efc71d8bd21d85cda9bcd82591914f4d26b9191155a64af5f7d3e05444ee2b` |
| `console.log` | `0568fd781f353d5dfc51cd36dc341ca36959e4620d21c97276a063a4a882c251` |
| `teardown.json` | `c59f2df4afc4c478855cbf33a8ea8b4ef485993695a69a408b300497bd5c5a79` |
| `verify.log` | `fe516cd1442ff5c57b0317d676e6b707f22fe0c549c4f7b575c9ac2017d938e7` |
| `media.json` | `b44e1a6a07be462b1baa1ac1f3f8ec2980f3748301e6425b482eca79e863db18` |
| `boot-chain/report.json` | `8d5a1318f44d9e0da166ed86553b93252e671d6744ee2aa650ff5376020780c9` |
| `boot-chain/console.log` | `9b786c057b7018dcbd510e5ad07c6e0e8c9c2fa11fb7909bcb3c715e91019f29` |
| `boot-chain/teardown.json` | `3280995b04f98c8729db4632691de7d66cc3d0464ea70e86a541da3a54a2664d` |
| `boot-chain/media.json` | `61029288278108909d19c93032c9afe5c716aaa7d5868be1250b8cf6c5f6563d` |
| `boot-chain/audit.json` | `e7791f1376834a37076b501b8a361b5d8872b468daa7ff06f029726b93a6910a` |

## Explicit functional CPU profile

The installed-input experiment now explicitly selects QEMU's `max` CPU model on
both newly owned VMs. Legacy standalone construction and observation-only modes
keep their prior machine-default selection. Two CPUs, 2048 MiB, TCG, all input and
read limits, the 120-second audit and original parent/owner deadlines are unchanged.
A fixed internal Boolean selects this one research profile; no supplied CPU name,
command or CLI selector is accepted. Tests check both vectors, memory/core/TCG
limits, legacy behavior and rejection of a supplied selector.

The pinned local Go SHA256 source dispatches AMD64 SHA-NI/AVX2 implementations
according to actual CPU features; CRC32 uses PCLMUL/SSE4.1 paths when available.
QEMU's own CPU inventory describes max as accelerator-supported features. Thus
instruction availability is a relevant fixed construction input; it is not a new
cryptographic implementation, bypass, cache, increased time/resource allowance or
project base patch. The exact QEMU binary/version, TCG, both command vectors,
source/candidate and original guest CPU/feature observations bind a new experiment.
Raw console retains those guest facts; no CPU/banner/hash grants runtime authority.

This is a separate functional emulation profile, not retrospective qualification
of the three legacy-profile failures or an instruction-path/causal/performance
comparison. It does not adopt the separate proposed #53 hardware-accelerated AMD64
qualification profile, add a hardware support claim, or authorize compiler/profile/
clock/kernel/entry, stability or personal use. A fresh complete campaign is required;
no old disk, VM authority, audit result or failed operation is replayed.
