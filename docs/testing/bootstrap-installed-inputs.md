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
