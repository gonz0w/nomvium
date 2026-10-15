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

The selected inventory includes signed UID21 build-owned header/relink metadata.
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
preparation120s, four C compiles188s, guest1080s and hostVM1800s remain unchanged;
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
inventory is 96; per-file512MiB, total2GiB, directory16sectors, name64 and full
write/readback/padding checks stay intact. No supplied media parser, extraction,
new dependency, host mount/share, NIC, SSH or guest egress is introduced. Original
seven-file installer and 37-file patch modes remain available and tested.

The fixed patch-audit setup installs only the project auditor as mode0500, checks
its media digest, and copies exactly79 basename-validated public assets to a new
mode0700 directory under /home, mode0600 per file. It neither copies/chmods base
executables nor changes their ownership/aliases. The new source copy fits /home;
the default installation layout remains unapproved for complete future bootstrap
input storage. It retains stock syspatch's all34 authentication/exact31 applicability,
source-backed offline relink data-limit setup and bounded failure diagnostics.

After the actual reboot, stock rc's firsttime observation records the same seven
boot/generated-file values as before. It then executes only the fixed copied Go
auditor with --native-construction-audit, using installed public keys and the complete
79-asset directory. The auditor starts its immutable120-second diagnostic window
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
symlinks, replaced routes and expiration must fail. Tests independently walk all85
CD records/extents and all79 asset payloads, bind the cross-build/checksum and reject
foreign/redirected/expired builds and output replacement. Legacy media checks remain.

Host observation tests reject false signed/direct/writer/admission claims, unknown or
changed generated facts, wrong counts, late time, duplicate fields and oversized JSON.
A guest success without its required audit stays failed. These portable cases do not
qualify native tamper/escape/ownership/profile/clock behavior or resolve prior failures.
Native evidence must separately identify the exact clean signed candidate, full raw
hashes, original failed/skipped observations and both VM teardowns. A documentation
descendant cannot rebind any original native result.
