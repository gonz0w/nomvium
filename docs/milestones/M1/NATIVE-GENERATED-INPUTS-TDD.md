# Generated native-input provenance amendment

Status: Adopted for scoped disposable research by maintainer merge of
[PR179](https://github.com/gonz0w/nomvium/pull/179), canonical commit
`5aab126efe7622bbbca062b1ba16dbef2100c432`, with the reviewed candidate tree.
Owner: Cam. Date: 2026-10-14. Refs [#177](https://github.com/gonz0w/nomvium/issues/177),
[#55](https://github.com/gonz0w/nomvium/issues/55) and
[#22](https://github.com/gonz0w/nomvium/issues/22).
Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01 and M1-09.
Decision: [accepted research provenance ADR](../../adr/0002-native-bootstrap-input-provenance.md).
This amends the input-provenance portion of the
[reviewed integration Test Design](NATIVE-BOOTSTRAP-INTEGRATION-TDD.md).
The [read-only implementation and original evidence](../../testing/bootstrap-input-authority.md)
belong to the same review batch. No generated-image admission is implemented here.

## Review decision and implementation boundary

Choose official signed installation media and sets as the provenance root for the
cold-bootstrap fixture, with a controlled image-construction record and a fresh
VM-bound boot/generation witness. Keep strict release-byte comparison for directly
installed objects. Generated loader/libc/libcrypto/kernel images require that
additional chain; an observed digest only identifies its final candidate.

The existing anyvm image remains a useful pinned experimental fixture. Its whole
image digest and successful guest diagnostics do not prove that generated binaries
were produced from the selected signed relink inputs. Do not silently promote that
fixture into the missing compiler/runtime authority. Do not change the existing
[general DNS fixture pin](../../../tools/openbsd-image.json) in this PR.

Maintainer merge approved scoped disposable implementation and
qualification of the chain below. It would not approve an existing generated image,
a source-only proof stub, a compiler invocation before its input guards, a product
backend or personal use. PR179 merged as a read-only research and
trust-design result; it does not satisfy or close the complete #177 outcome. This
is a newly evidenced authority decision, so it is a review boundary within that
issue, rather than another helper issue or a claim of completed native integration.

## Evidence requiring the amendment

The installed-key audit verifies all 76 pinned public assets and the selected
base/comp/syspatch inventory. The wider native run indexed 5,052 objects in the
original 120-second window, then rejected libc's combined bytes/route comparison.
A preceding run rejected libcrypto's shape. Preserve both failures; neither alone
establishes corruption, generation provenance or a successful installed comparison.

Authenticated release /etc/rc relinks ld.so, libc and libcrypto from object archives
in randomized order. It also links /bsd to /bsd.booted before background KARL.
Authenticated reorder_kernel consumes kernel.tgz and generates the next /bsd.
Their exact release hashes and signed object-archive origins are in the linked
receipt. Thus literal equality to a signed release output is insufficient for a
legitimately generated candidate, while a changed output is also insufficient
proof that approved generation occurred.

The base archive declares usr/share/relink/usr as UID 21, GID 0, mode 0770. Matching
that signed metadata is an inventory fact, not approval of its possible writers.
This exception cannot become a blanket writable-parent or build-account exemption.

## Required provenance chain

| Stage | Required authority and observations | Rejection boundary |
| --- | --- | --- |
| Official input acquisition | Verify the existing independently pinned release key, exact signed release/source/syspatch manifests and complete selected asset bytes. Add any installer/media pins explicitly, with upstream manifest membership and measured length. | No key learned from the third-party image, mutable mirror selection or arbitrary supplied catalog. |
| Installer root | Use the signed miniroot79.img as the proposed boot source; its reviewed release-manifest digest is `7f0ba80ce491008cce01bbefe34f1ecf820b93eb32565c3c708f5c50ea619b75`. Recheck downloaded bytes and length before adoption. Install only the reviewed sets/kernel and fixed disposable configuration. | No image construction from an unverified installed guest. A manifest row alone does not approve or authenticate an undownloaded artifact. |
| Controlled construction | Independently own the construction VM, its exact input media, QEMU image/tool identities, fixed configuration and complete terminal/teardown records. Serve installation assets through a sealed read-only media image containing only allowlisted public bytes. | No host directory passthrough, host mount, bridge, general guest egress, arbitrary installer command or unbounded media parser. Media construction/validation needs behavioral tests before use. |
| Patch and generation inputs | Verify the entire reviewed official patch set and exact source-patch footprint; authenticate stock boot/relink/patch scripts and every executable, configuration, startup object, archive and linker/loader input they use. Preserve version-selection and dependency rules. | Signed input archives alone do not establish their extraction, actual use or source/binary agreement. Unknown inputs/writers abort. |
| Construction artifact | Seal the resulting disk identity with its input/build/configuration lineage after verified shutdown. Record actual generated candidates separately from upstream release hashes. Treat this as an input artifact, not a profile/clock/process qualification. | An old VM's kernel, process, PID, permit, clock or qualification receipt cannot authorize a new VM. Do not reuse writable snapshots or retain general credentials. |
| Fresh qualification boot | Independently own a fresh VM/overlay and its immutable birth deadline. Bind exact bootloader/configuration, selected preboot kernel image, actual boot transition, stock boot/relink inputs, completion and resulting held runtime images to that instance. | A boot log, sysctl banner, /bsd.booted pathname or /var/db/kernel.SHA256 alone cannot supply the chain. A changed boot selection or incomplete relink aborts. |
| Current kernel agreement | Compare the selected boot candidate to the actual /bsd.booted inode/bytes and independently qualified running/source/ABI facts. Distinguish the current image from the next /bsd generated by background KARL. | The next boot image or a matching version string cannot substitute for the current kernel. Do not guess kernel structures or add an unqualified helper. |
| Entry and use | Revoke general access, establish the reviewed fixed once-only entry and VM-bound permit, authenticate accounts/writers and all held routes, then seal the exact candidate into the native factory. Recheck before every use and after bounded operations. | No operator-supplied PID/command, transferable JSON permission, observed hash as signature, successful placeholder callback or continuation after uncertain cleanup. |

Bind the management transport's endpoint and host key to that independently owned
VM before accepting guest observations. Loopback placement and a JSON/SSH banner
alone do not establish that association; an endpoint collision, unexpected key or
uncertain transport identity aborts. The existing experimental transport is not a
substitute for this new factory's authenticated VM binding.

The witness's authority comes from the independently owned VM and authenticated
construction/boot chain, not from its serialized output. Source, namespace,
credentials, installed objects, generation and actual runtime facts must agree.
Hold the files used by a later launch; a read-only audit that closes descriptors
does not supply that retained authority. Only fixed generated paths with a complete
chain can use candidate-specific hashes; all other installed checks remain strict.

The proposed media digest above is already present in the authenticated amd64
release manifest used by this audit. PR179's 76-asset verifier did not include
or download that media and supplied no image-construction capability. Subsequent
length/pin adoption and fixed media/setup implementation are reviewed with the
[official construction evidence](../../testing/bootstrap-input-construction.md),
without changing the unrelated general lab by implication. That input artifact
still supplies no complete native factory or generated-runtime admission.

## Bounds and accounting

Keep the existing 120-second preparation, four project compiler invocations/188s,
1080-second guest sequence, 1800-second independently owned VM lifetime and its
reserved cleanup. The standalone 67–117s read-only measurements establish neither
full input-chain completion nor remaining qualification fit. Do not reset an epoch,
borrow time, retry a failed VM or raise these limits to make a receipt pass.

An offline image-construction run is a separate input-artifact operation, bounded
by the same 1800-second host VM ownership ceiling and verified teardown. It cannot
carry elapsed time, live authority or old native qualification into a fresh run.
This is distinct from adding a second preparation window inside one admission.
Every qualifying VM must still independently establish current boot, input,
writer/account, entry, runtime and profile facts within its original bounds. If
that complete sequence cannot fit, retain the failure and return for corrected
review; this amendment does not authorize cached JSON as a replacement.

Use existing host development tools and Go's standard library. Significant new
dependencies require their own reviewed ADR; no runtime dependency, broker,
external database, paid automation, hosted workflow or synchronization service is
introduced. Do not patch base software, disable ASLR, copy/chmod base tools or
replace random generation with an unreviewed deterministic build.

## Observable Test Design

All future admission cases use independently bounded disposable VMs; no failed
case can resume into compiler admission. Retain each original raw result and
verified teardown. Portable parser/model checks remain separate from these gates.

| Case | Required observation before a project compiler can run |
| --- | --- |
| Missing/wrong official media, manifest, key, set or patch | No construction/admission; exact failed stage, no partial verified claim, bounded cleanup. |
| Changed read-only media or construction configuration | Reject the artifact and its lineage; no directory passthrough or ambient installer input. |
| Third-party image with a matching observed runtime hash | Still lacks the new provenance root and cannot satisfy the native factory. |
| Unregistered boot choice, script, dependency or writer | No compiler; original unexpected identity retained without repairing the base installation. |
| Changed relink archive or source/patch mismatch | Fail before using its output, even if output bytes equal an earlier candidate. |
| Same-length changed libc/loader output with stable routes | Report the content mismatch accurately; admit only with a valid fresh generation chain, otherwise fail. |
| Replaced inode, owner/mode/link drift or changed output after generation | Invalidate the held candidate and entry; do not normalize metadata or relabel drift as ASLR. |
| Running/next-kernel confusion or replayed VM witness | Reject the current-kernel binding and every dependent profile/artifact. |
| Build-account or group writer remains unqualified | Inventory may preserve signed UID 21 metadata; compiler/runtime authority remains absent. |
| Deadline, signal, wait, owner or cleanup failure | Preserve the failed/uncertain result, stop admission and destroy the VM. Guest success cannot override failed control. |
| Positive official-rooted chain | Verify all construction/boot/source/patch/input/account/held-file facts on the exact fresh candidate, then run the unchanged reviewed Go/C qualification and four-compile quarantine/replay/probe sequence with both cleanup layers. |

Acceptance of this design is distinct from acceptance of that final positive run.
The complete native bootstrap, constructor/eight-arm, DNS/security/recovery,
load/soak, release and explicit maintainer personal-use gates remain open.
