# Official native-input installation construction

Scope: disposable M1 research, [#177](https://github.com/gonz0w/nomvium/issues/177).
Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01, M1-09.
The [accepted input-root ADR](../adr/0002-native-bootstrap-input-provenance.md)
and [adopted provenance Test Design](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md)
authorize this input-artifact experiment. The complete
[native bootstrap contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
and its original limits remain unchanged.

## Observable construction boundary

The host acquisition and Go verifier now authenticate 78 fixed assets, including
all previous 76 and two official installer prerequisites. The signed amd64 release
manifest, checked with the independently pinned base key, covers:

| Input | Bytes | SHA256 |
| --- | --- | --- |
| miniroot79.img | 5,832,704 | `7f0ba80ce491008cce01bbefe34f1ecf820b93eb32565c3c708f5c50ea619b75` |
| bsd | 32,976,428 | `5d576c453f78a48dbb20f9e7d26eeacabb2a4e0b814e5cb578c52489a6ab1030` |

The stock installer requires both bsd and bsd.mp for its two-CPU sane-install
check; it selects the MP kernel and performs its own stock random relink. Neither
input is taken from the previous third-party installed image. Historical
[76-asset audit receipts](bootstrap-input-authority.md) remain bound to their
original candidates and are not rewritten as 78-asset checks.

`--prepare-media` is a host-only read-only-bundle operation. After full signature,
asset and archive validation, it emits an exclusive private raw installer copy
and a deterministic flat ISO-9660/Rock Ridge image. The image contains exactly
base79.tgz, bsd, bsd.mp, comp79.tgz, the signed SHA256.sig and the fixed public
install.conf. The Rock Ridge name preserves SHA256.sig case. No links, device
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
