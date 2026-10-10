# OpenBSD Unbound source and build lineage

Status: Research evidence and proposed native build capability. Reviewed 2026-10-10.
Related: [M1 scope](../milestones/M1/README.md),
[UDP callback review](unbound-udp-timeouts.md),
[standalone USER capability](../testing/native-lab.md#standalone-confined-user-trace-capability).
This review adds no native execution, resolver rebuild, instrumentation or passing gate.

## Fixed release and patch inputs

Use the release source archive plus the exact Unbound source patch associated with
the already tested binary syspatch. A moving Git mirror or latest stable checkout
cannot identify the source used for a retained experiment. OpenBSD documents stable
as a release plus errata and requires compatible binaries/source when building
([FAQ](https://www.openbsd.org/faq/faq5.html)).

[Erratum 023](https://www.openbsd.org/errata79.html) updates Unbound to 1.26.1.
Its [signed patch](https://ftp.openbsd.org/pub/OpenBSD/patches/7.9/common/023_unbound.patch.sig)
changes both `usr.sbin/unbound` and unwind's embedded `sbin/unwind/libunbound` copy.
Its published installation instructions rebuild/install both programs. The research
fixture will instead build private Unbound artifacts after applying the source patch;
it must not install them or rebuild/replace the guest's unwind service.

[Source pins](../../tools/openbsd-unbound-source.json) record these public inputs:

| Input | SHA-256 |
|---|---|
| [Release manifest](https://cdn.openbsd.org/pub/OpenBSD/7.9/SHA256.sig) | `8c23e45e4c09939151f119eddc3619a7fa2f09c8c745e00bfa4dfe46ddb09900` |
| [Base public key](https://cdn.openbsd.org/pub/OpenBSD/7.9/openbsd-79-base.pub) | `b7ee8e7981549a1f707a4ed05115a99959a5f9e34b9bed9f9a098be17dd7e4b1` |
| [Release source archive](https://cdn.openbsd.org/pub/OpenBSD/7.9/src.tar.gz) | `fb305c553059b48e8ee64539f392b783cb38a67865823f6f6a94f3b220a1268b` |
| [Source patch 023](https://ftp.openbsd.org/pub/OpenBSD/patches/7.9/common/023_unbound.patch.sig) | `a4d11745b2e018bef5a1a3edf66664e59ce6e7920eb9df0dacc9b615a79636e2` |

The 204,451,355-byte archive matched the manifest's source hash. A bounded host
Go-standard-library Ed25519 helper verified the embedded manifest/patch signatures
against the retrieved key, checking algorithm/key identifiers and exact signed bytes.
Both signatures rejected a one-byte payload mutation. This is host cryptographic
verification against a retrieved key, not native `signify` execution or verification
of that key against the guest's installed trust anchor. The future guest must match
`/etc/signify/openbsd-79-base.pub` and verify both signatures before source execution.
Source signatures use the base key; the existing binary mirror uses the distinct
syspatch key. Do not substitute one trust check for the other.

## Reconstruction and binary association

The host streamed the archive without executing source programs. Selected regular
files were written individually into a private ignored tree; unsafe paths, special
files and duplicate selected members were rejected. All 512 old/new patch headers
named the expected 256 existing regular files before patching. Host BSD `patch` dry
run and application with zero permitted fuzz both passed without offsets or rejects.
Exactly 163 Unbound files and 93 unwind-library files changed; no other selected
file changed. This is host reconstruction evidence, not an OpenBSD patch/build test.

The patched Unbound subtree contains 413 regular files/9,589,459 bytes. Its canonical
file-name/hash receipt has SHA-256
`5c578ca91b18994d2793b2acb5c310d01ff28cdd5b3a7b36c0b0500d7f7b0d47`.
The pins define that receipt precisely; it includes public release CVS metadata
but excludes modes/timestamps. A native source extractor must validate modes and
paths separately. Release `configure.ac` identifies 1.24.2; the reconstructed copy
identifies 1.26.1. Keep the original release tree separate from the patched copy.

All ten [previously reviewed timeout-path files](unbound-udp-timeouts.md#pinned-source-and-native-boundary)
are byte-identical to the reconstructed OpenBSD copies. A further pinned upstream
[`daemon/unbound.c`](https://github.com/NLnetLabs/unbound/blob/13b6717f1716810523ffb60f971a6c9c5e8ce127/daemon/unbound.c)
comparison is also identical, SHA-256
`25024f8fdd8d01dc2337542cb233621fca14fc429df99069f9be44abc71ef65e`.
This connects the source review to these vendor source files. It does not prove
their compiled conditional paths or establish whole-tree/binary equivalence.

The source patch is byte-identical to the patch embedded in the pinned
`syspatch79-023_unbound.tgz` (SHA-256
`5297d34d5aafc921820bf58bb27adfc0023aaa6c00de64710a11d5f0feda6d2d`).
That binary archive was authenticated by native `signify` in the earlier disposable
run. Its three relevant binary members match the unchanged run
`74d9d3ce-139b-40ee-85fb-cf8f50dcf181` receipts exactly:

| Binary member | SHA-256 |
|---|---|
| `usr/sbin/unbound` | `aa6b6f8b15dbbeda0cbe51c4b2d40d35bd194a49ea6d78c6ad510148c8f7cd68` |
| `usr/sbin/unbound-checkconf` | `b6841d2b0423df0368d3d7edcd4da1f21ab7e1fa7faa62a0e80d8605da9a45b2` |
| `usr/sbin/unbound-control` | `5bc435153b1e6f02d5d3a1e524d659072ab6eb0f0378d59155608094ac6d4e79` |

Association of signed source/binary artifacts is stronger than a version string;
it still does not recover the original build environment or prove reproducibility.

## Build and confinement controls

The release `Makefile.bsd-wrapper` is unchanged by patch 023, SHA-256
`1e700b70c35b99122ec2e0898612fa68e4f6132f1c534ac8b2a54458ab2ebff9`.
Its options match the stock native configure line: base SSL/libevent/expat paths,
no Python module, `/var/unbound` chroot/default paths, `_unbound`, shared Unbound
library disabled, explicit port randomisation disabled and pthreads disabled.
The wrapper explicitly retains the no-pthreads option for unwind compatibility.
Record effective CC/CFLAGS/COPTS/LDFLAGS from the native make environment rather
than guessing them from the version banner. Preserve generated `config.h`,
`config.log`, `config.status` and Makefile; use the shipped patched `configure`
(SHA-256 `5f7635d4f03ac9b1bae63881b119bb146b93149aa12b04580f7a2f3e3ceb2216`).
Do not regenerate it using a different Autoconf toolchain.

`--disable-shared` does not make the resolver fully static. Host Go `debug/elf`
inspection of all three stock binary members lists `libssl.so.60.2`,
`libevent.so.4.1`, `libcrypto.so.57.2` and `libc.so.103.0`. These are binary imports,
not observed runtime library resolutions. The earlier native banner reports
libevent 1.4.15-stable/kqueue and LibreSSL 4.3.0; its built modules are
`dns64 respip validator iterator`, while the fixture enables `validator iterator`.
No reviewed 001-034 binary-patch payload contains libevent. Nevertheless, collect
native resolved library paths/digests for stock/rebuilt programs, including static
inputs and headers where used; matching ABI/version names alone is insufficient.

The source search finds pledge calls in `smallapp/unbound-checkconf.c` and pledge/
unveil calls in `smallapp/unbound-anchor.c`; it finds none in the resolver daemon
source. `daemon/unbound.c` contains conditional chroot, login-context and UID/GID
reduction paths. The standalone fixture's `stdio` pledge is not evidence of the
daemon's promises. Before/after native ownership receipts must record real/effective/
saved IDs, supplementary groups, chroot/process flags and actual pledge promises.
OpenBSD [ps](https://man.openbsd.org/OpenBSD-7.9/ps.1) exposes these observations.
Missing/unexpected confinement is a failed capability or explicit unresolved result,
not permission to alter source, weaken controls or claim a policy from helper names.

## Next native build capability

First authenticate/reconstruct the pinned sources in the restricted disposable guest,
then build an uninstrumented private control with base compiler/make and the reviewed
BSD wrapper. All source/object/artifact/log paths stay within owned guest directories.
No `make install`, base executable replacement, service registration, account-class
change or libevent rebuild is part of this slice. Native source and generated-file
hashes, exact command/environment, compiler/linker/make and library/header identities
must accompany the result; retained failed logs must precede host rejection.

Compare stock and rebuilt binaries on fresh fixture states with the same configuration,
login class, limits, corpus and independent DNSSEC/protocol/failure expectations.
Record built features separately from active module configuration. Build identity and
functional comparison are separate gates: successful compilation or matching banners
cannot qualify resolver behavior. Byte-identical rebuilt executables are not assumed;
any difference must remain visible without calling the rebuild equivalent to stock.

Only after this control passes should instrumentation be added. The existing later
stock/rebuilt/probes-disabled/probes-enabled comparison remains required. It must
retain observed confinement and distinguish compiler/build changes from probe/tracing
effects. No callback identities or wire schema are defined by this source-input review.
Historical EOF/SERVFAIL cause, tracing overhead, representative load/soak, M2 backend
selection and personal-use acceptance remain pending.

## Retained review evidence

The ignored `.tools/unbound-build-lineage.json` has SHA-256
`c1fae751d628a2a314e9e1b63479cab5ed0f588aca05297d44088a97fa7c913d`.
It binds retrieval lengths/hashes, verification helper source/binary, two tamper
checks, release/patched inventories, patch logs, upstream comparisons, stock ELF
imports and unchanged earlier native/source receipts. The raw inputs and reconstructed
trees remain in `.tools/unbound-openbsd-lineage/`; no source program, configure or
OpenBSD executable was run on the host. No new native result or acceptance follows.

The subsequent [native source-preparation gate](../testing/native-lab.md#native-unbound-source-preparation-capability)
passed installed-key authentication, native signature/tamper checks and exact private
source/mode reconstruction. Its original receipts remain separate from this host
review. Native compiler/build identity and stock/rebuilt behavior remain pending.

The later [private native compilation gate](../testing/native-lab.md#private-unbound-compilation-capability)
passed authenticated private compilation with the unchanged wrapper, shipped
configure and base clang/LLD 19.1.7. Generated configuration/tool/input identities,
five executable hashes, matching built features/resolved resolver-tool libraries
and owned teardown are retained separately from this source review. Both earlier
failed/interrupted attempts remain unchanged. This establishes the private control's
compilation identity within the disposable fixture; rebuilt serving, active modules,
daemon confinement, byte reproducibility and stock/rebuilt behavior remain pending.


The subsequent [stock/rebuilt functional comparison](../testing/native-lab.md#private-stockrebuilt-serving-comparison)
collected the same 27 protocol/security cases on each fresh arm, with matched active
modules, reduced IDs/groups, configuration modes and source/binary/library identities.
Separate corrected host analysis verifies the unchanged complete native artifacts;
both original overall failures remain. The observed direct-launch fixture has no
chroot or daemon pledge; this is not a production confinement decision. Resolver
instrumentation, historical failure causes, byte reproducibility, load/soak and
personal-use acceptance remain pending.
