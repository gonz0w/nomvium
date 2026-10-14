# Read-only bootstrap input and installed-file audit

Research within [#177](https://github.com/gonz0w/nomvium/issues/177), following
PR178 and the [reviewed integration contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md).
This remains part of the consolidated implementation batch. It authenticates public
input bytes and compares a selected installed-file inventory; it cannot authorize
a compiler or native bootstrap admission. Kernel/source-patch agreement, process
profiles, caller/permit authority and connected runtime qualification remain open.

## Authority and interpretation

The embedded [fixed input pins](../../tools/internal/bootstrapauthority/inputs.json)
cover 76 public assets: signed release/source/syspatch manifests; base79.tgz,
comp79.tgz, bsd.mp, src.tar.gz and sys.tar.gz; source patches001–034; and the matching
34 binary syspatches. No runtime-selected mirror, key, inventory or digest replaces
them. The two public keys have independently reviewed pinned bytes. The native
read-only diagnostic reads them through fixed installed /etc/signify paths, checks
regular/single-link/root-owned/non-group-or-world-writable shape and retained
file/route identities, then checks their pinned hashes.

[Standard-library verification](../../tools/internal/bootstrapauthority/signify.go)
uses Go crypto/ed25519 with the release signify format: Ed algorithm, eight-byte
key identity, public key/signature and exact embedded body. Unsigned comments
cannot choose a key or path. The reviewed release usr.bin/signify/signify.c is
21,899 bytes, SHA256
`5c4297e804888d468a6bf28311081afc8ec71238e3590df4a4aa28dc21becfc9`,
inside the already pinned src.tar.gz. No crypto primitive or external dependency
is added. Actual installed signify agreement is separate from this Go verifier.

The [bundle](../../tools/internal/bootstrapauthority/bundle.go) holds an exclusive
0700 namespace and exactly 76 single-link 0600 assets, checks their complete fixed
lengths/hashes, verifies all three manifests and 34 embedded source signatures,
and matches each selected archive to the exact signed manifest name/hash. Held
files and namespace identities are checked again; byte revalidation is available
separately. These methods authenticate assets and do not create signal/wait/Exec
or native-profile authority. Partial failure facts remain failed.

The verifier uses exactly two joined readers, hashes archive bytes while deriving
inert indexes in the same pass, and exposes no index until complete asset/signature
checks pass. Cancellation joins both readers before closing held inputs. Ordered
base/patch merging reuses those sealed indexes. Installed hard-link aliases share
one canonical content read and receive final inode/route checks; duplicate aliases
do not cause repeated hashing of the same 114 MiB compiler. No trust check or
deadline is removed.

The [inventory](../../tools/internal/bootstrapauthority/inventory.go) interprets
base/comp and all 34 binary syspatches in reviewed order without extracting or
executing them. It authenticates the compressed stream during interpretation,
drains the complete gzip tail, and retains selected tool/library/header/key and
parent-directory modes, owners, bytes, provenance and alias targets. Complete
include/resource-header subtrees and hard-link edges are included. Unknown special
files, ambiguous names, duplicate members, unresolved/cyclic tool links or changed
input bytes fail. The installed comparison checks actual regular/symlink/directory
kinds, modes/owners, held bytes/routes and exact approved hard-link inode/counts.
It does not patch, copy, chmod or repair an installed object. Installed include
directories are enumerated in bounded 128-entry chunks before and after comparison;
unregistered entries fail without following foreign directory symlinks.

Signed release facts differ from private-artifact policy: compiler aliases share
an inode and are group bin (GID 7), while the compiler image exceeds 64 MiB. Its
signed installation shape is compared separately; private artifact rules retain
single-link and 64 MiB caps. The signed comp set also declares UID 21 for
usr/include/llvm/CodeGen/GenVT.inc and usr/include/llvm/Config. The read-only audit
preserves and compares those values. It does not independently approve writers,
account state or header mutability for a compiler; those remain required native
account/profile/source guards.

## Bounds and native fixture

Signed input bodies are at most16 MiB; manifests 64 KiB/128 entries. Assets are at
most 512 MiB each, archive expansion 2 GiB each, 200,000 members and 20,000 retained
objects. Reads check the original deadline in 128 KiB blocks; no configurable native
budget, dynamic ALL-process read, shell command or observer child is introduced.

The [diagnostic](../../tools/bootstrap-authority-review/main.go) has two fixed
modes: host --review verifies supplied cache paths against embedded pins, and native
--native-audit reads only the fixed disposable staging root and installed keys.
Its 120-second epoch begins before argument/input parsing and is never renewed.
Success/error JSON retains actual completed facts, counts and elapsed time. Every
result reports native_admission=false. The native mode compares selected installed
objects; a host result never sets installed_keys or installed_compared.

The [fixture runner](../../tools/bootstrap-authority-lab.py) requires a clean signed,
DCO-compliant candidate and fresh make verify, cross-builds the diagnostic and uses
the existing pinned restricted OpenBSD 7.9/amd64 QEMU image. It rotates/revokes the
public bootstrap SSH key only in that disposable guest, installs the existing
reviewed signed 34 syspatches and verifies reboot. These setup actions do not install
the reviewed one-shot bootstrap entry. The research fixture retains its controller
SSH access and therefore cannot establish that entry's restricted authority.

The independent [VM owner](../../tools/lab-supervisor.py) --bootstrap-bound profile
captures its host epoch before process creation, reserves 20 seconds for teardown
inside the unchanged 1800-second lifetime, and retains its actual direct child
unreaped. Expiry/controller EOF triggers group SIGKILL before its sole wait, followed
by bounded absence checks. Failed signals stay failed even if subsequent wait and
absence prove teardown. After reap this profile never sends another group signal.
It does not renew its deadline when the controller stalls or a guest starts.
Existing other lab profiles retain their historical behavior and receipts.

The controller requires the full 1080-second guest allowance plus bounded binary/
bundle transfer and host teardown before transfer, then preserves the guest/teardown
reserve afterward. This diagnostic uses one fresh 120-second read-only audit and
destroys the VM; it cannot carry that receipt or unused time into bootstrap admission.
A complete bootstrap must fit authentication, qualification and profile work into
its original preparation 120s. This standalone measurement does not prove that fit.

The runner retains original audit stdout/stderr, return status, candidate/tree,
source/tool/input identities, signed patch/reboot facts, unchanged-image/source
checks and independent teardown. A failed/skipped comparison remains failed; no
native result is inferred from host parser tests or an OpenBSD cross-build.
