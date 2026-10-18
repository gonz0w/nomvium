# Read-only bootstrap input and installed-file audit

Research within [#177](https://github.com/gonz0w/nomvium/issues/177), following
PR178 and the [reviewed integration contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md).
This remains part of the consolidated implementation batch. It authenticates public
input bytes and compares a selected installed-file inventory; it cannot authorize
a compiler or native bootstrap admission. Kernel/source-patch agreement, process
profiles, caller/permit authority and connected runtime qualification remain open.

## Reproduction from versioned tooling

Prepare the existing pinned Go/Python, QEMU/zstd/OpenSSH and public-key caches as
specified in the [native lab guide](native-lab.md). Acquire the public bytes with:

```sh
make lab-sources lab-patches lab-bootstrap-inputs
.tools/venv/bin/python3 tools/bootstrap-authority-inputs.py verify
sh tools/go.sh run ./tools/bootstrap-authority-review --review .tools/bootstrap-authority-inputs/bundle .tools/openbsd-unbound-source/openbsd-79-base.pub .tools/openbsd-patches/openbsd-79-syspatch.pub
.tools/venv/bin/python3 tools/bootstrap-authority-lab.py
```

The [acquisition tool](../../tools/bootstrap-authority-inputs.py) uses only Python's
existing host standard library and the same fixed 79-asset pin file. It restricts HTTPS
origins and redirects to the reviewed OpenBSD hosts, uses 128 KiB chunks, a
1800-second cooperative acquisition deadline and 30-second socket timeout, and
publishes only complete matching files through exclusive hard-link publication.
The strict bundle namespace stays 0700, its 79 assets 0600/single-link. Root/file
identity and bounded namespace scans are rechecked; FIFO/symlink/alias/unknown
members fail. Bad existing entries are preserved and cause failure. Interrupted
downloads remain outside the bundle in the private downloads directory; reruns
skip valid published assets and never consume those leftovers or overwrite a
concurrent entry. No manual ignored download script is required.

These are host acquisition bounds, not another native preparation window. The
host verifier checks the signed inputs independently; native installed-key and
installed-file observations remain separate. The native fixture intentionally
returns nonzero on an unqualified generated library; that original failed result
must not be changed into a successful bootstrap receipt.

## Authority and interpretation

The embedded [fixed input pins](../../tools/internal/bootstrapauthority/inputs.json)
cover 79 public assets: signed release/source/syspatch manifests; base79.tgz,
comp79.tgz, bsd, bsd.mp, miniroot79.img, INSTALL.amd64, src.tar.gz and sys.tar.gz;
source patches 001–034; and the matching
34 binary syspatches. No runtime-selected mirror, key, inventory or digest replaces
them. The two public keys have independently reviewed pinned bytes. The native
read-only diagnostic reads them through fixed installed /etc/signify paths, checks
regular/single-link/root-owned/non-group-or-world-writable shape and retained
file/route identities, then checks their pinned hashes.

Both host cache-key review and fixed native-key reads now use the original audit
guard. The shared pair reader retains at most two Go-owned descriptors, rejects
nonregular/empty/over-1024-byte files, checks the fixed public-key hashes, and
compares original metadata before/after reads and again after reading the pair.
The native entry still requires OpenBSD/amd64/root and its fixed installed paths
and root-owned/single-link/non-group-or-world-writable profile. Host paths supply
public bytes only; they never satisfy installed-key or native admission. Open uses
nonblocking/no-follow flags. Either key's failure, descriptor-close failure or late
original guard returns neither key. Original read/route/deadline errors survive.
The CLI rejects an already-expired entry before key I/O or media-directory creation.

[Standard-library verification](../../tools/internal/bootstrapauthority/signify.go)
uses Go crypto/ed25519 with the release signify format: Ed algorithm, eight-byte
key identity, public key/signature and exact embedded body. Unsigned comments
cannot choose a key or path. The reviewed release usr.bin/signify/signify.c is
21,899 bytes, SHA256
`5c4297e804888d468a6bf28311081afc8ec71238e3590df4a4aa28dc21becfc9`,
inside the already pinned src.tar.gz. No crypto primitive or external dependency
is added. Actual installed signify agreement is separate from this Go verifier.

The [bundle](../../tools/internal/bootstrapauthority/bundle.go) holds an exclusive
0700 namespace and exactly 79 single-link 0600 assets, checks their complete fixed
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

Bundle route checks compare the held directory and its named route to the original
authentication metadata before and after the bounded asset pass, including owner,
group, mode, links, size, modification time and kernel change time. Restoring mode
or directory membership does not replace that original observation. The namespace
census remains limited to the fixed asset count plus one sentinel; asset routes are
checked in sorted order. Census, held-file and directory errors retain simultaneous
original deadline errors. Every failed asset receipt actually delivered by the two
joined readers remains in the returned error, alongside the existing sorted source
work diagnostics; cancellation may leave queued assets unattempted. Completion never
converts an observed failure into success or retries failed reads. These checks use
the same workers, input pins and original context. They do not provide an atomic
snapshot, protection beyond filesystem metadata resolution, a retained execution
capability or native installed authority. Historical 76-asset measurements below
remain bound to their original candidates.

Shared hash, archive and media-copy reads check the original guard immediately
after each actual bounded read, including short and failed reads. Media copies
also check after each write. A late read cannot publish its bytes to the copy
destination; an observed write failure or short write remains failed alongside a
simultaneous deadline error. Invalid counts, missing guards, no progress and
negative/over-limit copy bounds fail. Exact EOF remains ordinary EOF when no
failure accompanies it, so clean archive draining still completes. Observed archive
failures remain sticky even if `ReadFull` consumes a full chunk and suppresses its
simultaneous error; the required final drain recovers it without retrying the source.
There is no
unchecked `ReadFull` loop that can perform further short reads before another
guard. These cooperative checks cannot interrupt a blocked syscall; independent
owner/VM enforcement remains required. Chunk ceilings stay at 128 KiB and the
existing media bound stays 2 GiB; no phase or worker allowance increases.

Media completion checks the original held output metadata and its named route
after final readback, then rechecks authenticated bundle sources. Construction
audit inventory work finishes before media creation; its cross-build/header and
final route checks use the same guard. Descriptor closing and final audit cleanup
also consume that original context. Failed media returns no successful digest or
audit-media report, while any created private partial file remains available as
failed evidence. It is never retried, repaired or promoted. These are observations,
not an atomic output/source snapshot, output-directory lock or execution permit.

The [inventory](../../tools/internal/bootstrapauthority/inventory.go) interprets
base/comp and all 34 binary syspatches in reviewed order without extracting or
executing them. It authenticates the compressed stream during interpretation,
drains the complete gzip tail, and retains selected tool/library/header/key and
parent-directory modes, owners, bytes, provenance and alias targets. Complete
include/resource-header subtrees and hard-link edges are included. The follow-up
index also includes the signed /etc/rc and reorder_kernel scripts, ar/ranlib alias
closure, /usr/lib startup objects/static archives and ld.so/libc/libcrypto relink
object archives. Relevant linker-search and relink input names receive bounded
namespace enumeration; unknown matching archives, startup objects or shared-library
candidates fail. This is a wider selected input inventory, not a complete approved
compiler or generated-runtime authority. Selected special
files, ambiguous names, duplicate members, unresolved/cyclic tool links or changed
input bytes fail. The installed comparison checks actual regular/symlink/directory
kinds, modes/owners, held bytes/routes and exact approved hard-link inode/counts.
Installed routes open with O_NONBLOCK and O_NOFOLLOW, then compare held identity,
mode/owner/link count/length/mtime against the preceding route observation; a FIFO
or final-symlink replacement fails without waiting for a writer. Metadata rechecks
include UID/GID/link count. This is guarded read-only comparison, not an atomic
filesystem snapshot or a retained launch capability.
The complete comparison additionally retains the original metadata for every
selected regular file, hard-link route, directory, symlink and unqualified generated
candidate. After the final namespace census it rechecks those same routes in fixed
order, including exact symlink bytes. It never replaces expected observations with
later filesystem facts. Missing/changed routes, ownership/mode/link/inode drift or
late/cancelled reads fail the whole comparison; simultaneous drift and the original
deadline error are retained together. Generated observations remain diagnostic,
with direct-comparison success withheld on late failure and no writer/admission
permission supplied. This bounded final pass uses at most the existing 20,000
selected nodes and the same original 120-second context; no second content read,
worker, expanded-input or export/time allowance is added.

Shared metadata checks now include actual kernel change-time fields, detecting
in-place changes recorded by the filesystem even if modification time is restored.
Ordinary access time changes caused by reads are excluded. Metadata equality remains
limited by filesystem timestamp resolution and does not prove later byte stability. The code uses the actual pinned Go
`syscall.Stat_t` fields (`Ctimespec` on Darwin, `Ctim` on OpenBSD/Linux), without
invented target offsets or C metadata. Other host layouts fail closed pending an
explicit implementation; this is not a runtime-support promise. The shared
`tools/internal/filemeta` comparison also applies to held bundle assets,
installed-key reads and [runtime installed tools/compiler artifacts](native-bootstrap-runtime.md#runtime-input-and-compiler-artifact-handoff).
The runtime set additionally freezes member/graph snapshots before callbacks and
rechecks every original member after later file reads.

The final pass detects drift between observations; it is not an atomic snapshot,
a lock against privileged writers, or a retained launch capability. A mutation
after a route's last check remains outside that observation. Installed provenance,
independent current native guards and full entry/profile/clock/qualification are
still required before execution. Host filesystem regressions and a Go target
cross-build cannot satisfy those gates. The original failed native source audit
and unsealed disk remain limiting; no identical native campaign is repeated.

It does not patch, copy, chmod or repair an installed object. Installed include
directories are enumerated in bounded 128-entry chunks before and after comparison;
unregistered entries fail without following foreign directory symlinks.

Signed release facts differ from private-artifact policy: compiler aliases share
an inode and are group bin (GID 7), while the compiler image exceeds 64 MiB. Its
signed installation shape is compared separately; private artifact rules retain
single-link and 64 MiB caps. The signed comp set also declares UID 21 for
usr/include/llvm/CodeGen/GenVT.inc and usr/include/llvm/Config. The read-only audit
preserves and compares those values. The signed base set also declares the exact
usr/share/relink/usr directory as UID 21/GID 0/mode 0770; the inert index preserves
that specific fact and rejects wider writer/mode exceptions. It does not
independently approve writers,
account state or header mutability for a compiler; those remain required native
account/profile/source guards.

## Bounds and native fixture

Signed input bodies are at most 16 MiB; manifests 64 KiB/128 entries. Assets are at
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
Current bootstrap controllers additionally require the [original host-envelope
receipt check](native-bootstrap-runtime.md#original-host-vm-envelope-and-current-receipt-admission):
checked successive samples, original cleanup deadline, explicit reap/absence and
clock/wait errors, plus independently observed owner success. Missing current
fields or late publication fail. Historical native receipts keep their original
schema/admission; host regressions do not rerun or expand those results.
The [controller-held launch binding](native-bootstrap-runtime.md#controller-held-host-owner-lineage-and-receipt-reads)
now captures the owner/controller/VM PID and original epoch before guest work,
uses bounded private held record reads and compares final cleanup to that snapshot.
The audit's two existing transfer checks use the captured deadline; later path
contents cannot renew it. Communication/read failures remain failed and retained.
These are host consistency checks, not a native issuer or transferable capability.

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

## Native measurements retained on 2026-10-14

All runs below used source-bound candidates from the same follow-up branch based on
merged PR178, `da1f165c468ce8b02272e7bd8e0e5f9875cc0482`. They are read-only input
research, not the connected native bootstrap. Each native VM was fresh; neither a
failed VM nor unused time was reused. No base patch, ASLR change, copied compiler,
project compiler invocation or runtime admission occurred.

| Candidate and original run | Observed result | Limits and teardown |
| --- | --- | --- |
| `5bb97374b233e49946ed4620f8d17296452b1ba1`; `f1e3d94d-b056-4576-9f9d-8c0839cbd803` | Preflight failed before VM creation: two existing unbound-source directory-mode tests failed because the runner had set umask077 before make verify. 321 Python checks passed. | No native result. Corrected `0de946d` defers private staging umask until after repository verification. Original failures remain retained. |
| `0de946db9d99cab4d5df497b441d1f5ba112cdc0`; tree `e1f3f6e6f8c778524aa60301124e0d6264a95bec`; `66fcb82c-67c8-4cdc-b5c3-336dcd0564b3` | Clean make verify passed. Actual installed keys, all 76 assets/989,317,582 bytes, three signed manifests and 34 source signatures verified. Serial archive indexing failed with `base79.tgz: context deadline exceeded` at120,021,042,898 ns. Installed comparison did not run. | Existing120s bound retained; original failed audit retained. Independent VM SIGKILL, sole reap and absence passed in 519.992014458s. Image/source unchanged. Admission false. |
| `b3be84f5871f95a655995b30ef687fe0e5e35992`; tree `406791dc6a5cd7ca31e95b5a13153942c505ae72`; `b607c075-58fe-456b-9c63-707432d417ac` | Clean make verify passed. One-pass/two-reader authentication and indexing completed in 67,621,635,990 ns; cached ordered merge 25,256,841 ns. Same 76 assets/signatures; 4,943 indexed objects,14,364 members,1,397,534,720 expanded bytes. Installed comparison failed after 703,105,841 ns at `usr/lib/libcrypto.so.57.2: installed file/alias shape`; whole audit 68,387,270,170 ns. | Within 120s, still failed. Independent VM SIGKILL, sole reap and absence passed in 414.239272125s; no signal error or expiry. Image/source unchanged. Admission false. This candidate predates the wider link/relink-input inventory and post-birth receipt-failure cleanup fix. |
| `337afbd19fa85dad25773540dc982d9de40150c0`; tree `a38d95df16c7280fc67581da2c9f30376a69f75e`; `c3ba0444-73a6-4152-855e-ae9eac0750a9` | Clean make verify passed, including 322 Python tests. Wider signed startup/static/relink-input index: 5,052 objects; same 76 assets/989,317,582 bytes,14,364 members and 1,397,534,720 expanded bytes. Authentication/indexing 67,713,229,195 ns; merge 24,510,098 ns. Sorted installed comparison failed after 10,137,885,960 ns at `usr/lib/libc.so.103.0: installed bytes/route changed`; whole audit 77,909,831,836 ns. | Within 120s, still failed; the combined bytes/route rejection does not diagnose the specific differing fact. Independent VM SIGKILL/sole reap/absence passed in 411.402078709s, without expiry or signal error; image/source unchanged. Admission false. This candidate includes nonblocking/no-follow opens and setup-failure cleanup, and predates the later SIGCHLD/selector-close/result-gating hardening. |

The third receipt proves a substantially faster bounded authentication path. It
proves neither successful installed comparison nor remaining preparation/profile
fit inside 120s. Counts are completed index facts, not admitted native inputs.
The second run's zero completed-index counters do not assert an empty archive.

Original unsanitized run directories stay ignored. The following hashes identify
original evidence without publishing fixture credentials, accounts or host data:

| Original artifact | Second run SHA256 | Third run SHA256 |
| --- | --- | --- |
| report.json | `431b0d4c1fd068e3961affd69bcff80ad0b8ae5042430a127dceb6d6fcde8b7a` | `7b4bb86f8adc643752a5a43eec9e6eac0f09161544a365fa699568cddc6f1d3d` |
| audit.json | `a5d3a981b8aaa50b1a29f6ab14fab14a03c2d7b36ee0e509ac96edbe6d9b4dd0` | `60e8c220e724ef79006fe4b9c007357c899bf1e11dcbae6e6e421c3fc434f32c` |
| audit.stderr | `20a92138fc00b011b1ee4d51b5f6c04198e71b0b5405574982caf0a796550717` | `e40d6ea67f3b03784d2dfc9c3962e91aac2e8a613f983249e57e1d3a2702b428` |
| verify.log | `224ade7fe4d5ab89ed31a88184ae01f00465650c9436a41029333b06bf598960` | `2a37ab0a2a988929b277cc8bfe40ddc333c9f18f967c28bcfc522bbe930f8b38` |
| patch.log | `25a886097a8498241452b3ddd827bbc20b70af755cca0b9ee8b67c5fb2a187dd` | `25a886097a8498241452b3ddd827bbc20b70af755cca0b9ee8b67c5fb2a187dd` |
| teardown.json | `0085f82ff17862495f62c31b80cb5d7da7c6b5c639486596ca9f062f14c8d843` | `974851a738bdb28e1eaa8fb0d42576d2e5dea9dd5380b6cd2e66d1e0f6bb89ae` |


Fourth-run original hashes, retained separately from the earlier failures:

| Original artifact | SHA256 |
| --- | --- |
| report.json | `a9dd7def94c8726d14ffae42567be91e58795c3bdf4384db08b9c7af06f9e133` |
| audit.json | `bdb6f661b12179fb4493da1d7dd22458d68ce0b80cef9e5be3a8f73f6a31fb21` |
| audit.stderr | `29b9c42e70a40d0a09d8277a5c1d9e08b3d59e684fd9eced33449932715b6ac3` |
| verify.log | `3fabc510fecb32f91b6970d1e916c232be46e400a4a6d01f17e60f889f918944` |
| patch.log | `25a886097a8498241452b3ddd827bbc20b70af755cca0b9ee8b67c5fb2a187dd` |
| teardown.json | `87c59198d5984d91b6801f0b9dbce7ce8737c3fee52ad747698afba97037831d` |

The wider index's host review authenticated the same 76assets in 3,472,546,375 ns
and merged 5,052 objects in 944,084 ns; installed flags stayed false. That host timing
is not a native budget claim. The expanded archive parser passed 15-second/two-worker
fuzzing with 824,343 executions (16.222 s total). Actual host replacement regressions
reject FIFO/final-symlink swaps and link-count drift; related package race checks
passed. These host checks do not establish generated-library or kernel provenance.

## Remaining generated-object provenance

The [proposed generated-input amendment](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md)
and [proposed ADR](../adr/0002-native-bootstrap-input-provenance.md)
place the newly evidenced trust decision in this same review batch. It proposes
an official-media-rooted construction and fresh VM-bound generation chain. Current
code does not implement or adopt that chain; release-byte mismatches stay failed.

The authenticated release /etc/rc is 18,249 bytes, SHA256
`4871b0c37f34ecf7611c591547a39cae1e82ca021591d405601aabb9b84a0b03`.
Its reorder_libs function extracts the signed loader/libc/libcrypto object archives
and links their objects in randomized order. The observed raw installed-library
mismatch is consistent with that generation; this receipt does not establish its
specific cause. Release output hashes and generation-input hashes are distinct.
Authenticating an archive or script does not authenticate an arbitrary generated
image. The audit preserves the rejection. The wider index initially failed closed on that signed build-directory shape;
its original host failure remains retained. The exact fact now has its own
regression; this is not approval of the build account or its writable namespace.
The revised size/link diagnostic and
sorted comparison order improve reproducibility without accepting the mismatch.

The reviewed Clang OpenBSD.cpp (14,098 bytes, SHA256
`20d5c0d2b295eb5a7ebfe88bfae2d1b958d1f55824e240d318c797edcd92cfd1`)
uses /usr/lib startup objects, -lcompiler_rt and libc in normal C linking. Include
roots are ResourceDir/include plus configured C_INCLUDE_DIRS, otherwise /usr/include.
Compile-time configuration, selected source patches and actual input resolution
still need independent agreement. The wider index alone does not establish it.

The authenticated reorder_kernel script is 2,252 bytes, SHA256
`06f8e6fdcabe9a2a967d783862e43595f76bb28c1cbc2df15376c395a84ab751`.
It consumes the nested kernel.tgz object archive and generates the next boot image.
/etc/rc first links /bsd to /bsd.booted. A candidate hash or /var/db/kernel.SHA256
is insufficient signed provenance; actual boot-image, patched-object, generation,
source/ABI and still-running-kernel agreement remain required. The nested kernel
archive is not yet indexed or admitted by this selected installed-file audit.

The independent VM owner's follow-up host regression forces receipt creation to
fail immediately after actual child birth. Cleanup now covers that setup region;
the regression observes SIGKILL, sole reap and PID absence. It does not assert a
native guest owner/profile qualification or retroactively extend the third receipt.

A separate actual host check reproduced Python's wait fallback: a child explicitly
exiting 37 was reported as zero when SIGCHLD was ignored. The subsequent bounded
owner now resets its own SIGCHLD disposition to default before child creation;
a regression enters with SIGCHLD ignored and requires the original 37 from the
sole wait. A failed group signal remains failed independently. Another actual host
regression makes selector.close raise and still observes child SIGKILL/reap/absence,
with the original failure propagated. The six owner tests and separate campaign
result regression pass. This host-only follow-up does not retroactively change
any original native receipt or qualify the guest owner/profile.

The research runner now also requires a zero owner exit, bounded/nonexpired
teardown, actual QEMU SIGKILL, no signal error and no controller error before its
read-only campaign summary can pass. A guest result cannot override failed control
or cleanup evidence. Native admission remains unavailable for every result.


## Comparison diagnostics and merge boundary

A completed mismatching file read now records the signed source asset, expected
and observed lengths/digests, and separate held-file/route stability facts. This
local diagnostic distinguishes stable different content from a changed inode or
mode. Neither observed digests nor stable metadata approve relinking or execution.
Open/read/stat/close failures remain errors rather than completed comparisons.
The first mismatch still stops the audit; there is no skip list for generated
libraries and no success obtained by excluding them.

Host public-key input is also capped at 1024 bytes and opened as a nonblocking
regular file without following a final symlink. Held bundle assets use nonblocking,
no-follow opens too. Actual host regressions cover supplied FIFOs/symlinks,
oversized/empty keys, same-length changed content, held-mode drift and replaced
route inodes. The first working drift regression used the wrong guard-call stage;
its original failed log is retained separately from the corrected actual-file test.

The consolidated PR may merge this read-only audit, its fail-closed guards, all
native/host evidence and the proposed input-root design. It must use Refs for #177,
#55 and #22. It cannot close #177 or adopt the missing native factory by implication.
The new image/generation trust decision is an explicit review boundary; subsequent
implementation and complete native qualification remain under the same outcome.


### First precise native content rejection

Candidate `f131bd7fbcf83d75fac33105ed8a38950fb54395`, tree
`12217c5fc6ad5f6cdaf9aecc7d573e17cce35b35`, run
`5511b3b3-af20-4e98-98a4-775ace6ae690`, passed clean make verify and verified all
76 assets/989,317,582 bytes and the 37 signed manifests/source patches. Its 5,052-object
index completed in 88,825,774,225ns; whole audit 102,220,821,920ns, within 120s.
The installed libc comparison rejected same-length different content with both
held-file and route stability true. The expected 4,062,696-byte libc came from
syspatch79-030_uidrange.tgz, SHA256
`16efa1a1193ddb1b185af72af38365feb2a269224aae71a93cd0e4ae57b0ba7b`;
observed SHA256
`a9a5ec31fd49e9660dd4ad7b1404ceef3c29dd4c57dbaef8ca3f7e04a6bb032f`
is only this disposable candidate's identity. It does not establish its generation
provenance. Installed comparison and native admission remained false.

The independent owner returned 0 with QEMU SIGKILL/sole reap/absence, no signal
error/expiry, in 595.424837167s. Source/base image stayed unchanged. This candidate
included the SIGCHLD/selector/result guards but preceded the acquisition tool and
installed-key Close-error propagation. Its proposed unused installer digest had
a transcription error, corrected against the authenticated release manifest before
publication; installer media was never downloaded or used by these runs.


### Final native implementation candidate

Candidate `92e77f27130620b8a71abdfda2847b1592090980`, tree
`d962aa6709b46a3839066b72bec17c1b0da3ea51`, run
`dfb7d236-3bbe-4ad7-a47b-c12b503005be`, passed fresh clean make verify with 333
Python tests, Go fmt/vet/tests and configured OpenBSD cross-builds. It includes
versioned acquisition and installed-key Close-error propagation. Both key reads
completed successfully; all 76 assets/989,317,582 bytes and 37 signatures verified.
The 5,052-object index completed in 100,597,468,952 ns; merge 34,354,087 ns; installed
comparison 16,739,124,945 ns; whole audit 117,453,458,191 ns, within the unchanged 120s.

The libc rejection has expected/observed length 4,062,696, held_stable=true and
route_stable=true. Expected signed source SHA256 remains
`16efa1a1193ddb1b185af72af38365feb2a269224aae71a93cd0e4ae57b0ba7b`;
this fresh candidate's observed SHA256 is
`5ecb7772d4f98592156c67bdeadc3dc332651c61d60ac8a90fcba2edbd0a7e63`.
That identifies stable different content, not its generation cause. The first
mismatch still aborts; subsequent installed objects are unqualified. Overall audit
passed=false, installed_compared=false and native_admission=false stay original.

The host owner returned 0, QEMU returned -9, and SIGKILL/sole reap/absence verified
without expiry or signal error in 507.978468666s. Source and base image remained
unchanged. The original failed receipt is retained; it cannot authorize a compiler
or transfer a kernel/profile/permit into a later VM. The variable 67–117s standalone
results do not establish complete preparation fit or performance acceptance.

| Original final-native artifact | SHA256 |
| --- | --- |
| report.json | `aabed373f45349a1eb437f7271635e924733e0bff71297b8ffefe6040fd9e935` |
| audit.json | `28691a96ed9d3e6e7fabd9ac8e247941f6bf4ca694ddd27205497f4a9c8f1231` |
| audit.stderr | `52ce232297c6a1bdb3d1027efdb686403c314c4c4cc84096488dde4116b29798` |
| verify.log | `fdee40098a788cdae777aaa3f7b4465c109217fd42122deb1b1c390781f12254` |
| patch.log | `25a886097a8498241452b3ddd827bbc20b70af755cca0b9ee8b67c5fb2a187dd` |
| teardown.json | `a8700e0dc789f4297bb695d88d40ab9fe19541c36d67f298ba2bb36d390aa29f` |

The repository-only reproduction commands also passed: make lab-sources
lab-patches lab-bootstrap-inputs; acquisition verify/fetch over the real 76-asset
cache; and the documented host Go review (76 assets, 5,052 objects, installed flags
false). A separate real HTTPS acquisition fetched the pinned release manifest into
an isolated private cache and verified exclusive publication. Eight actual-cache
regressions and related Go race checks passed; they confer no native authority.

The final receipt-only descendant changes documentation/compatibility and retains
all implementation input hashes from the native candidate above. Its fresh
repository checks are recorded with the PR's exact final source/tree/base/title;
the native receipt remains bound to 92e77f2, not that descendant. All source-only,
failed/skipped and broader native/stability limitations remain explicit.

## Subsequent provenance adoption

Maintainer merge of PR179 at `5aab126efe7622bbbca062b1ba16dbef2100c432`
accepted the scoped input-root ADR/Test Design; the known-key GitHub signature,
author DCO and unchanged reviewed tree were independently verified. The subsequent
[official installation construction](bootstrap-input-construction.md) expands the
asset inventory and records a fresh disposable input-artifact result. It does not
rewrite any original 76-asset audit, retire a libc refusal or grant native bootstrap
admission. Original proposed-design wording above describes the PR179 review
boundary and its historical candidates.
