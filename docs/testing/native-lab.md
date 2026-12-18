# Isolated native resolver lab

Status: M1 research spike authorized by the maintainer on 2026-10-08.
Related: [M1 scope](../milestones/M1/README.md),
[Test Design](../milestones/M1/TDD.md), [compatibility](../compatibility/matrix.md).

For the separate OpenBSD 8.0/amd64 four-VM client matrix on Apple silicon,
use the [scope lab](openbsd80-scope.md). It has its own installation and
snapshot targets. The existing 7.9 research inputs remain unchanged.

## Fixed startup interruption and sampled guard qualification

The [scoped failure Test Design](../milestones/M1/NATIVE-CONTROL-FAILURE-TDD.md)
and [design #121](https://github.com/gonz0w/nomvium/issues/121) define post-attachment
owned resolver interruption, fixed sampled raw-guard rejection, separate original
failed reports and independent failure-postcondition analysis, followed by a fresh
normal ten-control repeat. Both failures must prove their intended trigger and all
owned cleanup; a nonzero command or failed report alone does not qualify them.

The [caller and separate admission component](native-failure-integration.md)
adds fixed failure CLI choices and portable checks under #125. The
[candidate-specific native sequence](native-failure-qualification.md), tracked in
[#127](https://github.com/gonz0w/nomvium/issues/127), separately admits two fresh
fixed failures and a third fresh unchanged ten-control repeat. Each guest passed
authenticated source/tamper checks, both matched builds and 27 stock cases; all
owned path/process/VM postconditions were independently required. Both original
failure reports stay failed. The [earlier normal traced receipt](traced-startup-controls.md)
and its original accidental failures remain unchanged. Complete post-start resource limits,
packet/emission/capability, performance and broader acceptance remain open.

## Native default-hook emitter controls

Run `.tools/venv/bin/python3 tools/dns-lab.py --udp-emitter-cap` from a signed clean
candidate after `make verify`. The [scoped Test Design](../milestones/M1/EMITTER-NATIVE-TDD.md)
and [#89](https://github.com/gonz0w/nomvium/issues/89) qualify the existing core's
real OpenBSD clock/utrace hooks through a separate confined synthetic driver.
One executable supplies five absent/off/on traced/untraced controls. The enabled
trace must contain four exact `nv_udp` records and successful owned syscall pairs;
the disabled trace must contain none. Untraced success is a separate observation.
Retain framed logs/raw traces and verify source/tool/stock/child/path/VM integrity.

This mode does not patch or compile Unbound, place its startup/shutdown summary,
correlate DNS packets, diagnose historical errors or pass complete PROBE/M1 gates.
Six-target placement and matched resolver controls remain in
[#55](https://github.com/gonz0w/nomvium/issues/55). The [candidate-specific native receipt](native-emitter.md)
records the completed execution; the existing native failures remain unchanged.

## Unsigned-child DNSSEC characterization

Run `.tools/venv/bin/python3 tools/dns-lab.py --unsigned-diagnostic` from a clean
signed worktree. The [bounded Test Design](../milestones/M1/DNSSEC-UNSIGNED-TDD.md)
and [host analyzer](../../tools/unsigned-diagnostic-report.py) address
[issue #52](https://github.com/gonz0w/nomvium/issues/52), Refs the broader
[M1 gate #22](https://github.com/gonz0w/nomvium/issues/22).

Two fresh disposable native guests executed signed source
`ecd45a29801b2ae08e419e76b29bb5061e496046`, tree
`05a4c47d3e33baf1f11eda541acf5890535c6a3d`, on 2026-10-10.
Each held its own fresh public synthetic corpus constant across three fresh
Unbound processes: cold, original resolver query sequence and DS primed. Four
serial targets per state gave 24 retained observations across six fresh states.
Every target returned NOERROR, no AD and the expected unsigned A record. Direct
authoritative parent DS denial/DNSKEY and child SOA/A matched each corpus;
subsequent validating resolver DS observations had AD. Signed-valid and deliberate
bogus controls passed. Each guest also passed the separate unchanged 11 protocol
and 16 security/failure cases, for 54 baseline cases across the two guests.

Both guests used OpenBSD 7.9 AMD64, GENERIC.MP#16, authenticated official patches
001-034, stock Unbound 1.26.1 with validator/iterator and NSD 4.15.2; two CPUs,
2048 MiB RAM, TCG and restricted user networking with loopback SSH only.
Unbound SHA-256: `aa6b6f8b15dbbeda0cbe51c4b2d40d35bd194a49ea6d78c6ad510148c8f7cd68`;
NSD: `256d820ca816308a41024824c6cbd2fc1f28541c1bd216429708ca0c88cb58bb`.
No custom or community daemon patch, validator-policy override or product
configuration correction was introduced. Private fixture signing keys were not
persisted. Native launched daemon PIDs were reaped and owned paths removed;
base binaries and public corpus remained unchanged. Individual NSD worker PIDs
were not sampled. Supervisor VM teardown returned 0 without escalation, with each
owned QEMU PID and process group independently absent. Source inputs and pinned
base image remained unchanged. Relinked kernel hashes differ between fresh guests
and are retained individually rather than asserted identical.

Artifacts remain under ignored `.tools/dns-lab-runs/<run>/`; these public synthetic
receipts identify the executed candidate and are not rebound to documentation-only
descendants. The first preflight rejected a symlinked patch cache before launching
a VM; its traceback remains retained. A physical verified cache copy fixed setup
without weakening authentication. That preflight established no native evidence.

| Run | Finished UTC | QEMU PID/group | Relinked kernel SHA-256 |
|---|---|---|---|
| `b0aac3b3-a8eb-4e74-a44c-5f874b656dc6` | 2026-10-10T22:05:54.263252+00:00 | 38403 | `0e83cf4f64bbd15b0af95e4f5b2b2d59d10b892e1254d9364608fbad0af2ae85` |
| `4c87dd97-5071-413c-9d8f-4dc575f88fb5` | 2026-10-10T22:12:24.659261+00:00 | 41328 | `d96741e8d008e6dc6001f28ed37dbd04006208c9466ebd3791c0ae56a743172b` |

| Run | Artifact | SHA-256 |
|---|---|---|
| `b0aac3b3-a8eb-4e74-a44c-5f874b656dc6` | `report.json` | `b2320633836641768e2641929be1bc2ef2e5f8eabb56715eb8c1003e5cfdee96` |
| `b0aac3b3-a8eb-4e74-a44c-5f874b656dc6` | `unsigned-diagnostic.log` | `2e39f1c0e9a91314aad91485c46d963af60ed392c8a1522fa8426f711f33436e` |
| `b0aac3b3-a8eb-4e74-a44c-5f874b656dc6` | `security.log` | `56e5afd20524ae14be6fa1bececf5d7a233cda9c775f1c587be4866b61bf29c8` |
| `b0aac3b3-a8eb-4e74-a44c-5f874b656dc6` | `native.log` | `3978dd26b4b965426455ae3c3cb042bc24e0431becaf3d957821f929c60af9bf` |
| `b0aac3b3-a8eb-4e74-a44c-5f874b656dc6` | `teardown.json` | `b62aec54b1ed430922c34e105f58b670b3ea9e78482b98095da589d771babf55` |
| `4c87dd97-5071-413c-9d8f-4dc575f88fb5` | `report.json` | `670ab22b75b6bd8cbc5dc62ea2fd686ef2b5ac096a23337bb386bd75238f4311` |
| `4c87dd97-5071-413c-9d8f-4dc575f88fb5` | `unsigned-diagnostic.log` | `eb0e5f4d31b8df40d3faabbbc1515cb681f5e054fe0893c514da4cd17c02e594` |
| `4c87dd97-5071-413c-9d8f-4dc575f88fb5` | `security.log` | `e2281ab13b3ab5b0681023bc1d25579ef37243ace174a80f30d6f29ad2f2a78d` |
| `4c87dd97-5071-413c-9d8f-4dc575f88fb5` | `native.log` | `21c1bc68e18267c61da02495c6d0d9c4ccb0f8fffc4a9217a99c2501a55d78c5` |
| `4c87dd97-5071-413c-9d8f-4dc575f88fb5` | `teardown.json` | `5c524e17351f3aa07655955185718ac14b2f14f2c634ab165b609f07e2bde1a9` |

The original failed run `a52a5db2-a92d-4bd0-afbe-00a938ec6483` is unchanged:
report SHA-256 `6f89c8aabab0853838c6486f9accd54ff7e6a9321234bc4dde461b766970a53e`,
security log `002f3920dfb6e3a58aefe83555dcbcbdfb8cf21fca2e080e7a864e96675a8dc6`.
Its unsigned-child SERVFAIL reported no DS while building the chain of trust and
unusable parent stub servers. The new diagnostic did not reproduce that failure;
the cause remains unresolved. Serial repeats can hit cache, so these are not 24
independent DS fetches. Infrastructure sampling and DS priming change timing/cache
state; the original arm reproduces query order, not exact historical timing. No
packet/timeout correlation, causal diagnosis, failure-rate or stability claim is
made. Fixture chroot/pledge, root/public DNSSEC, integration, performance, load/soak
and full M1 acceptance remain unqualified. On 2026-11-29 the maintainer
accepted the bounded characterization and closed [#52](https://github.com/gonz0w/nomvium/issues/52)
with the cause unresolved. [Protocol qualification](https://github.com/gonz0w/nomvium/issues/58)
and the broader M1 gate remain open. Any proposed correction to the resolver
or fixture behavior requires separate scoped review.

## Private stock/rebuilt serving comparison

Run `.tools/venv/bin/python3 tools/dns-lab.py --unbound-serving-cap` from a clean
signed isolated worktree. This includes the initial patched stock baseline and
fresh authenticated private compilation, then independently runs the same 27 cases
on fresh stock and rebuilt states. Complete native collection and separate corrected
host analysis are recorded below; both original overall reports remain failed. The
[design](../milestones/M1/EDD.md) defines bounded commands and measured confinement;
the [test design](../milestones/M1/TDD.md) requires independent answers and rejects
borrowed coverage or altered launch identities. The
[host analyzer](../../tools/unbound-serving-report.py) keeps compilation separate
from serving; the [shared helper](../../tools/native/serving-fixture.sh) records
actual native IDs/groups/flags/pledge/active modules and verified cleanup.

The existing direct-launch baseline disables chroot and does not assert daemon
pledge. Matching this research fixture cannot establish production confinement,
representative performance, resolver instrumentation or personal-use readiness.
Base programs/account classes remain unchanged; no custom Unbound patch is added.

The first clean signed attempt, `4e076bd5-cfb2-4c25-87b3-6604e0c0a744`, executed
`958665edff723e23119017c412d9327f2512188d` (tree
`52e2659ebf3c58f9d1fa6fee42feb24e769b0a88`). Its initial 27 stock cases,
native authentication/reconstruction and private-build marker completed. The first
stock comparison passed ten protocol checks, then failed rollback after reload
acknowledgement; the remaining three fixture states did not run. The comparison
inherited the source/build `077` mask, making a newly copied root-owned rollback
configuration unreadable to the reduced daemon UID. This explanation follows the
fixed fixture code and subsequent copy regression; the failed attempt did not export
the daemon's terminal diagnostic. The correction explicitly selects the DNS fixture
mask, retains configuration modes and exports failure diagnostics. It also distinguishes
AA on local static-zone negative replies from recursive signed-stub answers. No native
Unbound source or base installation is changed.

Original report SHA-256:
`14a9e06bbc80b1607ca1406ae1bd2ab787c35368b188fa2c3c42cc1b638ede62`;
native log: `e641058e8009095471a37387f4c3885d64b12d22e12c0545b7b8917d2e8f3d5d`.
Its source/image remained unchanged and VM teardown returned 0 without escalation;
QEMU PID/group 57846 was independently absent. The original report remains FAILED;
owned native serving/source/input paths were removed. A complete corrected native
repeat was subsequently collected as described below.

The corrected clean signed repeat, `ff580e3c-4242-481d-85f9-6836259003b9`, executed
`5d68dfdb4165c5e8fb7c37d909473ee8f4105d6a` (tree
`d0180becca622ef0826d8e18b578f16509004053`) and finished on 2026-10-10 at
16:52:17 UTC. Native collection completed all four fresh states: 11 protocol and
16 security/failure checks on stock, then the same 27 on rebuilt Unbound. Stock
rollback now completed. The independent initial 27 stock checks, authenticated
source/private build and all native cleanup markers also completed. The original
host analyzer rejected the first signed security answer because its generic
`flags:` expression counted dig's EDNS `flags: do` line as a second DNS header.
This is an analyzer defect, not an observed DNS disagreement. The overall original
report remains FAILED with `serving answer status/authentication/provenance`.

A signed host-only correction at `4214b6ab176e986a86fffe653a60b0cb8c7f17a5`
(tree `b6a2581d388c9e1473774f3617a07d7ad45b02a1`) scopes provenance to the exact
DNS header. Realistic EDNS regressions accept a separate DO line while rejecting
missing/duplicate DNS headers and attempts to borrow AD from EDNS. Separate
analysis of the unchanged native log verified the complete 54 comparison cases,
58 retained independent dig answers (12 protocol and 17 security per arm), exact
RCODE/AD/AA/data, matched six-file public corpus and all source/build/cleanup
requirements. All 47 other recorded native inputs match the corrected analysis
checkout; only the host analyzer differs. No guest, daemon, fixture script or build
runner changed, and no new native execution or original-report promotion occurred.

The host checker also matches the sequence of retained short answers from
`unbound-smoke.sh` independently for stock and rebuilt Unbound. It requires
readiness, IPv4/IPv6 UDP/TCP, AAAA, CNAME, PTR and the original A answer after
invalid configuration rejection. Each subsequent poll has up to 15 attempts to
observe the published or restored A value. Only the preceding value may appear
while waiting. The final observation must be the rollback answer. Identical
replies carry no operation identifier, so this checks their values, order and
counts alongside the fixture's separate case and exit receipts.

The serving runner supplies its retained `secure.zone` to the host analyzer.
For offline replay, pass `secure_zone=run_dir / "dns-fixtures" / "secure.zone"`
alongside the original `corpus` digest map in `analyze`. The analyzer verifies the
zone's SHA-256 against that map and each arm's corpus receipt. For each signed
positive A or TXT answer it requires one data record and one matching RRSIG.
It compares the covered type, signer, algorithm, labels, original TTL, dates,
key tag and signature bytes. The returned RR TTLs may age. The security replies
must show complete DNS header flags and EDNS DO. The recorded 7.9 run has eight
matching positive signatures in each arm. Digest-only replay reports
`fixture_rrsigs_matched` as null because it lacks the zone text to compare.

This comparison establishes which fixture signatures appeared in the retained
answers. Independent cryptographic validation at query time requires the key
and resolver clock. The dig command omitted authority records, so the historical
negative answers cannot establish which denial proofs were returned.

For the large signed TXT case, the host checker requires the client's TCP retry
notice immediately before its complete NOERROR response. It also reads the
fixture's loopback tcpdump output in each arm. A TCP segment with payload to
authority port 15454 must precede a segment with payload back to the same
client port. A new handshake or reset discards an earlier request observation.
The security report's `fallback_tcp` field records that port and the observed
segment sizes. The capture contains TCP summaries. It establishes traffic in
both directions during the fixture window. The TXT and AD checks use the
client reply; matching upstream DNS contents would require payload evidence.

Observed base account class was `unbound`; inherited launch FD limits were 128/1024,
separately from unmeasured effective daemon FD limits. All four daemon states had
stable real/effective/saved UID and GID 53, only group 53, process flags `0x12`, zero
tracing flags and empty actual pledge promises. Native chroot flags were unset,
matching this fixture's explicit empty chroot. Actual control-status modules were
`validator iterator` before/after; both built binaries retain the same four available
modules. Configuration hashes/modes, the selected `022` mask and login.conf hash
matched each paired suite. Every observed configuration had mode 644. This measures
the research fixture; it neither defines nor qualifies production confinement.

All five private executables were built. The rebuilt resolver SHA-256 was
`ac6fdec67b3f2166dc15ec482d897940bd3c633a7bd6ffe0bfea5950f8bfc467`.
Complete source/mode and all three stock/rebuilt serving-tool identities were
unchanged after serving. The compilation gate retained 4,667 unchanged supplied
input identities and matching stock/rebuilt native library resolutions/hashes.
All eight compile/identity command groups and four serving command groups were
absent after supervised cleanup. Owned resolver, authority and capture children
were reaped; each reused suite path and the serving/source/input roots were removed.
QEMU PID/group 69334 was independently absent after verified supervisor teardown
(return 0, no escalation); the host source and pinned image remained unchanged.

Original report SHA-256:
`0196de8208a72ae7b2e123ea2720f2b17ca97787d453592ad969ce3c277662f1`;
native log: `e25036afc8d554b2d721eee283a76723e0280edda35976fc307a6af7b7abcd6a`.
Separate ignored `.tools/serving-retrospective-analysis.json` SHA-256:
`56b1399a750944e67f830db6b851b664898f60352ea81420f5140add16b161c9`.
Both original reports remain unchanged and FAILED. Corrected analysis establishes
this narrow stock/rebuilt functional comparison; it does not reproduce byte-identical
builds, resolve earlier EOF/SERVFAIL, add resolver probes, pass representative load/
soak, adopt M2 or accept personal use.

## Private Unbound compilation capability

Run `.tools/venv/bin/python3 tools/dns-lab.py --unbound-build-cap` from a clean signed
isolated research worktree after `make lab-sources`. This runs the unchanged stock
27-case baseline, repeats the native source-authentication/reconstruction gate and
compiles a private uninstrumented control with the shipped BSD wrapper. Source,
objects, temporary files and generated artifacts stay under an owned private guest
directory and are removed afterward. No install target or base replacement runs.

The [runner](../../tools/unbound-build/main.go),
[native stage](../../tools/native/unbound-build-cap.sh) and
[receipt analyzer](../../tools/unbound-build-report.py) keep compilation identity
separate from rebuilt serving. The [EDD](../milestones/M1/EDD.md) defines finite
command/process/disk/export budgets. Retain partial compiler/configuration logs
alongside the original report in ignored `.tools/dns-lab-runs/`; a failed attempt
must never be relabeled as successful after a checker change.

The first signed clean attempt `4607b513-6d92-4894-9bd8-5a9fe3db4d1a` executed
`5ccb017ce039d2b39fd187c55b3412c8b8d1fe08` (tree
`81b82436a20667607786300e4533bc738498a649`). All 27 stock cases passed, native
authentication/reconstruction completed, all five binaries compiled, and all eight
owned build groups/private paths/VM were removed. The original report remains
**failed** for flag-receipt handling: OpenBSD immediate make assignment preserved
literal placeholders for absent optional `DEBUG`/`COPTS` variables, even though the
actual configure command used empty values. Reviewing the retained banners also
found that this build labels features `Linked modules`, rather than the checker's
assumed label. Original native logs and report are unchanged. The correction defines
absent optional variables only in the receipt inclusion and separately checks the
actual configure command; it requires the exact native module line. A fresh signed
native repeat is required before accepting the corrected gate.

The fresh repeat `ce3875e1-2ae3-443e-a8cf-b165b74ffced` executed signed clean
`c45373f7a185aa2f9077870a84b9bbf4d7713de1` (tree
`90376d6a55f25b6793b810ef2ecb66afbf08d4d8`). The agent interrupted its owned
controller after the stock baseline and source-preparation markers, before receipt
export, to close a discovered diagnostic failure path: command status 0 could hide
a writer error when the runner ignored the copy error after group cleanup. The
original report is failed with an empty KeyboardInterrupt error; a separate ignored
interruption record explains the reason. Partial original logs remain unchanged;
there is no complete compiler/configuration export or build qualification from this
attempt. QEMU PID/group 23521 was independently absent, supervisor teardown required
no escalation, and source/image were unchanged. The runner now latches writer/log-
bound failures, checks them while monitoring and after reaping, and has behavioral
regressions proving a successful status cannot hide failed diagnostics.

The subsequent clean signed run `f4b1689b-dc5d-4a66-b621-08c61c9c160c` executed
`a4cb05cc966330ac7704578f495c6c69de37fdc1` (tree
`2da6666b0b76b862265d1e94fd38f3fefafe9513`) and **passed** the private compilation
gate on patched OpenBSD 7.9 AMD64. All 11 stock protocol/reload and 16 security/
failure cases passed. Installed-key matching, native signatures/tamper rejection,
both release/patched source inventories and all 256 exact patch targets passed
before building. OpenBSD clang/LLD 19.1.7 and base make compiled all five private
executables using the reviewed wrapper and shipped configure. Expanded receipt
flags and the actual configure command agreed: `cc`, `-O2 -pipe`, empty optional/
linker flags and the reviewed options; all objects/configuration stayed private.

All eight supervised command groups were independently absent. Logs were bounded
and retained, with no triggered guards. Build output contained no compiler warnings/
errors; configure probe diagnostics remain in config.log. Generated
config.h/config.log/config.status/Makefile/libtool and 4,667 supplied header/rule/
compiler-resource/static/startup input identities were captured; supplied inputs
were unchanged across compilation. This is a conservative available-input inventory,
not a claim that every listed file was read. The full pinned patched source/mode
inventory and three stock executable hashes were unchanged after building.

Stock/rebuilt resolver/checkconf/control resolved the same four library paths and
hashes (`libssl.so.60.2`, `libevent.so.4.1`, `libcrypto.so.57.2`, `libc.so.103.0`)
and loader (`/usr/libexec/ld.so`). Banners reported Unbound 1.26.1, libevent
1.4.15-stable/kqueue, LibreSSL 4.3.0 and linked modules `dns64 respip validator
iterator`. These are built identities; rebuilt active modules and daemon confinement
were not observed. Five executable sizes/hashes are retained per attempt; they
differ between builds. Byte reproducibility is not claimed or a replacement for
the subsequent independent serving tests.

Owned input/source/object/temp paths were removed. QEMU PID/group 27862 was
independently absent; supervisor teardown used no escalation. Host source/image
were unchanged and the executed checkout was clean. The original passing report
has SHA-256 `2286fd9a3648a1b336f0c33873be685e1bba2fc2d4f8ac2d89591500a7c70a8f`;
native log `cc7b8195d74489e1c2489db67d1df03ee3700013581692b19bb1e1df56504318`.
The separate ignored `.tools/build-native-evidence.json` has SHA-256
`3050bde18650a5a93134eb0035ae57c3a5b809539889405f0a8fc183ac6cbc2d`.
The failed first-report/interrupted-repeat indexes remain separately retained with
SHA-256 `455be6202218ad77dc97b24caf69c008b37c63b6afcf1ff2dd04b13cf68b02a5`
and `5e70d082f3f25578a6b31558ecf5925261eec07a3e72db136ca4a92e49b0577e`.

Private compilation is qualified within this fixture. The following stock/rebuilt
functional comparison must
observe actual daemon IDs/groups/chroot/pledge, active modules, account class/limits
and matching fresh configuration/fixture state. Native compilation and matching
banners alone cannot resolve historical EOF/SERVFAIL or establish M1 stability.

## Historical evidence after PR rebase

PR #2 was rebased onto merged GitHub setup on 2026-10-09. Original executed
commit IDs referenced below remain reachable through
`codex/archive-pr2-pre-rebase-f1ae840`, ending at
`f1ae84001b102d2cd8ff1d4cd7401b9e1174907c`. Rebased commits are newly signed
review candidates; they must not replace source IDs in the retained native reports.
Original artifacts, failed reports and evidence indexes stay unchanged. Research
tooling at the rebase was identical to the archived head; the merged setup supplied
the module and review policies. The project now uses the canonical
`github.com/gonz0w/nomvium` module. Fresh portable checks
of the new candidate do not establish new native qualification. No native run or
personal-use acceptance follows from the rebase; all prior failures remain open.

## Boundary and prerequisites

Development tooling only. The harness starts a disposable OpenBSD 7.9 AMD64
snapshot, 2 vCPU/2 GiB, using QEMU TCG. Install QEMU, zstd and OpenSSH development
tools through the host's normal package process. TCG results establish functional
behavior only; performance acceptance requires the representative native profile.
Python and these host tools are not appliance runtime dependencies.

QEMU uses `restrict=on` user networking and a dynamically allocated loopback SSH
forward. No bridge, host mount, LAN DHCP, public listener or external guest route
is created. The base image remains read-only. The runner never accepts a remote
SSH target. Guest root operations are confined to the disposable snapshot.

Image provenance and SHA-256 pins are in
[openbsd-image.json](../../tools/openbsd-image.json), inherited from the reviewed
FWS lab fixture. The upstream is the anyvm OpenBSD builder, not an official
OpenBSD installation image. The public builder credential is fixture material;
the runner must replace it with a fresh private key and verify the old key is
rejected before DNS tests. Credentials and raw logs remain ignored under `.tools/`.
The fixture server is changed to public-key-only authentication and forwarding is
disabled; replacing `authorized_keys` alone did not revoke access in the inherited
image. The runner requires an explicit authentication rejection and verifies that
the new private key still connects, so a network failure cannot masquerade as revocation.

Prepare `.tools/openbsd/` with the two pinned assets from the URLs in the manifest
and decompress the pinned archive to `openbsd-7.9.qcow2` using zstd. Set the directory
to mode 700, private key to mode 600 and base disk to mode 400. An independent copy
of an existing sibling cache is acceptable only when all three digests match.
`make native-lab` checks every digest and rejects symlinked image/assets before boot.
Do not reuse a sibling's active checkpoint or process.

## Experiments and receipts

Run `make lab-patches` after `make tools go-toolchain`. This downloads the reviewed
patch manifest, official public key and archives into ignored `.tools/openbsd-patches/`.
[Patch pins](../../tools/openbsd-patches.json) fix the exact 2026-10-08 set through
034; downloads that differ fail until the pins are deliberately reviewed/refreshed.
Host SHA-256 verification is preparatory, not a substitute for native authentication.

Run `make native-lab`. Each invocation creates a unique private run directory,
captures tool/image/source identity and rotates SSH access. It transfers a local
patch mirror over SSH, checks the guest's syspatch public key against the official
pinned key, verifies the embedded manifest with native `signify`, and checks every
archive before invoking native `syspatch` using a `file://` mirror. Guest egress
remains disabled. Native boot kernel relinking has a bounded wait; installation
and patched reboot each have deadlines. A changed kernel boot time, exact installed
patch list, no missing patches and expected Unbound build gate DNS experiments.
The updated disk exists only in the disposable snapshot; the base stays unchanged.

The runner then streams the fixed [protocol fixture](../../tools/native/unbound-smoke.sh)
and [security experiments](../../tools/native/dns-security.sh) into the guest,
followed by the [continuity experiment](../../tools/native/dns-continuity.sh).
The latter temporarily registers a fixture service inside the disposable guest.
It restores the original login configuration/database and removes the script on
cleanup. No product service is installed and the host service configuration is unchanged.

Base Unbound listens on guest loopback port 15353 and uses its own configuration,
PID, log and private Unix control socket. The script uses synthetic `home.arpa`
records and documentation address ranges. It checks A/AAAA/CNAME/PTR/NXDOMAIN,
UDP/TCP over IPv4/IPv6 loopback, rejection of an invalid candidate, validated file
replacement/reload and restoration of the prior answer. Query postconditions,
not successful control exits alone, determine those results. Base service port
53 and `/var/unbound/etc/unbound.conf` are untouched.

The Go [fixture writer](../../tools/dns-fixture/main.go) uses standard-library
Ed25519 signing for fixed synthetic zones under `secure.test`. Fresh private keys
remain in host memory; only public DNS records/anchors and corpus hashes are written
to the ignored run directory. This is a narrow test fixture, not a product DNS
signer or authoritative management engine. Native NSD parses/serves the zones;
Unbound independently validates them using the explicit private trust anchor.

The security suite checks authentic A answers over UDP/TCP and IPv6, altered A data,
expired and not-yet-valid signatures, unsigned child delegation with signed denial
of DS, signed NXDOMAIN/NODATA, and a large signed TXT response forcing TCP fallback.
A guest loopback capture records upstream TCP while `dig` reports client fallback.
Replacing the trust anchor must fail closed; restoring it must restore AD answers.
A fixture-only validator clock override tests time rejection, then is removed.
The guest's system clock is not altered and production clock policy remains untested.

The authority process is stopped: a primed positive cache answer must remain valid,
while an uncached existing record must return SERVFAIL within the fixture's declared
12-second bound. The fixture uses one retry and 50-500 ms upstream RTT bounds;
this measures functional failure behavior, not a production timeout promise.
Restarting the authority and flushing fixture infrastructure/zone caches must restore
the original authenticated answer. No plaintext/encrypted mode fallback is inferred.
Unbound and NSD use private state directories and loopback ports 15353/15454;
they do not change the base service configurations.

The preliminary patched run passed 11 protocol and 16 security/failure cases with
Unbound 1.26.1 and NSD 4.15.2. Its uncached authority-loss response was under one
second at whole-second measurement resolution; this is not a latency percentile.
The runner records soft/hard FD limits. SSH-launched Unbound reloads reported a
512-FD limit and reduced available UDP ports. Resource behavior and the actual
OpenBSD service login class/limits need separate qualification; a passing functional
case does not waive these diagnostics or establish production capacity.

The continuity experiment uses the guest's actual `rc.d` framework with a dedicated
fixture login class, soft/hard launch FD limits 6144, one resolver thread and
outgoing-range 4096. The exec wrapper records the limits immediately before
executing Unbound. These are inherited launch limits, not a readout of the daemon's
effective post-initialization limits. The installed Unbound service/class are
unchanged; this research profile does not select the product's service settings.
The daemon uses a temporary disabled-login user with the same fixture class;
cleanup removes that account. The base `_unbound` account is unchanged. Each
resource observation checks the daemon's effective UID against the fixture user.
The first exploratory request for 8192 yielded actual launch limits 7030 and was
rejected. The revised fixed profile requests 6144 and records `kern.maxfiles`;
an unexpectedly lower limit fails rather than being silently accepted.
A second exploratory run applied the 6144 launch limit and passed 278 continuous
queries, but ordinary reload still reported a 512-FD limit and was rejected.
Unbound's [user-context setup](https://raw.githubusercontent.com/openbsd/src/master/usr.sbin/unbound/daemon/unbound.c)
applies the configured user's login resources after root startup. The revised
fixture aligns both service and daemon-user classes; native tests require absence
of the warning. Increasing only the launch limit is insufficient.
The aligned-class exploratory experiment passed all nine service/continuity checks
without FD-reduction diagnostics. It retained the same resolver PID and zero query
errors, with sampled RSS about 11 MiB. Reload-crossing queries reached about 217 ms
under TCG; this does not establish the proposed latency budget. The exploratory
run's source-integrity guard rejected its overall report because a cleanup edit was
made during the run. A clean signed-commit repeat is required for qualified evidence.
An unchanged resolver PID, phase-specific `fstat` numeric-descriptor counts, `ps`
RSS and absence of FD-reduction diagnostics are required. Sampled maxima are not
peak measurements, pressure testing or capacity acceptance.

The independent [Go recorder](../../tools/dns-probe/main.go) is cross-built and
executed natively. Four concurrent loops query `router.home.arpa` over UDP/TCP and
IPv4/IPv6, with a 100 ms pause after each completed query, two-second operation
deadlines and a five-minute runtime bound. This is a low-rate functional trace,
not an open-loop arrival schedule or a latency/load qualification. Every query
retains its sequence, phase, timestamp, elapsed microseconds, raw synthetic DNS
response, address and error. Missing/duplicate sequences, errors, missing transports
or fewer than eight completed queries per transport in any phase fail the report.
Queries allow the old/new fixture address during transition phases; separate
`dig` postconditions check the exact answer after each operation.
Phase labels are read before a query; an in-flight query may cross the next phase
boundary. The trace does not claim an atomic switch or a measured generation cutover.

A real, separately launched fixture publication worker validates and replaces
candidate files and requests ordinary native reload. SIGKILL at preparation must
leave the old file/answer. SIGKILL after file replacement must expose the new file
while DNS still serves the old answer. A new worker reloads the new answer and
restores the baseline. SIGKILL after reload but before acknowledgement must still
serve the new answer, then a new worker restores it. This illustrates why published
and observed state must be reconciled. It does not implement appliance persistence
or prove a future management/helper process boundary.

The update/cache extension reuses that service profile and independent query
recorder. A separately owned native NSD serves the signed fixture corpus. Prime
authenticated positive, NXDOMAIN and NODATA answers, stop NSD, then exercise
record-only updates and `reload_keep_cache` with unchanged cache sizes/thread
count. Record-only changes must keep the primed authenticated answer usable.
Cache-preserving reload must keep all three response kinds, including AD, with
the authority still absent. Ordinary reload must instead return SERVFAIL without
AD or answer data for the previously primed positive name. Restart NSD, clear
fixture caches/infrastructure and verify valid answers plus bogus-data rejection.
Prefetch and serve-expired are disabled throughout. This does not test cache
expiry, every cache category, changed trust anchors, or changed cache/thread sizing.

Runtime changes use a separate `runtime.home.arpa` name so the continuous router
query stream measures availability throughout. Check addition, a second A plus
AAAA, exact-RR deletion preserving other data, name deletion across types, and
re-addition. Configuration hashes and scoped native `list_local_data` observations
distinguish runtime edits from published state. Cache-preserving reload must remove
the runtime-only name; publishing a validated candidate with that name and reloading
must restore it. These are individual command postconditions, not atomic multi-record
replacement or a durable product apply implementation. Raw cache replies and local
record observations are retained and independently verified by the host.

The continuous trace labels ordinary reload, cache-preserving reload and runtime
updates separately. Compare sampled per-transport maxima/p95 under the declared
TCG fixture only; the closed-loop low-rate stream can miss short pauses and does
not satisfy the representative latency/load gate. Experimental `fast_reload`
remains outside the stability baseline.

The first update/cache experiment passed the expanded 49-case functional subset.
Native `local_data` was additive; exact-RR deletion preserved the other A and AAAA,
while name deletion removed both types. Runtime edits left the published file
unchanged and disappeared on cache-preserving reload; validated file publication
restored the record. Cache-preserving reload retained authenticated positive,
NXDOMAIN and NODATA with NSD stopped. Ordinary reload lost the positive answer,
and authority restoration recovered validation without accepting bogus data.
The exploratory receipt records a modified working tree; final acceptance requires
a clean signed-commit repeat with the same integrity/teardown gates.

The clean repeat at signed source commit
`ccd7b95048113df03c54ed2002de669a169dfdd0` failed its independent continuity gate.
All 49 native command/query postconditions passed, but the recorder retained one
IPv6 TCP EOF among 706 queries. The failed sample was sequence 31 in the ordinary
`reload` phase, started at `2026-10-08T20:44:10.009397842Z`, with no DNS response.
The resolver log recorded service stop/restart in the same second while its PID
remained unchanged; the next TCP sample returned the new answer. This establishes
an observed interruption, not an IPv6-specific defect or a failure-rate estimate.
The run retained clean source identity, authenticated patches, verified snapshot
teardown and unchanged baseline. Its overall result remains failed.

Cache/runtime observations from that failed run independently matched their
postconditions, including authenticated positive/NXDOMAIN/NODATA retention during
authority loss. Cache preservation and connection continuity are separate claims.
A low-rate phase without recorded errors does not qualify the corresponding update
path as uninterrupted. Ordinary reload is unsuitable as an assumed uninterrupted
publication mechanism. The next experiment must repeatedly exercise in-flight TCP
queries across ordinary and cache-preserving reloads, retaining failures without
client retries, before selecting a product apply mechanism. Passing reruns cannot
erase this failure or waive CONTINUITY-01.

### Replay served addresses across publisher operations

For a finalized update/cache run, replay the continuous fresh queries independently
of the full continuity verdict. Supply the previously recorded SHA-256 of the log.

```sh
.tools/venv/bin/python3 tools/continuity-report.py --publication \
  "$run/continuity.log" "$log_sha256"
```

The checker verifies the DNS wire answer for each successful query, the sequence
on each of the four transports, and coverage of all 16 phases. It checks served
state in the seven publisher phases. Preparation and replacement of the
configuration file before reload must still serve `192.0.2.10`. Reload and the
publisher cut after reload must reach `192.0.2.20`. Rollback and recovery must
return to `192.0.2.10`. During a transition the stream may continue to see the
old value until it sees the target. A subsequent reversal within the phase is
recorded as inconsistent.

Each client reads the phase file before sending a query and waits for its
completion before reading the phase again. Two consecutive queries labeled with
the same phase establish that the first completed within it. The last query in
each stream and phase still counts toward wire verification or failure reporting.
Its phase label alone cannot establish that its reply arrived before the phase
changed. The receipt identifies that boundary sequence, the counts of addresses
observed within the phase, the first target sequence and any inconsistent sequences.

A completed replay may contain query failures or missing state observations.
Inspect `failed_queries` and `publication_states_observed`. The full continuity
check requires zero failures and the expected states in all 28 phase/transport
combinations. The state check concerns client observations. Native configuration
identity, control acknowledgements, teardown and behavior between samples require
their own evidence.

Across three retained OpenBSD 7.9 runs, all transports showed the old address
after the file replacement and the expected addresses through reload, rollback,
the publisher cut after reload and recovery. The clean ordinary-reload repeat
had 705 verified replies from 706 attempts. Its IPv6 TCP EOF at sequence 31
remains a continuity failure. The exploratory run had 621 verified replies and
a modified working tree. The later clean run had 676 verified fresh replies
and failed its separate held-TCP test.

### Replay the recorded negative cache answers

The continuity fixture retained the authority section for both
`absent.secure.test. A` (NXDOMAIN) and `ok.secure.test. AAAA` (NODATA). It captured each when primed,
after cache-preserving reload with the authority stopped, and after recovery.
For one finalized run, supply the independently recorded continuity-log SHA-256
and the `secure.zone` SHA-256 from that run's security fixture receipt.

```sh
.tools/venv/bin/python3 tools/continuity-report.py \
  "$run/continuity.log" "$log_sha256" \
  "$run/dns-fixtures/secure.zone" "$zone_sha256"
```

Each of the six labeled responses must show the expected dig invocation and
RCODE, AD and DO, an empty answer and four authority records. The checker
compares the SOA, NSEC and both signatures with the fixed fixture. The apex
NSEC interval covers the absent name and wildcard. For NODATA the NSEC names
the queried owner and omits both AAAA and CNAME. Records may be presented in a
different order and returned TTLs may age. The receipt identifies both input
hashes and the six matched cases. The native continuity runner applies the same
check with the digest recorded when it prepared the security fixture.

Offline replay matched all 18 denials from three retained OpenBSD 7.9 runs.
A separate OpenSSL verification of their recorded SOA and NSEC data matched all
36 signature observations against the corresponding public keys. Run
`eeb7ffec-3e37-49e0-aa66-76447d2f94d2` used a modified working tree. Clean
run `2fefe313-f472-4450-bd8b-96e36ff08a34` recorded the IPv6 TCP EOF described
above. Clean run `40416fd2-bb30-4dfa-ba39-2a221ae1bd35` failed its held-TCP
gate. The replay checks record contents and labels. Resolver clock, outage
timing, live cache state, and continuity retain their own evidence requirements.

The [held-query analyzer](../../tools/flight-report.py) and probe extension now
run a separate fixture before the continuous publication trace. The shared native
script's fixed `flight` mode selects the same service/daemon-user profile and cleanup.
A Go development peer binds only `127.0.0.1:15554` inside the guest, withholds replies
for unique `qN.tcp4.flight.test` / `qN.tcp6.flight.test` names, then sends a synthetic
unsigned A answer with zero TTL after release. A private forwarding zone with
`forward-first: no` and a namespace-specific insecure setting confines this corpus;
this slice makes no DNSSEC claim. The preceding signed security suite stays separate.

There are eight trials per IPv4/IPv6 TCP transport for each of four operations:
baseline status, ordinary reload, cache-preserving reload, and addition of a unique
local record outside the held name. The controller waits for a matching upstream
receipt, checks the client has not completed, runs the native command, then releases
the reply. Reload acknowledgement can precede reinitialization: for both reload
methods, keep the peer blocked until a new native service-start log entry and a
successful status query are observed. Retain that additional ordered barrier and
verify all 32 trial reload starts. Each client uses a fresh connection, a four-second operation deadline
and no retry. The peer caps matching upstream requests at 64 per trial, uses bounded
barrier waits and stops within the five-minute run bound. Resolver upstream retries
are retained separately in the raw upstream receipts; they are not client retries.
After every trial, check the same resolver PID/effective UID and an independent
healthy local answer. Cleanup verifies service/user removal and guest teardown.

Raw requests, held upstream receipts, response bytes, completion/release timestamps
and ordered controller barriers are retained in `flight.log`. The host rejects
missing coverage, mismatched names/IDs, forged success or incomplete barriers. It
reports characterization completion separately from continuity acceptance and
keeps every client error in `report.json`; any error prevents overall qualification.
Passing characterization can demonstrate an interruption. It does not convert
that interruption into a passed continuity gate. These fixtures measure controlled
loopback behavior under TCG, not real-network loss rates, production deadlines,
load or an adopted publication mechanism. Experimental `fast_reload` stays excluded.

The clean signed-source run at
`44e9246182e06841ea2db28f35cadec093230e29` completed all 64 held-query trials with
Unbound 1.26.1 on patched OpenBSD 7.9 AMD64 under TCG:

| Operation | IPv4 TCP trials / errors | IPv6 TCP trials / errors |
|---|---|---|
| Baseline status | 8 / 0 | 8 / 0 |
| Ordinary reload | 8 / 8 | 8 / 8 |
| Cache-preserving reload | 8 / 8 | 8 / 8 |
| Record-only addition | 8 / 0 | 8 / 0 |

Every interrupted query failed with `read-length: EOF`, before a DNS response frame
arrived. The native controller observed reinitialization before releasing the peer
reply, checked the unchanged resolver PID/effective UID, and verified a healthy local
answer after each trial. Baseline and record-only trials independently verified the
returned A record. These counts characterize deliberately held queries, not a normal
traffic failure rate. They establish that both reload paths can interrupt an in-flight
TCP query in this build/profile; the earlier single EOF was not specific to IPv6.

The retained timestamps also show whether the peer had released its held reply
when the client finished. Replay the finalized log offline with its recorded SHA-256.

```sh
.tools/venv/bin/python3 tools/flight-report.py "$run/flight.log" \
  f521ad419806131b0a2689230f592b28cac1ea5d9c13cdee3fb2a1c9bb615740
```

Across the two client transports, all 16 ordinary-reload EOFs were recorded
274–475 ms before release, and all 16 cache-preserving-reload EOFs were recorded
276–491 ms before release (rounded to the nearest millisecond). All 32 baseline
and record-only clients completed after release. The peer recorded one matching
upstream request per trial. These are timestamps from the probe in the same guest.
It timestamps release immediately before sending the held replies and timestamps
completion when the client has recorded its result. The comparison does not
identify when or why the resolver closed a connection.

The JSON receipt reports trial and error counts by operation and client transport,
upstream request counts, the number of errors before, at and after release, and
the minimum and maximum signed `completed - released` offsets in nanoseconds
across all trials in each group. A zero exit means replay completed. Read
`continuity_passed` for the separate outcome. A missing barrier, incompatible
request or wrong log digest produces no receipt.

The separate continuous publication trace in the same run passed 676 queries with
zero errors and all 49 native protocol/security/update postconditions passed. This
does not supersede the controlled failures: the overall native subset remains failed.
Authenticated patch/reboot, clean source identity, unchanged baseline and verified
owned-guest teardown all passed. Source-bound raw receipts preserve all 32 errors.

Record-only additions remain a candidate for further research, not an adopted
publication mechanism. Replacement/deletion, CNAME/wildcard collisions, multi-record
transitions and durable recovery need their own continuity evidence. Compare private
authoritative zone publication without resolver reload before selecting the M2
backend/apply model. Ordinary and cache-preserving reload cannot be assumed to meet
the uninterrupted-update requirement; cache retention alone cannot resolve that gap.

The next [authority fixture](../../tools/native/dns-authority.sh) runs in the shared
service script's fixed `authority` mode. It adds a synthetic unsigned `home.arpa`
primary zone and private Unix control socket to native NSD. Direct query listeners
remain guest loopback-only on port 15454. Unbound starts with a non-fallback stub to
that zone; only this namespace is marked insecure. It is not reloaded or reconfigured
during the comparison. The preceding signed security suite remains separate evidence.

Four direct NSD and four resolver client loops retain UDP/TCP IPv4/IPv6 queries
through 19 phases. `router.home.arpa` has zero TTL to keep the sampled path uncached.
The fixture rejects an invalid candidate before replacement, kills a separately
launched publisher before/after replacement and after reload/before acknowledgement,
restores old contents with a higher serial, deliberately bypasses validation to test
native rejection, repairs the file and repeats publication eight times. Native
`nsd-control reload` acknowledges queued work; observation requires the served serial
from an authoritative SOA reply plus independent A answers. Primary-zone `zonestatus`
in NSD 4.15.2 reports `state: primary` without a served serial. Retain its raw output
and the authoritative SOA replies; the host checks serial/data/AA provenance. The host verifies exact zone corpus,
published hashes, served serials, direct/resolver answers and every retained wire reply.
The resolver PID/configuration and one initial service-start receipt must remain
unchanged throughout. The retained partial results below failed; full characterization
remains pending.

The first clean authority attempt at signed commit
`ae996aa43b40fc4e078b53fe2f714c667852e9d5` stopped before the baseline publication
postcondition: its checker incorrectly expected a `served-serial` field for a primary
zone. The retained trace contains 1,357 queries with zero errors across all eight
streams, but no complete phase coverage, so it cannot qualify the authority slice.
Patch/reboot, source integrity, baseline integrity and owned guest teardown passed.
The corrected checker polls authoritative SOA instead and retains raw metadata/DNS
outputs, including the final polling outputs on failure. This is a fixture correction;
the failed attempt supplies no evidence of an NSD serving defect.

The corrected clean attempt at signed source commit
`4b6f2e63f648227cd02cbe00af58fe20d7e82990` reached the deliberate validation bypass.
Its first nine phases retained 1,140 queries with zero errors, including candidate
rejection, publisher death, reload, scoped cache reconciliation and restoration.
Reloading the malformed file then unloaded the primary zone: authoritative SOA
returned SERVFAIL with EDE 14, "Zone is configured but not loaded". The following
2,514 queries retained 2,498 SERVFAIL errors across all eight streams. This disproves
the fixture's old assumption that native rejection preserves the previous zone.
The run failed before repair; source/baseline integrity and owned teardown passed.
Do not treat successful reload acknowledgement as validation or assume NSD rolls
back malformed published state. Pre-publication native validation remains necessary.
The next repeat retains this fault explicitly, checks repair and further replacements,
and reports its errors separately from validated publication. Its all-phase continuity
result must remain failed, including the earlier held-query reload failures.

The clean outage/repair repeat at signed source commit
`153134303fb95626946ffafddada79ff55971655` retained 1,471 queries. The deliberate
malformed-zone/repair phase retained 97 SERVFAIL errors; the host must keep these
separate from subsequent valid-update errors. Validated repair and a scoped resolver
cache flush restored the SOA serial `2026100806` and both direct/resolver A answers.
Three subsequent replacements passed their file/serial/answer postconditions.

During the fourth subsequent replacement, Unbound returned 25 SERVFAIL replies:
six each over IPv4 UDP, IPv4 TCP and IPv6 UDP, and seven over IPv6 TCP. Direct NSD
queries in that phase retained zero errors, and the final authoritative SOA served
the expected new serial `2026100810`. The first failed resolver sample started at
`2026-10-08T22:58:48.12107684Z`; retained raw bytes prove RCODE 2 without answer data.
The resolver remained at its original PID/configuration, with one initial service
start. Teardown stopped it afterward. No FD-reduction, rate-limit rejection or
request-list exhaustion was reported. These observations do not identify the cause;
residual effects of the preceding fault and a fresh update without that fault still
need comparison and iterator/upstream diagnostics.

The run failed the resolver-answer postcondition before completing the remaining
five phase observations. It is incomplete characterization and failed continuity,
not a successful authority qualification. Protocol/security checks, authenticated
patch/reboot, clean source identity, unchanged baseline and owned guest teardown
passed. The earlier held-query failures remain independent retained evidence; those
experiments were not rerun after this authority failure. Next diagnose the direct/
resolver disagreement after repair before adopting a backend or apply mechanism.

Separate 120-second records prime positive, NXDOMAIN and NODATA resolver entries.
After NSD serves the new zone, retain both new direct-authority answers and stale
resolver answers, then use `flush_zone home.arpa` and verify reconciled replies.
Prefetch and serve-expired stay disabled. The three observations are publication,
authority service and resolver visibility; none implies an atomic switch across them.
AAAA and CNAME postconditions cover both paths and address families. Native logs,
zone inputs and cache replies are synthetic and remain ignored in the run directory.

The [authority analyzer](../../tools/authority-report.py) preserves query failures
separately from characterization completion and distinguishes the deliberate fault
phase from validated-publication errors. The full runner retains this result
before the earlier held-query reload experiment, whose errors still prevent overall
M1 qualification. This slice does not prove signed zone updating, negative-cache
expiry, wildcard/CNAME collision policy, multi-zone atomicity, durable product recovery,
held NSD TCP connection continuity, resource pressure, representative load or soak.
NSD's SSH launch FD limits are receipts only; they do not select a product service class.

Reports preserve exact OS/patch, binary digests, native version/build/modules,
raw-result digest and source identity. Every expected case must appear exactly
once and pass. A failed run retains its failure; a later pass uses a new directory.
Unverified source/image integrity or teardown prevents a passing report.

A separate supervisor owns the QEMU process group. Controller termination/EOF
initiates bounded TERM then KILL teardown and reaping. Run reports require proof
that the process group is gone. Force-killing the supervisor itself cannot provide
cleanup evidence; such an interrupted run must remain unqualified and its owned
process group must be inspected and removed before continuing.

## Limits and next evidence

Run the bounded paired SERVFAIL diagnosis separately with:

```sh
.tools/venv/bin/python tools/dns-lab.py --authority-diagnostic
```

This selector retains patch/reboot and protocol/security checks, then starts two
fresh NSD/Unbound state directories sequentially in the disposable guest. Both arms
warm the same cache names, publish serials 2 through 5, restore serial 6 with a
namespace flush and repeat eight valid updates. The second arm additionally reloads
the malformed zone before repair. Both start with verbosity 3 and `log-servfail`,
leaving the original short retry profile intact. Seventeen phases per arm retain
direct/resolver IPv4/IPv6 UDP/TCP samples and actual SOA/A observations; resolver
answer failure does not abort collection. Separate namespace and infrastructure
flushes follow the update sequence, with cache/statistics snapshots around them.

Raw PCAP captures IPv4 loopback UDP port 15454, including the fixed resolver stub
and direct UDP clients. Capture is capped at 15,000 packets; hitting the cap, truncation,
nonfixture traffic or native dropped packets invalidates the narrow comparison.
It does not capture direct IPv6/TCP traffic or qualify general packet analysis.
The host retains native logs, decoded PCAP, profile/hashes and every query error.
The deliberate outage still fails all-phase continuity. Complete characterization
and continuity acceptance are separate results. Earlier failed runs remain retained.
The historical publisher-death/held-query suite does not run under this diagnostic
selector. No production settings or repair policy follow from the comparison,
and logging overhead changes timing.

The first clean diagnostic attempt at signed commit
`c6c96f14c432814772487c60a6812f212b3e5eb4` used algorithm verbosity 4. Its fresh arm
completed all 17 phase observations and retained 8,994 queries, including 460 resolver
SERVFAIL replies. There was no malformed reload in this arm, so such a fault is not
required to produce the disagreement in this profile. Three native iterator errors
reported upstream timeouts, followed by storing an error response in message cache.
Capture contained 3,454 matched request/reply pairs, with no unmatched request/reply,
zero native kernel drops and maximum packet exchange of 43,458 microseconds. Every
captured router response had RCODE 0; this includes direct clients and the upstream
stub, and does not prove when Unbound consumed a socket reply. All direct query streams
retained zero errors. Resolver timers, response processing and instrumentation timing
still require comparison; do not infer that NSD failed to answer or identify a daemon
defect from the timeout log alone.

The native fixture rejected its 20,897,385-byte resolver log against the 16 MiB bound,
so the paired run remained failed and the second arm did not execute. Source/baseline
integrity, authenticated patch/reboot and owned teardown passed. The repeat lowers
diagnostic verbosity to 3 while retaining explicit SERVFAIL reasons and that volume
bound; this is an instrumentation change, not a relaxed stability gate. OpenBSD's
native capture uses DLT_LOOP value 12 with a network-order address-family header,
unlike portable value 108. The host parser now explicitly checks both formats and
matches requests/replies; the original raw PCAP is unchanged. See the
[OpenBSD BPF definitions](https://raw.githubusercontent.com/openbsd/src/master/sys/net/bpf.h).

The clean repeat at signed commit `08df4248d3016ca0e6524ace96ed490414a903b6`
completed both 17-phase arms on the same patched build. Its raw receipts are in
ignored run `c44d98bb-8a67-4f82-abc5-f74fc493948d`; the combined, hashed evidence
index is `.tools/m1-diagnostic-evidence.json`.

| Verbosity-3 arm | Continuous queries | Errors | Errors outside deliberate outage | Matched IPv4 UDP packet pairs |
|---|---:|---:|---:|---:|
| Fresh | 1,943 | 0 | 0 | 819 |
| Fault/repair | 1,923 | 126 | 0 | 706 |

The 126 fault/repair errors were SERVFAIL replies during the intentionally malformed
zone and repair interval: 59 direct NSD and 67 resolver replies, across all eight
streams. Repair and the subsequent eight valid replacements returned answers on all
transports; both validated-update continuity subgates passed for this short repeat.
The repaired arm logged an upstream SERVFAIL during the fault, rather than the
earlier timeout diagnosis. All-phase continuity and the overall run remain failed
because the deliberate outage is retained. The fresh arm's continuity passed only
within its recorded interval.

Both captures had zero kernel drops, no unmatched requests/replies and remained
below the capture cap. Maximum packet exchanges were 57,589 and 36,577 microseconds
respectively. The fresh capture contained 818 NOERROR and one priming NXDOMAIN reply;
the repaired capture contained 686 NOERROR, 19 SERVFAIL and one priming NXDOMAIN reply.
Resolver logs were 990,622 and 817,577 bytes, below the unchanged 16 MiB bound. Both
arms retained one resolver service start, unchanged PID/configuration and the matched
6144-FD service/user class. All 27 protocol/security checks, authenticated patch/reboot,
clean source/baseline integrity and owned process-group teardown passed.

The earlier verbosity-4 fresh failures form three clusters of 162, 147 and 151
queries, spanning approximately 5.25, 4.59 and 5.00 seconds. During each cluster's
interior, direct UDP queries continued, but the capture contained no further
RD-clear router queries from the controlled Unbound stub. Together with the native
error-cache messages and cache-hit counters, this is evidence that error caching
amplified three initial timeout decisions. It does not explain those decisions.
Unbound's [1.26.1 iterator source](https://raw.githubusercontent.com/NLnetLabs/unbound/release-1.26.1/iterator/iterator.c)
also contains error-response caching on this failure path.

The lower-verbosity repeat does not establish that logging caused the failures or
that they are fixed. Arms run sequentially with fresh daemon state in one TCG guest;
ordering, emulation scheduling and diagnostic overhead are not controlled performance
variables. The retained short retry profile sets `outbound-msg-retry: 1` and a 500 ms
maximum infrastructure retransmit timeout, whereas the [native configuration manual](https://man.openbsd.org/unbound.conf)
documents defaults of 5 and 120,000 ms. Next isolate retry/timer and
response-processing behavior with bounded, matched profiles and controlled upstream
delay/failure. Preserve the failed profiles and limits; changing timeouts is an
experiment until successful answers, bounded genuine failures and continuity are
verified. Earlier 25 SERVFAIL and held-TCP EOF findings remain unresolved acceptance
failures. No native backend or production retry profile is adopted.

Run the controlled retry matrix separately with:

```sh
.tools/venv/bin/python tools/dns-lab.py --retry-diagnostic
```

This selector retains the same authenticated patch/reboot and protocol/security
receipts. Four fresh daemon-state profiles independently compare outbound retry
counts 1/5 and maximum retransmit timeouts 500/2000 ms, with verbosity 3 and the
50 ms minimum unchanged. Each has 56 trials: two rounds of all four client transports
through immediate replies, 250/750 ms delays, a first-request drop, a silent peer,
unflushed recovery and flushed recovery. A fixed guest IPv4 UDP loopback peer records
receipt and actual reply writes independently of client results; delayed writes remain
recorded after an early SERVFAIL. Unique fixture names and cold namespace/infrastructure
resets isolate ordinary trials. Only the silent/recovery sequence reuses a name;
unflushed recovery retains both message and infrastructure state. Client/peer deadlines
are 12/14 seconds. Capture scope is port 15554 and `t01` through `t56` under the unsigned
`retry.test.` island; no upstream fallback or global DNSSEC bypass is introduced.

The [retry analyzer](../../tools/retry-report.py) checks exact trial/control/profile
coverage and raw wires, measured peer delays/drops, bounded resources and matched
peer-write/capture evidence. Complete characterization is distinct from query success;
the overall diagnostic run keeps deliberate errors and remains unqualified. This
selector does not rerun authority publication or held
TCP reload trials, measure error rates or resolve the earlier timing disagreement.

The first clean matrix attempt at `ef4cc3eb8b4b8b126c58e282af420a765e34aeb2`
completed 56 native trials in its first profile, but host analysis rejected the
comparison: only the first two queries reached the peer, while the remaining 54
returned SERVFAIL without upstream traffic. Only two request/reply pairs were captured.
The repeat must retain this failure; later profiles did not execute. All native
protocol/security, patch/reboot, source/baseline and owned teardown receipts passed.

The fixture's `flush_infra 127.0.0.1` acknowledged a command without establishing a
cold high-port peer. The [1.26.1 control source](https://raw.githubusercontent.com/NLnetLabs/unbound/release-1.26.1/daemon/remote.c)
parses IP-only flushes using port 53 and compares the complete socket address against
the infrastructure key; this fixture uses port 15554. The corrected fixture flushes
all infrastructure entries in its disposable resolver and requires an empty native
`dump_infra` after each reset. Before/after snapshots remain raw evidence. This also
limits interpretation of the earlier authority diagnostic's IP-only flush at port
15454: its acknowledged flush is not proof that the relevant entry was cleared.
No live or product-wide cache-reset policy follows from this fixture correction.

The corrected-reset attempt at `4ccd215fa560f1175964052cd9b0ebfc962e5570`
observed all 48 empty infrastructure resets and completed its first 56-trial profile:
24 answers succeeded, and 32 SERVFAIL replies covered delayed-750, first-drop,
silent-peer and unflushed-recovery trials. All immediate, 250 ms delay and flushed
recovery trials succeeded. Host analysis still rejected characterization because
the capture omitted the final flushed-recovery request/reply pair: 47 of 48 peer
requests and 31 of 32 writes were captured, despite zero kernel drops. Later profiles
did not execute; the source/baseline, patch/reboot and owned teardown receipts passed.
The fixture now allows a bounded two-second quiet interval for native BPF buffering
before stopping tcpdump, while retaining exact peer/capture matching. This attempt
remains failed evidence, not an accepted profile comparison.

The drain repeat at `5cf5628eda884c83ac9191371d5ab2bdc314c4b8` captured all
48 peer requests and all 32 writes, with all 48 cold resets observed. It still failed
the host analyzer's unqualified assumption that capture must occur within 1 ms of a
completed send syscall: one capture timestamp followed the peer-write timestamp by
1,106 microseconds. Packet delay and exact bytes matched. Kernel capture/delivery
and syscall completion are distinct observations; no wall-clock synchronization or
cross-clock skew budget was established. The analyzer now retains these offsets as
data while continuing to require exact packet bytes and the requested delay within
the capture's own timestamps. The original report remains failed. Native profiles
will all be collected before host analysis, so a later rejection retains every raw
arm while still failing characterization and acceptance. Neither this instrumentation
correction nor a post-hoc analysis clears a
failed native receipt or establishes the earlier resolver timeout cause.

The clean native matrix at `61a18ae014bf4a405fda8699f2afc409f3c46e46`
collected all four profiles: 224 client trials and 192 observed empty infrastructure
resets. All 11 protocol and 16 security cases, authenticated patch/reboot, native
helper cleanup, unchanged source/baseline and owned guest teardown receipts passed.
Each profile retained one initial resolver start, unchanged configuration/PID and
the matched 6144-descriptor service class. Every peer write matched captured bytes;
all four captures reported zero kernel drops. These are bounded fixture receipts,
not load or continuity acceptance.

The original host pipeline failed while analyzing the fourth profile: Go encoded
zero bytes from a timed-out UDP read as an empty base64 string, which the analyzer
rejected as an invalid DNS wire. A host-only correction accepts that representation
as a transport error when the UDP query already reports an error and no answer.
A regression requires that it remain a failure and fail the bounded-SERVFAIL gate.
Separate post-hoc analysis completes all four characterizations without rewriting
the original failed report or rerunning native code.

Each table cell covers eight trials (two per client transport). All profiles answered
every immediate, 250 ms delay and flushed-recovery trial. All unflushed recoveries
returned SERVFAIL without a new peer request; both message and infrastructure state
were retained, so this does not isolate a single cache's responsibility.

| Outbound retries | Maximum RTT (ms) | 750 ms delay | First request dropped | Silent peer |
|---|---|---|---|---|
| 1 | 500 | 8 SERVFAIL | 8 SERVFAIL | 8 SERVFAIL, about 0.39 seconds |
| 5 | 500 | 8 SERVFAIL | 8 SERVFAIL | 8 SERVFAIL, about 0.39 seconds |
| 1 | 2000 | 8 SERVFAIL | 8 SERVFAIL | 8 SERVFAIL, about 0.39 seconds |
| 5 | 2000 | 4 TCP answers; 4 UDP timeouts | 8 answers | 4 TCP SERVFAIL, about 2.68 seconds; 4 UDP timeouts |

The combined 5/2000 profile recovered first-request loss in roughly 0.39 seconds.
Its delayed TCP answers arrived in 1.91-2.68 seconds; all eight UDP timeouts across
the delayed/silent scenarios exhausted the 12-second client deadline. Overall,
108 queries answered successfully and 116 failed: 108 SERVFAIL replies and eight
UDP transport timeouts. Deliberate silent-peer failures remain in these totals.
The combined profile fails the requirement that every silent-peer trial receive a
bounded SERVFAIL. Increasing either setting alone did not recover first-request
loss or the 750 ms delay in this small matrix; this is observed behavior, not a
recommendation or a measured failure rate.

The [native configuration manual](https://man.openbsd.org/unbound.conf#discard-timeout:)
documents a default 1900 ms `discard-timeout`: expired UDP replies are dropped while
recursion continues, whereas an open stream can still receive its reply. This is a
candidate explanation for the transport split, inferred from the documented default
and observed durations. This run did not record the actual native option or capture
client-facing port 15353, so it does not prove that mechanism. Those missing receipts
motivate the following matched comparison before revisiting the private NSD update
disagreement with the established controls.
No production retry profile, backend adoption or resolution of earlier SERVFAIL/TCP
EOF findings follows from this matrix. The ignored evidence bundle keeps native
source hashes separate from later host-analysis source hashes and retains all three
earlier failed attempts.

The next bounded comparison is available separately:

```sh
.tools/venv/bin/python tools/dns-lab.py --udp-discard-diagnostic
```

Two fresh 56-trial arms retain five outbound retries, a 2000 ms maximum RTT and
the same peer, delays, loss and cache/reset controls. The first requires actual
native defaults of 1900 ms `discard-timeout` and 376 ms `unknown-server-time-limit`;
the second changes only the discard deadline to 5000 ms. Protection is never
disabled. A second owned tcpdump records client UDP port 15353 on both loopback
address families. The [bounded client parser](../../tools/client-udp-capture.py)
accepts only unfragmented loopback IPv4 UDP and OpenBSD IPv6 UDP without extension
headers, and the analyzer matches all requests/replies to exact synthetic probe
bytes and ports. Both captures require zero native drops and the same bounded drain.
TCP raw client results remain in the probe; TCP packet reassembly is outside this
capture's scope. A captured reply cannot erase a transport error.

The clean native run at `cb367966c17c40d8fbcb63d90d3b2930c0bc646b`
completed both arms on patched OpenBSD 7.9 AMD64 / Unbound 1.26.1, retaining 112
queries and 96 independently observed empty infrastructure resets. Both verified
the actual 376 ms initial timeout and their declared discard deadlines. Each had
one initial resolver start and unchanged configuration/PID/service-class receipts;
all 27 protocol/security cases, authenticated patch/reboot, source/baseline and
owned cleanup/guest teardown checks passed. Every upstream request and peer write
matched its capture, with 99 requests and 67 replies per arm. Both upstream and
client captures reported zero native kernel drops.

| Native discard deadline | 750 ms delay, eight trials | Silent peer, eight trials | IPv4/IPv6 client UDP capture |
|---|---|---|---|
| Default 1900 ms | Four TCP answers, four UDP timeouts | Four TCP SERVFAIL, four UDP timeouts | 28 requests; 20 replies; eight unanswered |
| Bounded 5000 ms | Eight answers, 1.91-2.69 seconds | Eight SERVFAIL, 2.68-2.69 seconds | 28 requests; 28 replies; none unanswered |

Both arms answered all immediate, 250 ms delay, first-request loss and flushed
recovery queries. Both retained eight unflushed-recovery SERVFAIL replies without
a new peer request; message and infrastructure state were retained together.
The default arm's eight UDP timeouts exhausted the 12-second client deadline,
and no reply for any of those queries appeared in client capture. The longer
deadline arm had no transport errors and passed the all-transport bounded silent-peer
SERVFAIL check. Its only 16 errors were deliberately retained silent-peer and
unflushed-recovery SERVFAIL replies. Across both arms, 76 queries succeeded and
36 failed (28 SERVFAIL, eight UDP timeouts); the original overall report remains
failed, with every error preserved.

Changing only the discard deadline removed the UDP split while matching the peer
request/reply counts. The actual option receipts and missing default-arm client
replies strongly support the documented reply-discard behavior in this fixture.
The [1.26.1 reply-processing source](https://raw.githubusercontent.com/NLnetLabs/unbound/release-1.26.1/services/mesh.c)
also checks the age of UDP replies against this deadline while allowing open stream
replies. The [logging levels](https://raw.githubusercontent.com/NLnetLabs/unbound/release-1.26.1/util/log.h)
place the branch's algorithm-level discard log at verbosity 4, above this run's 3;
these receipts do not prove execution of that specific code branch. Two sequential
fresh arms under TCG/diagnostic overhead do not establish failure rates or production
timing, and the 5000 ms deadline is an experiment, not an adopted default. The ignored
evidence bundle binds both raw captures and analyses to the clean native source and
retains the earlier reports unchanged.

Next revisit the original private NSD/update disagreement with matched controls,
explicit native timeout receipts and the established cold-infrastructure/capture
checks. Confirm behavior beyond this small sequential comparison before adopting
any timeout policy. Earlier resolver SERVFAIL and held-TCP EOF findings, full M1
qualification and personal-use acceptance remain unresolved.

Return to private-zone publication with a separate matched comparison:

```sh
.tools/venv/bin/python tools/dns-lab.py --authority-timing-diagnostic
```

Four fresh daemon states compare the short 1-retry/500 ms maximum-RTT/1900 ms
discard profile and bounded 5-retry/2000 ms maximum-RTT/5000 ms discard profile,
each with and without malformed NSD reload/repair. Each records the actual 376 ms
initial timeout and holds verbosity 3 and the two-second client deadline unchanged.
The same 17 phases retain serial history, eight valid later replacements and all
eight direct/resolver UDP/TCP IPv4/IPv6 streams. Infrastructure is cleared and
observed empty before cache priming; publication history is then retained. The
final all-entry flush replaces the ineffective high-port IP-only intervention,
with before/after snapshots. Queries may repopulate this final snapshot, so the
analyzer reports its state rather than claiming every active query started cold.
The existing IPv4 UDP NSD capture retains a two-second drain and zero-loss receipts;
this comparison does not capture client-facing UDP or reassemble TCP. All native
arms are collected before analysis.

The clean native comparison at `a636d2f1bc3a14923cdc00d20d6946a956068a82`
completed all four arms: 68 phase observations and 5,638 continuous queries. All
eight streams had at least eight samples in every phase. Native option receipts
matched both declared profiles, with a 376 ms initial timeout throughout. Each arm
retained an unchanged resolver configuration/PID and NSD master PID, one initial
resolver start and the matched 6144-descriptor service class. All 27 baseline
protocol/security cases, authenticated patch/reboot, unchanged source/baseline and
owned fixture cleanup/guest teardown receipts passed.

| Timing profile / state | Queries | Errors | Errors outside injected fault | Capture pairs / longest exchange |
|---|---|---|---|---|
| Short / fresh | 1,459 | 0 | 0 | 602 / 47.581 ms |
| Short / repaired | 1,405 | 88 SERVFAIL | 0 | 550 / 17.329 ms |
| Bounded / fresh | 1,405 | 0 | 0 | 537 / 31.412 ms |
| Bounded / repaired | 1,369 | 96 SERVFAIL | 0 | 547 / 23.436 ms |

Both repaired arms retained malformed-zone unloading and repair; every error was
confined to the deliberately retained fault/repair interval. All later validated
replacements had zero errors in both profiles. The combined 184 SERVFAIL replies
remain failures in the original overall report; no transport errors were observed.
All 2,236 captured request/reply pairs matched, with no unanswered requests, unmatched
replies or native kernel capture drops. Captured exchange durations describe these
packets under TCG, not accepted resolver latency or representative performance.

Every initial infrastructure reset had an empty native snapshot before cache priming.
During the final all-entry flush, both fresh arms had already repopulated the snapshot,
while both repaired arms happened to remain empty. Those are concurrent observations;
only the initial barrier proves cold state. Resolver logs stayed below 0.71 MB per
arm and the 16 MiB bound. The ignored evidence bundle separately hashes the complete
raw reports, captures, native source and earlier failure evidence.

This repeat does not demonstrate an advantage for the longer profile: the short
profile also had no valid-update errors. The earlier 25 unexpected SERVFAIL replies
and the separate 460-error diagnostic run remain unexplained. Combined settings,
sequential arms, limited duration and verbosity 3 cannot establish timer causation
or erase results obtained with other histories/diagnostic overhead. Next obtain a
bounded reproduction with correlated native timeout decisions and controlled
instrumentation/timer effects and extend the subsequent partial-frame NSD connection
results to admitted queries and publication collision/recovery evidence before
selecting the M2 backend. No production settings,
full M1, load/soak, uninterrupted publication or personal-use acceptance follows.

This slice does not qualify public recursion/root trust, rollover/DS mismatch,
separate VM/client network ACLs, slow/black-holed upstreams, cache expiry or negative
cache expiry, encrypted forwarding, product management continuity, full publication recovery,
durable acknowledged state across reboot, resource pressure or soak. The patched
reboot is an OS/build receipt, not the later appliance's REBOOT-01 acceptance.
Load and soak budgets remain proposed. No filtering, DHCP, UI, complete M1
qualification or personal-use approval follows from this functional subset.

The first inspected image reports patches 001 through 014 and Unbound 1.24.2.
On 2026-10-08, [OpenBSD 7.9 errata](https://www.openbsd.org/errata79.html)
listed patches through 034, including 023 updating Unbound to 1.26.1. This image
is an obsolete bootstrap image. Every current run authenticates/applies the pinned
patch set and reboots before qualification experiments. Patch currency is dated;
new errata require reviewed pins and affected native tests. The official mirror's
signed manifest and the native installed list are retained in each run's evidence.

Primary references: [QEMU networking](https://www.qemu.org/docs/master/system/qemu-manpage.html),
[Unbound configuration](https://man.openbsd.org/unbound.conf),
[native control](https://man.openbsd.org/unbound-control),
[service framework](https://man.openbsd.org/rc.subr),
[login classes](https://man.openbsd.org/login.conf), [open files](https://man.openbsd.org/fstat),
[dig](https://man.openbsd.org/dig), [syspatch](https://man.openbsd.org/syspatch),
[NSD configuration](https://man.openbsd.org/nsd.conf),
[DNSSEC RR formats](https://www.rfc-editor.org/rfc/rfc4034),
[Ed25519 DNSSEC](https://www.rfc-editor.org/rfc/rfc8080).

## Held NSD connections and publication recovery

Run `.tools/venv/bin/python3 tools/dns-lab.py --nsd-held` for the bounded,
source-bound 96-trial extension. Each IPv4/IPv6 TCP connection first completes a
query, then holds a partial next frame while the owned publisher runs status,
validated reload, preparation death, published-before-reload death, lost-acknowledgement
death or candidate rejection. Recovery observes disk contents and a fresh SOA/A
generation before releasing the frame; another connection checks the new generation.
No query retry can mask a held connection error. Old connection answers remain
separate from fresh serving state. This tests partial-request connection survival;
a complete query is not admitted until after the control/recovery barrier. This
does not clear earlier resolver failures, select NSD or establish production
publication, load or stability acceptance. The configured
TCP timeout is a bounded research setting; see the
[upstream option documentation](https://nsd.docs.nlnetlabs.nl/en/latest/manpages/nsd.conf.html).

The clean native run at `8f776dd2fde5154a0dcb4cc9eeccd03f28b246d3` completed
96 trials, 192 disk/served/recovery observations, 48 killed-and-reaped publishers
and 16 rejected candidates. It used patched OpenBSD 7.9 AMD64, NSD 4.15.2 and
Unbound 1.26.1 in run `fabbc894-b0c3-4074-befb-596106ed3cfd`. The native
15-second TCP timeout receipt, configuration hashes, unchanged NSD master/resolver
PIDs and one resolver initialization were retained. All 27 baseline protocol/security
cases, authenticated 34-patch installation/reboot, unchanged source/image, guest
cleanup and owned QEMU teardown passed; the process group was independently absent.

| Operation through recovery | Held trials | Held EOF | Fresh connection errors |
|---|---|---|---|
| Status baseline | 16 | 0 | 0 |
| Validated publication/reload | 16 | 16 | 0 |
| Prepared publisher killed, then publication/reload | 16 | 16 | 0 |
| File published, publisher killed, then reload | 16 | 16 | 0 |
| Reload observed, publisher killed before acknowledgement, then reconciliation reload | 16 | 16 | 0 |
| Candidate rejected before publication | 16 | 0 | 0 |

Each operation has eight trials per IPv4/IPv6 TCP transport. Every trial involving
reload returned `read-length: EOF` on the previously accepted connection: 64 errors
in all. The 32 baseline/rejection trials succeeded. Every warm response and every
fresh recovery response matched the expected authoritative A value. There were no
successful held replies carrying the previous A value after publication in this run.
All cut trials include a reload during publication or recovery; they cannot isolate
the effect of killing the publisher without a subsequent reload. Closure is discovered
after release and is not a timestamp of the native FIN. This fixture has no TCP packet
capture and does not test a complete request already admitted by NSD, XFR, concurrent
publication, signed-zone mutation, durable journal recovery or load/soak.

The original host pipeline stopped after collection on `missing bounded NSD TCP
timeout`: OpenBSD's append emitted `tcp-timeout: 15` and `username` on one line,
which native NSD accepted and independently reported as 15. The host checker had
assumed one option per line. The host-only correction at
`d9a0af3004e21fa7e675d885660f6b816d501026` checks the exact option/value and file
hash while accepting this native layout. A regression retains timeout/duplicate/hash
rejection. Separate `nsd-held-host-analysis.json` completes characterization with
64 EOF failures; it does not overwrite or turn the original failed report into a pass.
No native source was edited during execution and no native rerun is claimed.

The ignored `.tools/m1-nsd-held-evidence.json` independently hashes the original
report, raw 0.486 MB trace, separate host analysis, native source/configuration
receipts, local verification and earlier failure bundles. Verification includes
70 Python tests, Go/race checks, a five-second authoritative-answer fuzz run
(237,383 executions) and 100,000 bounded host response mutations. These results
keep partial-request connection continuity failed. The earlier Unbound reload EOF
and unexplained private-stub SERVFAIL findings remain open. Next characterize
record collisions/replacement, admitted full-query behavior and correlated timeout
decisions before adopting the M2 backend/apply design. No personal-use acceptance
or production configuration follows.

The [2026-10-09 release-pinned source review](../research/nsd-tcp-drain.md)
identifies a worker retirement path consistent with the partial-next-request EOFs:
it stops further queries on a used connection while allowing current response writes
to drain with shorter timers. This is an inference, not a traced native cause. The
review proposed bounded worker/socket evidence for complete queries with unfinished
answers. That source review added no native run. All original
connection failures, recovery observations and unresolved resolver failures remain.

Run `.tools/venv/bin/python3 tools/dns-lab.py --nsd-cap` for the first owned-worker
TCP instrumentation capability. This runs two status-only exchanges against a
synthetic 2,000-address AAAA RRset while client reads pause. The report distinguishes
processed queries with unfinished responses from server responses already completed
or writes with ambiguous barrier timing. This selector does not execute the proposed
48-trial publication matrix or clear previous EOF/SERVFAIL findings.

## Owned NSD TCP capability findings

The 2026-10-09 run `bd375219-d91a-4ec3-add7-d35db9923cd9` used clean, signed
execution commit `cc635a08e0de1c4c9e7482dd826734d0161c6bb3`, tree
`9b56ec31267c045e6898cda4619513a2765d63c1`. Patched OpenBSD 7.9 AMD64,
NSD 4.15.2 and Unbound 1.26.1 completed all 11 protocol and 16 security cases.
Native status trials, fresh SOA/A checks, trace clearing and fixture cleanup completed.
The overall original report remains **failed**: both legacy TCP sysctl lookups emitted
invalid-name diagnostics with empty values and exit 0, which the original host checker
rejected. Do not replace that report or treat missing settings as observed values.

Separate host-only analysis at signed commit
`4525e5324f23c980d9fe95b334d333d2d408d7b9` recognizes this exact diagnostic/exit/value
combination as unavailable. Empty values without those diagnostics still fail.
It validates the original ownership, hashes, barriers, complete RRsets and trace,
with no native execution source changes or new guest run. Both server socket buffer
sizes remain unobserved; measured client receive buffers were 1,024 bytes.

| Observation | TCP IPv4 | TCP IPv6 |
| --- | --- | --- |
| Complete request consumed before barrier | Yes | Yes |
| Response frame bytes | 56,034 | 56,034 |
| Successful server write bytes before barrier | 32,744 | 32,744 |
| Bytes remaining at barrier | 23,290 | 23,290 |
| Complete 2,000-record answer after release | Generation 1 | Generation 1 |
| Accepted/closed descriptor lifetime | FD 18, generation 1 | FD 18, generation 2 |

The trace contains 352 decoded syscall/I/O records from one owned worker PID 3177
and one observed thread. Its launched xfrd PID 12707 owns main PID 50800, which
owns the worker; before/after ancestry matches. Each displayed write fragment matches
its client frame. No write spans a barrier. The binary is 142,552 bytes, SHA-256
`e4c954c181fb200b909ec4128bc3b2991fec96a0956b1e07572c889ac9b5cd73`;
decoded text SHA-256 is
`82c0a2ea9e6fddadd498b286b845e6c5f399ae0efdd06504756444a22280953b`.
Owned tracing flags were zero before/after, the worker disappeared during cleanup,
and guest process group 90693 was independently verified absent. The baseline image
and execution inputs were unchanged.

All four attempts and original reports remain in ignored local evidence:

| Run | Execution commit | Original outcome |
| --- | --- | --- |
| `ed3b0d18-8077-4529-b8d6-7f377d5b10ef` | `488eeb1425bcec7153753e63303ac1d00bcc10bc` | Failed before tracing: launched process is xfrd, not the worker's direct parent. |
| `03785713-668d-4522-afb4-2a2abe16828f` | `7f41b89a03f0050bd7706bbc27611165dcc5bb9c` | Failed before tracing: padded native line count compared as a string. |
| `0275893c-5e3b-44ba-9e32-0522553c5791` | `907b5339ff792711030963c28e05ac7b76018b3d` | Native collection completed; host rejected empty legacy sysctl values without structured diagnostics. |
| `bd375219-d91a-4ec3-add7-d35db9923cd9` | `cc635a08e0de1c4c9e7482dd826734d0161c6bb3` | Native collection completed; host rejected empty sysctl values despite retained exit/diagnostic receipts. Separate host-only analysis described above. |

Every attempt has verified supervisor teardown and independently absent guest process
groups. Failure bundles are `.tools/nsd-cap-failed-attempt.json`,
`.tools/nsd-cap-second-failed-attempt.json`, `.tools/nsd-cap-third-failed-attempt.json`
and `.tools/nsd-cap-fourth-failed-attempt.json`; their SHA-256 digests are respectively
`e43a0ae4691e9747d8b397d9d703f25c757cd792bb101dec7cc0202a6e1521cd`,
`9d4e55eb04a916b1038766dd5361848c4c96cf1a3819759e67f809488f51cd23`,
`47a7406204d3fca482288436f53df5abeb1a8effd6850feb07fae54170f416c0` and
`46165bc5a0f3b38f9d2798a6cd12480836adaf42abb5d102dc83ab44958ebb9f`.
The source-bound separate analysis is `.tools/nsd-cap-host-analysis-4525e532.json`.
Raw reports, traces and generated credentials stay ignored; only synthetic findings
and sanitized source identities belong in review.

These observations establish the status-only instrumentation and admission coverage
in separate host analysis. They do not turn the original runner reports into passing
runs. The 48-trial publication matrix remains unimplemented; response draining during
reload, rejection and publisher interruption is still unqualified. Tracing overhead,
the 15-second fixture timeout, two sequential trials and loopback transport prevent
performance, load, soak, production-default or personal-use acceptance. All previous
64 partial-next-request EOFs and unresolved Unbound EOF/SERVFAIL findings remain.

## NSD publication and drain research

The next NSD research selector is `.tools/venv/bin/python3 tools/dns-lab.py --nsd-drain`.
It implements 48 fresh-instance status/publication/rejection trials, four per TCP
IPv4/IPv6 transport for prompt and five-second delayed reads. Complete server request
reads and unfinished successful response progress are required at the acknowledged
pre-control barrier; completed responses and ambiguous writes do not qualify admission.
Held old-generation answers, new disk/served state, partial errors and independent
fresh TCP recovery remain separate. The per-trial trace and aggregate/sequence bounds
are in the [EDD](../milestones/M1/EDD.md) and [Test Design](../milestones/M1/TDD.md).

The clean signed execution `a373b8d2e8908304a73c58fd5d070286fac2b265`, tree
`6e3ff75e6c041cc68a2ab115810c66a9123a3bf1`, collected all 48 trials on
2026-10-10 in run `55ce95bc-d3f4-4db8-900d-14a293f2ec91`. The disposable
OpenBSD 7.9 AMD64 guest had 34 authenticated patches and a verified reboot,
NSD 4.15.2 and Unbound 1.26.1; QEMU 11.1.1 used TCG, two CPUs and 2 GiB RAM.
Native trial, login-class and cleanup postconditions passed, as did 11 protocol
and 16 security cases. Source and baseline image remained unchanged. The
supervisor verified teardown without escalation and its process group was
independently absent. A read-only SSH progress observation near trial 48 adds
incidental observation load; timing is fixture evidence rather than a benchmark.

The original overall report remains **FAILED**: its host checker expected the
literal bad address token, but native `nsd-checkzone` reports `Invalid address in A`
and the candidate's path/line instead. All binary/decoded traces were retained
before analysis. The ignored failure bundle `.tools/nsd-drain-failed-attempt.json`
has SHA-256 `a3f951c3d9d73150dc5c97f1cc913550a5be2cc9647cf56e5325274d1235d2dc`.
Signed host-only correction `96c601a42f1758cc794ee75993e7d49b1f283b31`, tree
`5919a1bb5d7f540aaa53c0772464a1a837dbd2b6`, validates the exact diagnostic,
matching synthetic candidate path, line 6, A type, error count and checker identity.
Regressions reject missing/mismatched diagnostics. Execution inputs are unchanged;
there was no native rerun and the original report was not rewritten.
Separate `.tools/nsd-drain-host-analysis.json`, SHA-256
`94925b474615e3be80679d3d890eadd0403352c28f99da1c060de42befdcd026`, binds
that analysis to both source identities and the retained native log.

Separate analysis validates every exact request read and accepted socket lifetime.
All 48 barriers had 32,744 of 56,034 response bytes successfully written, with
unambiguous unfinished response progress. Every held answer contains the complete
2,000-record old-generation RRset, with **zero client errors**. All 48 independent
fresh TCP recoveries and 96 before/after SOA/A pairs match their expected generation;
all 16 publications serve generation 2 while held answers retain generation 1.
All 48 lifetimes have explicit successful close returns; the 16 retired publication
workers were absent after trace collection, and the other 32 had tracing cleared.
Collected binary plus decoded traces total 4,394,629 bytes, below the aggregate bound.
Prompt publication admission/continuity and status/rejection controls pass this
separate analysis; original report failure and earlier findings remain retained.

Five-second delayed reads also had zero errors. Actual observation-to-release
intervals were 5.051–5.072 seconds, but in all eight delayed publications the last
successful server write completed **2.387–2.619 seconds before release**. Queued
response bytes can remain readable after server writes complete; a client read
pause does not keep server writes unfinished throughout that pause. This slice
therefore establishes admission at the initial barrier and successful old-generation
delivery across these publications, not a five-second blocked-write survival bound
or guaranteed drain deadline. The measured client receive buffer was 1,024 bytes;
server socket buffers remain unobserved. Trace overhead and sequential fresh NSD
instances limit inference to this loopback fixture with a 15-second configured timeout.
Concurrency, sustained pressure, load/soak, production defaults and backend adoption
remain pending. The earlier 64 partial-frame EOFs and 25/460 unexpected resolver
SERVFAIL findings remain unresolved; no M1 or personal-use acceptance is implied.

## Record collisions and replacement recovery

Run `.tools/venv/bin/python3 tools/dns-lab.py --record-collisions` for the bounded
21-phase extension. Twelve candidate validation results leave the working file
unchanged, including candidates that the native tool accepts. Six validated
generations and three publisher crash cuts exercise address/CNAME replacement,
wildcard removal/restoration and file/served drift. A fixed resolver stub and
explicit namespace flushes isolate serving postconditions. Eight continuous
sentinel streams retain all failures; 432 typed dig observations independently
check record semantics, including wildcard suppression and closest-encloser misses.
The question, answer/provenance/counts and negative SOA serial are checked rather
than accepting a command exit or empty output. This does not adopt an
import/validation policy or qualify concurrent/durable product
recovery, signed updates, load or personal use. Semantic references:
[RFC 1034](https://www.rfc-editor.org/rfc/rfc1034),
[RFC 4592](https://www.rfc-editor.org/rfc/rfc4592), and
[native zone checking](https://nsd.docs.nlnetlabs.nl/en/latest/manpages/nsd-checkzone.html).

The clean signed-source run at `7bc704ee2dd05d38cde6dbddf33c0f853de38e1f`
completed all 21 phases with 3,851 continuous queries and zero errors. All eight
direct/resolver IPv4/IPv6 UDP/TCP streams retained at least eight samples per phase.
All 432 typed observations passed: address RRsets changed to a CNAME and back,
wildcard removal produced NXDOMAIN, restoration as CNAME resolved to the declared
target, an existing AAAA-only owner suppressed A wildcard synthesis, and a name
below an existing empty branch remained NXDOMAIN. All six generations matched
their file hashes and fresh served SOA observations. The three killed-and-reaped
publishers retained preparation state, published-file/old-served drift and observed
reload without acknowledgement; reconciliation restored the expected record types.
These are deterministic process cuts, not durable transaction recovery.

| Candidate class | Native checker outcome | Published? |
|---|---|---|
| CNAME with A, AAAA or TXT | Rejected all three | No |
| Multiple CNAME targets, apex CNAME, mixed-case collision, wildcard collision | Rejected all four | No |
| Invalid A address, foreign owner | Rejected both | No |
| Duplicate identical A records | Accepted | No |
| Mixed TTLs in an A RRset | Accepted with TTL mismatch warning | No |
| CNAME cycle within the zone | Accepted without a warning | No |

The working file and served generation stayed unchanged during all twelve
classifications. Native validation correctly rejected the tested record conflicts,
but acceptance does not prove loop-free alias resolution or define a consistent
TTL/duplicate policy. Those are subsequent semantic policy decisions. The accepted
cycle and TTL candidates were never served; this run does not establish their
resolver or normalization behavior. No production validator/apply design is adopted.

Run `590d8d87-fdfb-4dda-b926-67b7e13ba9be` used patched OpenBSD 7.9 AMD64,
NSD 4.15.2 and Unbound 1.26.1, with an unchanged fixed stub and one resolver
initialization. Native daemon PIDs/configuration hashes stayed unchanged. All
27 baseline protocol/security checks and authenticated installation of the dated
34-patch mirror/reboot passed. Source/image integrity, guest cleanup and owned
QEMU teardown passed; its process group was independently absent. The raw trace
was 1,215,622 bytes. Peak phase samples were 13 resolver FDs and 11,144 KiB RSS;
these observations do not establish transient peaks or load capacity.

The ignored `.tools/m1-record-collision-evidence.json` hashes the original passing
subset report, raw trace, transferred public corpus, all 27 source inputs, verification
and earlier failure bundles. Local verification passed 76 Python tests, Go checks,
repository/lint/security checks and the OpenBSD cross-build. The typed-output parser
completed 100,000 bounded mutations. Go probe sources are unchanged from the prior
race/fuzz-tested snapshot; their current checks pass. This successful short repeat
does not explain the earlier private-stub SERVFAIL findings or erase either daemon's
held TCP EOF results. Admitted-query behavior, correlated timeout diagnosis,
concurrent/durable publication, signed updates and load/soak remain outstanding
before backend adoption and personal-use acceptance.

## Matched logging comparison

Run the bounded logging diagnostic separately:

```sh
.tools/venv/bin/python3 tools/dns-lab.py --logging-diagnostic
```

Four fresh authority arms repeat the existing 17-phase valid-update sequence at
verbosity 3, 4, 4, 3. Each starts with verified empty infrastructure; retries,
timers, two-second clients, cache priming, corpus, namespace flushes and normal
file logging remain matched. No malformed reload is injected. Record actual
options, stable configuration/PIDs, all query failures, phase snapshots, native
timeout reasons, cache/statistics and zero-drop IPv4 UDP PCAP. Retain the 16 MiB
resolver-log bound during each phase and at completion. All native arms are
collected before host analysis. Report client exchange percentiles including
failed requests, log volume and capture timings as fixture measurements.

Reversing the pair order once reduces a simple first/second-arm confound. It does
not isolate file-write overhead from other algorithm-level diagnostic work,
control guest scheduling or prove when the resolver consumes a socket reply.
Earlier 25/460 unexpected SERVFAIL replies remain acceptance failures regardless
of this short comparison; no logging or retry policy is adopted.

The clean native run at signed source `3b95a9bf4ca36ca204dc97fa43f2bfc8e904c6a8`
completed all four arms in ignored run `5f293463-560b-46ee-a868-1fac696a61c4`.
The hashed evidence index is `.tools/m1-logging-evidence.json`; the original native
report passed this subset. All 68 phase observations, eight streams per phase,
four empty initial infrastructure snapshots and 27 baseline protocol/security
checks completed. Each arm retained a stable resolver configuration/PID, one
service start and actual matched timer/logging options. All 34 pinned patches,
signature verification, reboot, unchanged source/baseline and owned guest cleanup
passed; QEMU process group 95352 was independently absent after teardown.

| Ordered fresh arm | Continuous queries | Query / snapshot errors | Resolver log bytes | Matched IPv4 UDP pairs | Query observation span |
|---|---:|---:|---:|---:|---:|
| Verbosity 3, first | 1,764 | 0 / 0 | 934,526 | 771 | 27.50 s |
| Verbosity 4, first | 4,448 | 0 / 0 | 10,826,991 | 1,777 | 70.21 s |
| Verbosity 4, second | 4,378 | 0 / 0 | 10,622,698 | 1,776 | 66.90 s |
| Verbosity 3, second | 1,772 | 0 / 0 | 966,900 | 783 | 26.82 s |

The 12,362 queries retained zero transport/RCODE errors; all 272 direct/resolver
SOA/A snapshots returned NOERROR and no upstream timeout reason was logged.
All 5,107 captured pairs matched, with zero kernel drops or unmatched requests/
replies. Maximum observed packet exchange ranged from 26.82 to 49.49 ms. Every
captured router reply returned NOERROR; one priming NXDOMAIN appeared per arm.
Final active all-entry flush snapshots repopulated in three arms and were empty
in the second verbosity-4 arm; only the initial idle barriers prove cold state.
Sampled FD peaks were 14/14/13/12; peak resolver RSS was 11 MiB. These
measurements do not qualify load or resource capacity.

Verbosity 4 coincided with higher resolver median exchange times in both pair
orders: UDP medians 15.18-15.67 ms versus 8.53-10.07 ms, and TCP medians
20.24-21.33 ms versus 11.56-13.57 ms. Direct NSD TCP medians moved in the other
direction. The query observation windows and query counts also differed: the
observer waits for minimum phase coverage while the recorder continues querying.
Thus total log volume cannot be compared as equal offered work. Normalizing the
retained log by continuous query count gives roughly 2,426-2,434 bytes/query at
verbosity 4 and 530-546 at verbosity 3; priming, snapshots and controls also
contribute to those logs. The [1.26.1 logging source](https://raw.githubusercontent.com/NLnetLabs/unbound/release-1.26.1/util/log.c)
formats messages and writes them to the selected stream within the logging call.
This supports treating logging as part of the instrumented workload, without
identifying blocked file writes or a timer/scheduler cause.

A separate bounded review of the retained original failed trace found last logged
UDP timers of 134/50/50 ms preceding its three upstream timeout reasons.
These are observed per-request timers, not the configured 500 ms ceiling. The
ignored `.tools/m1-logging-historical-timers.json` retains line numbers and the
original trace hash. Second-resolution log times and absent unique pending/socket
correlation do not prove callback delay or socket consumption. The comparison did
not reproduce the earlier failure and does not resolve it. The next diagnostic
needs bounded correlation of owned resolver socket reads, timer callbacks and
file writes; base process tracing is a research candidate, not yet exercised.

`make verify` passed 80 Python tests plus repository, ShellCheck, secret, Go and
cross-build checks; 2,000 deterministic bounded trace mutations completed without
unexpected parser exceptions. Earlier successful/failing raw diagnostic analyses
were rechecked unchanged. Go probe sources still match the previously raced and
fuzzed native slice. Full M1 qualification, admitted-query behavior, backend
adoption and personal-use acceptance remain pending.


## Bounded resolver syscall tracing

```sh
.tools/venv/bin/python3 tools/dns-lab.py --syscall-diagnostic
```

This synthetic-only slice uses OpenBSD base [ktrace](https://man.openbsd.org/OpenBSD-7.9/ktrace.1)
and [kdump](https://man.openbsd.org/OpenBSD-7.9/kdump.1), attaching syscall/I/O
trace points only to the owned resolver PID. It starts after cache priming and
ends after the first replacement, or at the 100-poll/8 MiB guard. Polls sleep
0.1 seconds; scheduling can extend that interval, and an oversized trace fails.
All exits detach before daemon shutdown. The 17-phase fresh verbosity-4 sequence,
timer settings, clients and 16 MiB resolver-log gate remain in effect.

Retain private guest trace files, binary/base64, native decode and tool/PID/hash/
guard receipts. Accepted binary/decode bounds are 8/16 MiB. This selector permits
a 64 MiB host transport trace for the extra artifacts. Decode retains every PID;
128 bytes of each I/O are displayed, so incomplete payloads never prove exact DNS
read matches. Check syscall pairs and descriptor/return/byte agreement. Only
complete, successful reads with unique exact reply bytes on both sides correlate
with capture. Preserve ambiguous matches, incomplete edge calls and signed time
offsets. Observed socket reads and traced log writes do not reveal user-space
timer callback order or establish write blocking. Tracing changes the workload.
Prior failures and all stability/adoption gates remain.

The first clean attempt at signed source `708bd05afb2dea345aae4e0847fb7e33c7e979e0`
stopped after baseline/history-2: 246 queries had zero errors, but clearing tracing
by PID tried the absent default `ktrace.out` while recording used a private custom
file. This prevented completion and decoding. The failed original report, native
trace and 4,856,198-byte partial binary remain in ignored run
`5fb717c8-d72b-4a05-9b23-85f2f8d602a1`, indexed by
`.tools/m1-syscall-failed-attempt.json`. The partial binary was copied during
cleanup before daemon shutdown; it is not an accepted complete trace. Guest
teardown completed and process group 3248 was independently absent. The
[base command implementation](https://raw.githubusercontent.com/openbsd/src/master/usr.bin/ktrace/ktrace.c)
passes the selected/default file on clear operations. The signed correction
explicitly names the owned trace file on each PID-scoped clear, including cleanup;
it does not use a system-wide clear.

The clean repeat at signed source `9b6a4c9e2fa7095b5c6e0bc00a09d2865b1f026f`
completed all 17 phases in ignored run `60613d56-365f-4559-b328-1abd0113e5c2`.
The original report passed this subset; `.tools/m1-syscall-evidence.json` indexes
independently rechecked raw binary, native decode, packet capture, query observations
and source/teardown receipts. All 3,081 continuous queries and 68 SOA/A snapshots
had zero errors, with no logged upstream timeout. All 1,116 captured IPv4 UDP pairs
matched, with zero kernel drops and no unmatched request/reply; the maximum packet
exchange across the whole fixture was 99,182 microseconds. This includes direct
clients and untraced later traffic, not just the correlated read set.

The owned resolver PID 80365 was the only recorded process. Controller clearing
succeeded after the first replacement. The opening trace spans 2.972 seconds,
contains 29,552 records and 12,734 completed syscalls, and retains one initial
return and one terminal incomplete call at attachment/detachment boundaries.
The 2,738,317-byte binary and 2,897,516-byte native decode passed their bounds and
hashes; native decoding and guard logs were empty. The resolver log remained
6,415,548 bytes, below its unchanged 16 MiB bound. Configuration/PID, single service
start, matching launch/user FD class and initial empty infrastructure stayed valid.
Final active infrastructure repopulation was retained rather than called cold.

Thirty-three uniquely captured reply datagrams matched completed resolver reads,
with no ambiguous match. Capture-to-read I/O offsets ranged from 205 to 22,970
microseconds: median 468, p95 7,324, p99 22,970; no negative offset was observed.
The [kernel socket source](https://raw.githubusercontent.com/openbsd/src/master/sys/kern/uipc_syscalls.c)
records read I/O after receiving bytes; the checked successful syscall returns
provide further evidence of delivery. The native decode displays microsecond
truncations of trace timestamps; these offsets are instrumented observations,
not an untraced latency promise or a bound on later callback processing.

The trace also retained 33 logged UDP timer values between 50 and 164 ms and
3,780 completed stderr writes. Write-call durations were median 37 microseconds,
p95 103, p99 362 and maximum 2,018. These durations include kernel tracing and
emulation; they do not isolate disk latency or identify blocked writes. Sampled
resolver FD peak was 13 and RSS about 11 MiB. No resource/load qualification follows.
No upstream timeout was reproduced, so the earlier 25/460 SERVFAIL decisions
remain unexplained. This proves the bounded tracing/correlation capability on the
fixture; it does not prove timer-callback ordering, a native defect or a logging
cause. A later reproduction needs these observations at an actual failed request.

Both native attempts retained the 27 protocol/security checks, authenticated 34
pinned patches, reboot, unchanged source/image and owned teardown receipts. The
repeat's QEMU process group 8507 was independently absent. `make verify` passed
85 tests before each signed native source snapshot; 20,000 bounded decode mutations
completed without unexpected exceptions. Earlier logging and 460-error raw results
reanalyzed unchanged. Go probe sources still match the previously raced/fuzzed
slice. Three signed DCO commits retain implementation, control correction and
findings; full M1, backend adoption and personal-use acceptance remain pending.

### Retrospective socket exchange analysis

The later host-only analyzer at signed source
`f47aba7eb263b88a093a8b2cc0a06002a686345d` extends interpretation of the same
successful native run `60613d56-365f-4559-b328-1abd0113e5c2`; it does not rerun
OpenBSD or change the original native source/report. The ignored
`.tools/m1-exchange-evidence.json` independently rechecks the original report,
evidence bundle, capture, binary and decode hashes and confirms the earlier
analysis remains identical. Original native execution inputs still match their
signed snapshot. Its separate analysis-source hashes identify the later tool.

All 33 uniquely captured queries and replies matched single completed sends and
reads within observed, closed IPv4 UDP socket lifetimes. Descriptors 11 and 13
were reused; generation numbers distinguish allocations, including intervening
accepted connections. No UDP lifetime was omitted in this retained window.
The 236 non-log I/O records outside observed UDP lifetimes are excluded from
exchange claims; their absence from this analysis is not a packet-loss finding.
The model requires one observed trace thread, including boundary records, and
rejects unsupported descriptor operations. Missing opens/closes, multiple
sends/reads, repeated exact wires or mismatched capture identities cannot supply
an exchange. It does not assign a logged timer to an adjacent socket.

| Instrumented interval, microseconds | Minimum | Median | p95 | Maximum |
|---|---:|---:|---:|---:|
| Send syscall entry to completed read return | 695 | 1,097 | 17,219 | 24,169 |
| Captured request to captured reply | 307 | 419 | 1,138 | 16,443 |
| Send I/O trace to request capture | 33 | 53 | 111 | 166 |
| Reply capture to completed read return | 217 | 481 | 7,338 | 22,983 |

The table uses nearest-rank percentiles over the 33 exchanges; p99 equals the
maximum in this sample. Signed capture offsets remain in every row; none was
negative here. These measurements extend the previous I/O-record offsets with
successful syscall-return endpoints. They include tracing and emulation and
do not measure callback completion, timer expiration or untraced latency. All
observations come from the earlier successful opening window, so the original
25/460 SERVFAIL failures and reload EOFs remain unresolved. An actual failing
exchange and timer/callback evidence are still needed before attributing cause.

`make verify` passed 91 Python tests and the repository, ShellCheck, secret, Go
and cross-build checks. Six new behavioral regressions cover descriptor reuse,
boundary loss, duplicates, identity disagreement, signed offsets and unsupported
descriptor/thread changes. Twenty thousand bounded decode/exchange mutations
completed without unexpected exceptions. Existing native reports and evidence
were preserved; this analysis adds no native, load/soak or acceptance gate.

### I/O bytes before an unsuccessful syscall return

The host decoder now preserves GIO followed by `-1 errno N` (positive errno),
`RESTART` or `JUSTRETURN`. Those bytes remain uncompleted I/O, with the paired
return retained. The prior decoder rejected the entire trace. The reviewed
[OpenBSD socket source](https://raw.githubusercontent.com/openbsd/src/f2b65ce05bc267cd9c039c0e3cfa2cc70718938d/sys/kern/uipc_syscalls.c)
(revision 1.229) emits read tracing in `recvit` before later address/control
copyout, and `recvmsg` performs another copyout afterward. This motivates the
synthetic error regression; it does not establish that this path occurred in
the retained native fixture or caused an earlier DNS failure.

Only successful numeric returns with agreeing byte counts promote I/O to
completed. Failed read/write bytes cannot supply a reply-read match, completed
log write, logged timer or socket exchange, including when another lifetime has
matching successful bytes. Separate failure receipts retain syscall/thread/times,
return text, descriptor/direction, declared/displayed byte counts and displayed
payload hash. Boundary I/O and ordinary errors without GIO remain distinct.
Existing PID, trace-size, payload, integrity and native coverage gates are unchanged.

This correction is host-only. Reanalysis of the original successful native trace
and retrospective exchange bundle is identical: 33 completed reply reads and
33 socket exchanges. The original artifacts and reports remain unchanged;
synthetic failed returns are not native reproduction. Full native stability,
the original 25/460 SERVFAILs, admitted-query continuity and acceptance remain open.

`make verify` passed 97 Python tests plus the repository, ShellCheck, secret, Go
and cross-build checks. Six additional behavioral regressions cover unsuccessful
returns, misleading log/timer coverage, boundary/no-GIO distinctions, malformed
returns and reuse of another lifetime's wire match. Twenty thousand bounded
successful/failed decode and exchange mutations completed without unexpected
exceptions. No Go probe or native execution source changed; native gates were
not rerun for this host-only correction.

## UDP callback and timeout source review

The subsequent [release-pinned UDP source review](../research/unbound-udp-timeouts.md)
records three bounded historical log windows with `timeout udp`, service/worker
callbacks, iterator no-reply and error-cache decisions. These log observations have
no unique timer/socket lifetime join and add no native reproduction or causal
finding. The review distinguishes bad-reply/missing-response timeout wording from
actual pending-timer firing and proposes native user-trace capability plus matched
build controls before a later bounded diagnostic. Original reports, captures and
successful exchange analysis remain unchanged.

## Standalone confined user-trace capability

Run `.tools/venv/bin/python3 tools/dns-lab.py --usertrace-cap` to qualify a fixed C
instrumentation fixture with the patched disposable OpenBSD baseline. The guest
uses base `cc` with warnings as errors and immediate linker binding; no runtime
dependency or installed service is added. The fixture chroots, drops to `_unbound`,
closes extra descriptors and pledges `stdio` before tracing. Native `ktrace` selects
only this child PID and syscall/I/O/USER points, without inheritance. Decoder output
retains all PID/thread headers and full bounded hexadecimal marker/output payloads.

Require three ordered markers with successful syscall returns and handshake I/O,
successful pledge reassertion, pre/post trace exclusion, live ownership, zero trace
flags, unchanged post-clear binary evidence and reaped-child absence. Guards bound
tracing to 100 polls of 0.1 seconds and 8/16 MiB raw/text; commands wait five seconds.
The host command has a 180-second limit. Private-file clearing never targets a
reused PID or clears global traces. Compiler/guard/probe/ownership and raw binary/
text artifacts are exported on failure and retained before host analysis.

The clean signed native run `74d9d3ce-139b-40ee-85fb-cf8f50dcf181` passed on
2026-10-10, executed from commit
`630d7864b34a32ff918570a558a73e2ae70abf42`, tree
`96023898f9ae1222b04382fc95be7e43534c5a24`. All 11 protocol and 16 security/failure
checks passed after authenticated patches 001-034 and a verified new boot. The
fixture compiled without diagnostics using OpenBSD clang 19.1.7. Five emissions
succeeded after chroot/UID/GID reduction and `stdio` pledge; only sequence 2/3/4
entered the owned trace. The observed UID/GID were 53/53 (`_unbound`).

All three exact USER payloads paired with successful `utrace` returns. The full
decode contains one PID/thread, 34 records and 12 completed syscalls, including
successful pledge reassertion, the one-byte input handshake and all four expected
stdout writes. The first/last records span 1,340 microseconds; this is a record span,
not a measured attachment interval or tracing-overhead estimate. Initial return
and terminal call boundaries are both the expected `poll`, kept separate from
completed marker/I/O coverage. The raw trace stayed exactly 3,121 bytes with the same
hash after explicit clearing, the final untraced marker and successful child reaping.
Compiler, guard, watcher and decoder diagnostic files are empty. Ownership, zero
trace flags, directory removal and VM teardown passed. QEMU PID/process group 43817
were independently absent; teardown needed no escalation. Source and image hashes
remained unchanged throughout the run.

The original native report remains unchanged, with SHA-256
`097c34ee194bd94ba911375766789eae4c51634d2b37b89537e0fef12cd39734`.
The ignored `.tools/usertrace-native-evidence.json` binds source/tool/executable,
raw/text and ownership/cleanup receipts; its SHA-256 is
`682ee0bc9c8bee95144f1df60cc9da8436f33d4c51b0d7ac2e149edfd11c0e14`.
Raw binary SHA-256 is
`81ba3994ac94d7ceb301bdcb0d6a7421d67c04015c601d3d72bd68fdb51b0409`;
decoded text SHA-256 is
`2572dd78c14e72fb62d0638dfacbc7a3ecce871467b0a2e117f04667eaae7359`.
The original log, compiler/profile/probe/ownership receipts and binary/text remain
under the ignored run directory. No failed native attempt or host correction was
needed for this capability.

`make verify` passed 131 Python tests, including twelve new marker/integrity/failure
retention regressions, plus repository, ShellCheck, secret, Go and cross-build checks.
Ten thousand bounded synthetic decode/report mutations completed without unexpected
exceptions; `.tools/usertrace-fuzz.json` has SHA-256
`dfd6e9fded5e94e004091e8b69b3a31466db8c37a92497f98d0248dce73be975`.

This gate covers standalone marker transport under the stated confinement. Matched
Unbound builds, resolver instrumentation, callback ordering and the original failure
cause require subsequent evidence. It adds no resolver fix, overhead/performance
acceptance, load/soak gate, backend selection or personal-use readiness. Earlier
EOF/SERVFAIL evidence and full M1 qualification remain unresolved.

## Unbound source and build-lineage review

The [host source review](../research/unbound-build-lineage.md) and
[public source pins](../../tools/openbsd-unbound-source.json) identify the release
archive, manifest, base key and source patch associated with the retained native
Unbound binary syspatch. Host Ed25519 checks and two payload-tamper rejections,
strict selected-file extraction, zero-fuzz/offset patch application and file/binary
comparisons are retained separately in ignored `.tools/unbound-build-lineage.json`,
SHA-256 `c1fae751d628a2a314e9e1b63479cab5ed0f588aca05297d44088a97fa7c913d`.
Prior native artifacts remain unchanged. This adds no VM run or native build gate.

The next capability must authenticate against the installed OpenBSD base key,
reconstruct private sources and compile an uninstrumented control using the reviewed
wrapper and base tools. Capture native effective build flags/generated configuration,
libraries/header inputs and observed daemon confinement. Compare stock/rebuilt
features and the existing independent protocol/security corpus on fresh states.
Keep compilation identity and behavior results separate, retain failed logs, and
verify owned-path/guest teardown. Resolver instrumentation follows that control;
historical failures, representative load/soak and backend/personal-use gates remain.

## Native Unbound source-preparation capability

Run `make lab-sources` to cache the four pinned public inputs, then
`.tools/venv/bin/python3 tools/dns-lab.py --unbound-source-cap` from a signed clean
candidate. Cache lengths/hashes gate startup; native installed-base-key matching,
both `signify` signatures and signed source checksum verification gate extraction.
The existing patched reboot and 27 stock protocol/security checks still run.

The host cross-builds the [Go source fixture](../../tools/unbound-source/main.go)
and transfers only fixed public inputs, trusted pins and that executable. It selects
two source roots into separate release/patched trees under a mode-700 guest directory,
validating archive paths/types/modes/owners/duplicates, gzip integrity and finite
expansion/member/file budgets. Archive ownership is never restored. The authenticated
patch body must identify exactly 256 existing regular targets. Native base `patch`
dry-run/application permit no fuzz, offsets, reversal or rejection; complete selected
tree, modes and Unbound-subtree digests qualify reconstruction. The release tree and
stock resolver executable must remain unchanged. This never runs `configure`,
compiler, make, reconstructed resolver code or the unwind rebuild instructions.

Operations have 300-second/2 MiB limits, a 1,500-second native command deadline and
an 8 MiB transport gate. The [native controller](../../tools/native/unbound-source-cap.sh)
exports partial logs on failure, removes owned input/source directories, and the
existing supervisor verifies VM teardown. Host analysis retains exported blocks
before rejecting native results. Successful source preparation precedes the separate
private native compilation and stock/rebuilt behavior gates; historical failures
and stability acceptance remain unresolved.

The clean isolated native repeat `1f7c35ee-e0db-406f-9c2d-70a894a472b8` passed
on 2026-10-10 from signed commit
`1641996094b7241852ac4b081f1a74688a43ff74`, tree
`4b2fb76acc40ec22ef9698e22e28e1c59546a992`. All 11 protocol and 16 security/failure
checks passed after authenticated patches 001-034 and a verified new boot. The
installed base key matched the pin; native `signify` authenticated the manifest,
source checksum and patch, and rejected both appended-payload tamper cases.

Both private release extractions contained 658 regular files/13,853,324 bytes;
the full release and mode digests matched the pins. The native dry-run and application
covered all 256 existing files (163 Unbound, 93 unwind-library), with no fuzz, offsets,
reversal or rejects. The patched selected tree contained 658 files/14,280,707 bytes,
including the pinned 413-file/9,589,459-byte Unbound subtree. All content/mode digests
matched; the untouched release tree and stock resolver executable were unchanged.
The guard log is empty and collection stayed within all bounds. Owned input/source
directories were removed. QEMU PID/process group 75749 were independently absent;
teardown required no escalation. The host source and base image remained unchanged.

Original native report SHA-256:
`4ec41e334410b460ecf056d54f742d34261796fe8596da7fe55237ccf7c02079`.
The ignored `.tools/unbound-source-native-evidence.json` indexes original reports,
logs, transferred inputs, native extractor/tool identities and the interrupted attempt;
its SHA-256 is `7cb216ffaefd82772715e97991e65e204a11df9813a94fa0efdb5da6ec95ee09`.
The cross-built native Go fixture has SHA-256
`c78baaee1ac2f078ed6e93c51ac0b04c4d7b9fd8d980b44a3951af1a74adcd26`.
This is evidence of native extraction behavior, not native compiler qualification.

First attempt `c5b3c613-1843-480c-8cc3-3120479525d8` was interrupted when another
process changed the shared checkout during execution. Its 27 stock PASS lines,
original logs and verified teardown remain; source transfer never started. Missing
source files also prevented the harness's final source digest/report write. A separate
ignored `.tools/unbound-source-interrupted-attempt.json` records the failed/invalidated
attempt, SHA-256 `19745f9e5d61dbc244e05a0b84a1a5a9eed31f356f2804bc67be717be555645e`;
it does not replace an original report. PID/process group 68778 were independently
absent. The successful repeat used an isolated checkout and independent fixture
cache copies. First-attempt raw files remain under the original checkout's ignored
run directory; the repeat and copied evidence indexes remain in the isolated
checkout. This workflow preserves both outcomes.

Portable verification passed 140 Python checks, including nine new source identity,
authentication, patch diagnostics, failure retention and cache regressions, plus Go
behavioral tests/race checks, repository/link/configuration, ShellCheck, Gitleaks and
cross-build wiring. Thirty-second bounded archive/patch fuzz runs completed 51,049
and 31,622 executions respectively without unexpected failures. The ignored host
`.tools/unbound-source-portable-evidence.json` has SHA-256
`f4759ce49e03aa4d049ffe9983ecdd16f4b9b309dee21f884f582be7f462206f`.
No reconstructed source program, configure, native compiler/build, resolver probe or
unwind rebuild ran. Private uninstrumented compilation and independent stock/rebuilt
behavior comparison remain next; original DNS failures and full stability gates remain.


## Native synthetic owned-copy filesystem capability

Run `.tools/venv/bin/python3 tools/dns-lab.py --research-copy-cap` from a clean signed
candidate. It reuses the restricted disposable snapshot, authenticated offline patch
reboot, fixture SSH-key rotation, 11 stock functional cases and 16 security cases.
It cross-compiles the development-only Go copy tests, transfers the hashed executable
and runs eight parents plus 45 subcases under each of `022` and `077`. Generated
private trees contain synthetic inputs; no official Unbound source or diagnostic
patch is applied. The stock executables are hashed before/after and left unchanged.

The [scoped EDD](../milestones/M1/UDP-PROBE-EDD.md#native-synthetic-copy-capability)
defines executable identity, ownership, 180-second test timeout, 200-second parent
poll bound per arm, 32-MiB per-file limit and 4-MiB per-arm log cap. Require 106 total
RUN/PASS nodes, no skipped/unreviewed cases, zero exits, reaped children, empty
fixture temporary parents, removed runner paths and verified outer VM teardown.
The ignored run directory retains the exact test binary, full capability log,
framed partial logs and overall source/tree-bound report even after failure.
The native execution evidence below is separate from cross-compilation and
synthetic report fixtures, which establish no native pass. Authenticated full-source copying, native probe placement,
all PROBE gates and personal-use readiness remain pending.


### Native copy capability evidence

On 2026-10-10, fresh disposable run `7c22b163-b8e3-46b8-ab62-8f78dac3a328`
passed from clean signed source `817c14d6b5b834081391df593b88d31b403bc0d9`,
tree `952b42be04b3a26b34087e3c74ffd08cde3ca738`, after `make verify` (170 Python
regressions plus Go tests/vet/cross-builds), package race checks and a 30-second
patch fuzz run (161,219 executions). The runtime was actual patched OpenBSD 7.9
AMD64, stock Unbound 1.26.1, with offline patches 001–034 authenticated and installed
before a verified reboot. All 11 stock functional and 16 security cases passed.

Each creation-mask arm ran and passed exactly 53 reviewed parent/subtest nodes,
106 total. The independent parent observed 59 polls for `022` and 53 for `077`,
with 7,734 and 7,733 log bytes respectively; both exits were zero. Child ownership,
reaping, empty temporary parents, runner/input removal and outer VM teardown passed.
The three stock executables, pinned base image and checked source inputs remained
unchanged. Retained executable SHA-256:
`1e4c65331ec28599a7e27474387761619da1f86faa2a2adbbba79da1779afaa7`;
capability log SHA-256:
`549c45dae7a6a818580e89ab15020ff5f79d2077aa35a719df127ac3168889a2`;
overall report SHA-256:
`72a78d9c0681fb1e58889b1c42246eaa37385dc291cf2f229f043fd4b4fa208b`.
Raw synthetic logs, executable and reports remain in the ignored run directory.
A subsequent evidence-only documentation commit does not rerun or rebind this
report: the recorded native source/tree above remain its identity, and checked
execution inputs must remain byte-identical before PR review.

Two earlier reports remain unchanged and failed, both on source
`179987b11bbd59ba765e5adfc0c442c2f8b6f272`, tree
`d07a8794e143b79a703cb2066f41d66f4a0fc225`:

- `a52a5db2-a92d-4bd0-afbe-00a938ec6483` passed the 11 functional cases and six
  initial DNSSEC cases, then failed `dnssec-unsigned` with SERVFAIL before any copy
  execution. Resolver diagnostics reported inability to obtain the child DS proof
  through the configured parent stub. Its cause remains unresolved; a later fresh
  pass does not establish stability. Original report SHA-256:
  `6f89c8aabab0853838c6486f9accd54ff7e6a9321234bc4dde461b766970a53e`.
- `2f956bcc-1353-4985-badb-0df6aa85a363` passed the 27 stock cases and emitted all
  106 native test RUN/PASS nodes, but host analysis rejected padded `wc` byte-count
  receipts. This collector formatting error was corrected in signed source
  `817c14d6b5b834081391df593b88d31b403bc0d9` and independently executed above.
  Diagnostic normalization of the earlier log was not promoted into a pass.

Both failed runs verified VM teardown and unchanged source/image. This evidence
qualifies synthetic native filesystem behavior only. No official resolver source
copy or diagnostic patch was applied, no native race build was used, and no actual
ownership changes were tested. Official-source integration, native probe placement,
all PROBE gates and M1/backend/personal-use acceptance remain pending.


## Authenticated official source-copy integration

The [scoped source-bound evidence](official-source-copy.md) records a fresh clean
signed OpenBSD 7.9 AMD64 authentication/private-build/copy chain. All 27 stock cases,
12 copy test nodes, full original/build/tool postconditions and independently verified
cleanup passed. The first ancestor-mode/file-limit fixture attempt remains failed.
A six-target comment-only patch creates a separate owned candidate; it supplies no
actual resolver probes or candidate execution. The existing source/build/serving
evidence and all historical failed/skipped findings remain authoritative.

## Traced no-query startup component

Run `.tools/venv/bin/python3 tools/dns-lab.py --traced-startup` only on the clean,
signed candidate. This repeats fresh source authentication, unchanged/diagnostic
builds and eight baseline arms before two traced off/on controls. Original raw
trace/decoder/stderr files and failed attempts remain under the ignored run root;
the [component contract/receipt](traced-startup-controls.md) records hashes and
limits. Source-bound native collection and host replay must both pass, together
with independent owned VM teardown. Native injected-failure/resource-profile,
packet/emission/serving/capability and stability acceptance remain separate gates.

## Ordinary host owner custody

Ordinary mode now has an explicit conservative 1800-second total lifetime,
including a 20-second cleanup reserve. This is new source policy, not evidence that
older 7200/10800-second diagnostic campaigns fit the profile. Those campaigns
remain blocked pending a separately justified profile. `--ordinary-seconds 1..1800`
can only shorten the total limit; its reserve is min(20, duration/2). Bootstrap
mode retains its existing separate contract and limits.

Before birth the owner requires WNOWAIT and default SIGCHLD. It retains the born
leader through its final group signal, then consumes the actual terminal wait.
ECHILD/unknown ownership never grants a later signal/wait. Independent cleanup
stages preserve errors and the first trigger; expiration remains sticky. A private
`.ownership.json` retains raw wait status, signal errno observations, timing and
PID/original group absence. Darwin EPERM is redundant only with a prior observed
exit, real terminal wait and both identities absent. No positive signal follows
that wait. Detached sessions remain outside this proof.

Cleanup success is separate from campaign acceptance: `dns-lab.py` requires the
actual supervisor exit to be zero as well as cleanup and existing native/integrity
gates. Expiry, unknown ownership, finalization or late publication cannot publish
a passed campaign. Portable finite regressions establish host tooling behavior;
OpenBSD bootstrap, memory and lifetime acceptance remain open under #177.
