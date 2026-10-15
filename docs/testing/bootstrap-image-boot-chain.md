# Official image patch and reboot chain

Scope: disposable M1 research under [#177](https://github.com/gonz0w/nomvium/issues/177).
Requirements: LIMIT-02, LIMIT-04–LIMIT-05, CONTROL-03, PROBE-08, M1-01 and M1-09.
The [accepted provenance ADR](../adr/0002-native-bootstrap-input-provenance.md),
[adopted generated-input Test Design](../milestones/M1/NATIVE-GENERATED-INPUTS-TDD.md)
and [complete native bootstrap contract](../milestones/M1/NATIVE-BOOTSTRAP-INTEGRATION-TDD.md)
remain authoritative. PR180 merged at `688db598e8b02fa3b713af9905e92ce4735806bd`;
its known-key GitHub signature, author DCO and unchanged reviewed tree were verified.
[Its original installed disk](bootstrap-input-construction.md) remains a separate,
unpatched, unbooted historical artifact; no old VM authority is replayed here.

## One bounded construction and boot experiment

```sh
make lab-sources lab-patches lab-bootstrap-inputs
make lab-bootstrap-image-boot
```

The fixed host program takes no command, target or PID arguments. It requires a
clean signed/DCO candidate and first performs a fresh official construction with
make verify, authenticated official inputs and independent teardown. Its caller
receives only this actual operation's sealed disk data and lineage in memory;
serialized reports, cached process facts and prior qualification are not permits.
The source disk is held no-follow as a regular private single-link mode-0400 file,
then streamed to a new exclusive sparse raw disk. Source hash/metadata/route and
complete destination readback must agree before the second VM exists. Every failed
clone/output is preserved without admission; existing destinations are not repaired.

One original parent epoch starts before preflight. The first VM inherits its
shorter enclosing deadline; the second VM/patch/reboot/observation inherit the
same deadline. Each VM also has its own independently enforced 1800-second owner
ceiling and reserved teardown. The complete construction chain must remain within
1800 seconds, with a 1700-second controller cutoff. This is input-artifact work,
not another preparation window in a native bootstrap. The existing 120-second
preparation, four project compiles/188s and 1080-second admission limits stay intact.
No failed VM is retried. A new attempt starts with new construction and owners.

The next fixed read-only CD contains exactly 34 signed official syspatch payloads,
the signed manifest, an independently reviewed expected applicability list and
the fixed project research script. The host verifies the complete 79-asset bundle
before writing it. The bounded ISO writer packs a fixed flat namespace across
whole directory sectors without straddling records; all extents, POSIX attributes,
case, metadata, payloads and zero padding have full write/readback checks. It still
emits the original seven-file installer format unchanged. No supplied image parser,
filesystem extraction, new dependency, host mount or writable media is introduced.

The second independently owned QEMU boots only the fresh cloned installed disk
and read-only patch CD. There is no installer disk, NIC, SSH key/access, directory
share, host mount, bridge or guest egress. Private UNIX QMP/serial control starts
before the CPU. Fixed single-user setup mounts only the installed filesystems and
CD, then runs the exact media script; an early failure produces an actual status
and prevents reboot. No base executable is copied/chmodded or patched by project
code. Only stock syspatch installs upstream patches and performs stock relinking.

## Applicable patch set and native observations

The selected installation is base79 + comp79 + GENERIC.MP, with no X sets. Frozen
`patch-applicability.json` records membership examples from authenticated release
archives, including the selected nested GENERIC.MP kernel objects. It binds the
three installed-input hashes and every binary patch hash. The native stock
syspatch list must independently match it before and after application.

All 34 payloads are authenticated and presented to stock syspatch. Exactly 31 are
applicable. Patches 001_xserver, 020_xserver and 032_xserver contain no existing
file in this selected installation; stock ls_missing deliberately skips missing
sets. These are NOT installed patches, retired failures or a 34-installed claim.
Any other missing/extra/changed applicability or receipt aborts. Native manifest,
installed-key hash and every payload checksum are checked before patch use;
installed receipts must exactly match the expected 31 and applicable pending must
be empty. The fixed file mirror is under /home; root's small stock auto layout is
not approved for future complete bootstrap input storage.

After official patching/relinking, fixed observations capture boot time and the
selected next /bsd digest, then the same owned QEMU reboots. Stock rc performs its
normal library relinking and current /bsd.booted link. Its consumed rc.firsttime
runs the fixed read-only observation script, which independently rechecks the
31 receipts/pending state, records new boot time, MP configuration, /bsd.booted,
pre-background-KARL /bsd and generated loader/libc/libcrypto hashes, then syncs and
halts. An additional exclusive observed-once directory rejects replay. This is
research setup, not the reviewed forced one-shot compiler entry or a transferable
run capability. No general guest credentials remain.

A changed boot-time observation and matching selected/pre-KARL booted-file hashes
are required data observations. They do not prove running kernel text, source/ABI
or held route authority. The observation halts during rc.firsttime before the
subsequent background KARL launch; there is no completed-next-KARL or login-ready
claim. An observed generated hash is not an upstream signature. No C project
compiler, native factory, qualified process/clock/profile or FD11–12 entry exists
in this experiment. Full signed source/patch/Go/include/tool/account/writer and
fresh runtime/entry authority and real quarantine/replay/probe qualification remain
required under #177. All broader DNS/security/recovery/performance/stability,
constructor/eight-arm, release and explicit personal-use gates stay open.

## Behavioral validation and evidence boundary

Tests independently walk multi-sector media records and check all 37 payloads,
non-straddling boundaries, exact namespace and exclusive output; applicability
must reject changed selected-set and patch hashes. Existing seven-file ISO tests
remain intact. Real private files test sparse clone/readback, wrong bytes,
expiration, symlink rejection and preservation of existing outputs. Fixed boot
framing/digest/configuration/boot-time mismatches and every owner/deadline/input/
cleanup/aggregate failure reject a successful-looking guest result. Native runs
must separately retain original exact candidates, raw hashes, failures and both
owner teardowns; host/model checks do not establish a native positive result.

## Original native failures

Candidate `d139ee25f2570dc002ac7c74a765d44bca32668e`, tree
`c8d82860af72b5adbcbc0a7d019e4e7bf2f4a9d3`, run
`19a38280-8fb5-4f7b-9aae-59f65d903f2f` on 2026-10-15 UTC: fresh official
installation, unique-kernel relinking, halt, teardown and source/input checks passed.
The second VM authenticated all 34 payloads, matched the expected 31 applicable
patches and attempted their stock installation. Stock reorder_kernel then failed;
syspatch returned 1. The controller immediately rejected the chain without reboot,
observation or final disk seal. Both owners returned 0 with QEMU SIGKILL/sole reap/
group absence verified, no expiry/signal error and unchanged inputs/candidate.
Aggregate elapsed time was 688.682500125 seconds; native_admission=false.
The raw relink log was not exported, so this receipt does not establish its cause
or successful patch installation. The subsequent fixed script exports at most
32 KiB of that original log and fixed filesystem/limit diagnostics on failure,
preserving the original status and refusing retry/repair. Any later experiment
starts from fresh construction and owners; this failed disk is never resumed.

| Original artifact | SHA256 |
| --- | --- |
| `report.json` | `7d1ae0e68260493d5df2c0b5103ba9ffcf496833720ecd46d07737fa9f234271` |
| `console.log` | `fb9eedef4a018b1df4e2902369d0deec01848c554a9343e9c8691e3ecb2a7273` |
| `teardown.json` | `5a51a6ff8b518df3c1ac60bb058d4cd88ffd5141ef26a12b5a64ae4f95191719` |
| `verify.log` | `8389f810936dfb63f962e1f9b26196e95b636d0111b67d45eb019c07e2094ec0` |
| `boot-chain/report.json` | `7ccf9a259ee04c1dc0894d574ff6595aa9b2d669f824ccc315feb0c8fe6fcd5b` |
| `boot-chain/console.log` | `fbcc93d2ae1a22f86117589528cc3440afe26de9ddeab59ce4bcb4db355516e9` |
| `boot-chain/teardown.json` | `615f9d24c543b116bf2dbfa0f576b26f11824e80f1ade405eb6e61b6bb29c045` |
| `boot-chain/media.json` | `5472a40b7e7a205e1e60accdbe2e97a123a3248c909a4b8c26037f6fa8873d24` |

Candidate `af73f34795ea1c837448f2cd83a1b89a7c8ce52f`, tree
`065c5efe29ea49a6865eeb300a79f54509c21b6c`, run `e59784ac-968f-4503-80bd-772015bf7bea`
on 2026-10-15 UTC repeated the failure and retained original native diagnostics.
The /bsd checksum passed, then stock ld aborted with LLVM out-of-memory / allocation
failed, make status 134 and syspatch status 1. The actual single-user data limit
was 131072 KiB; /usr had 1,265,338 KiB available, with root/home also available.
The controller refused reboot/seal/admission. Both independent teardowns and all
source/input checks passed; aggregate elapsed 543.721052208s.
The original first run still lacks its own relink log; this repeated failure does
not replace or retrospectively diagnose that receipt.

Authenticated release src.tar.gz's `distrib/miniroot/install.sub` (107,378 bytes,
SHA256 `517ff57809632e8106c267483d766f3901d98b2e9ae06fa95949f7e21a824df7`)
removes resource limits during installation/upgrade, including data size. The
corrected image script removes only the inherited data limit for stock offline
patch/relink construction and records the actual value. The fixed 2-GiB guest,
original parent deadline and independent owner ceilings remain unchanged. This
does not change any admitted native compiler/child resource profile or base file.
A later run must construct a fresh disk; no failed operation is repaired or resumed.

| Original repeated-failure artifact | SHA256 |
| --- | --- |
| `report.json` | `7e351f1487c7bd8a6285ad0843460f65afd7a9128534173b302217ca3110df30` |
| `console.log` | `c6c4f524a0a83d8f4cfd6cecbb3e6821bc2fed3e51b3eaf27c8c3a4c89edbc09` |
| `teardown.json` | `7329458840cc3d761a16644d3d28cd43301d2433504fdde3516a39925887e3a3` |
| `verify.log` | `47d025812e147cbbd1046f675e773af42ba5e993b2b51b0a75618332c2295f17` |
| `boot-chain/report.json` | `afbe3c6f104230dac49ae8a779ee8ff37228c6b575c3d82141c4f2efce9b0ec3` |
| `boot-chain/console.log` | `93a3e94e6b851c474a8088abd47fc538b5e3494aa74840a8f9ec7aa052b531dd` |
| `boot-chain/teardown.json` | `7ea485331b136630093ff6136f6b09318efea2d10d7b809bd3c9526b80bf7158` |
| `boot-chain/media.json` | `e7744c44d0fa8cc355bb7644da49ce5f2291d801487531af136098e810587417` |

## Fresh scoped native result

Exact signed/DCO candidate `40e777b778a42cb2d75ab0ecbf9465667c88c12e`, tree
`d42d34361c9c157163041cd91ddba8d434f764ac`, based on
`688db598e8b02fa3b713af9905e92ce4735806bd`; run
`69053500-8534-4eaa-b393-cbf8df754eaa` on 2026-10-15 UTC. The exact command was
`.tools/venv/bin/python3 tools/bootstrap-image-boot-lab.py` (the Make target above).
The clean candidate's preflight make verify passed 343 Python tests, Go fmt/vet/
tests, configured OpenBSD cross-builds, ShellCheck, Gitleaks and content/link/license/
pin checks. Native execution used OpenBSD 7.9/amd64, GENERIC.MP, QEMU 11.1.1 TCG,
two virtual CPUs and 2048 MiB. QEMU SHA256
`25afcb2986e4a0f2c567de17273f55de3c99792b78a07c99e923bb62024c088f` and all three firmware hashes match
[the reviewed construction inputs](bootstrap-input-construction.md).

The complete 79-asset / 1,028,171,603-byte / 37-signature bundle was authenticated
before each media preparation. Stock installation verified all four selected files,
installed base/comp/MP, completed unique-kernel relinking, returned 0 and halted.
The fresh source disk SHA256 was `85e12bb7b39f53a85a76b2d5fd6f7ecc752a57654ebe976cdc33ca279375bdbc`;
installer ISO `db9fa1e8fdd13084935300665df5b14fdeac2df98cdb985c662648aa65de61db`. Independent teardown
completed in 352.960025959s; only then was its
8-GiB input artifact sealed mode 0400 and streamed/read back to a new private clone.

Patch ISO SHA256 `2a96ebbd026efa39ddaa90cdda215a46daf39214e0486c1fcab02bd97c4575ba`.
In the second VM, installed-key/manifest/payload authentication passed for all 34
payloads. Stock pending/installed lists independently matched all 31 applicable
patches; pending was empty after installation and again after reboot. The three
absent-X-set patches remained inapplicable. Stock syspatch and kernel relinking
returned 0. The observed construction-shell data limit was 134217728 KiB after
`ulimit -d unlimited`; this is the kernel-supported value, with the guest's 2-GiB
memory allocation and all original time/owner bounds unchanged.

The same independently owned VM rebooted. Boot-time observations changed from
`1792025957` to `1792026120` and the configuration was
`GENERIC.MP#16`. Selected next /bsd, actual /bsd.booted and pre-background-KARL
/bsd hashes all matched `b73baddb5f5af7ce7f6d3d8008014343a23b671a85a7997772b7ecb7c6120a1c`. Generated file observations:

| Observed candidate | SHA256, not an upstream signature or runtime permit |
| --- | --- |
| /usr/libexec/ld.so | `62af974c5b25351257b90bf9892c120c3f457b1d677324c7e3238f19fc7a4fc4` |
| /usr/lib/libc.so.103.0 | `2c4de615cdd82c675862ffbb6e8ee2b5252e31d978dbf15354834a2d47bdd00b` |
| /usr/lib/libcrypto.so.57.2 | `d2b6d6dbfe787af99e36d9e38e36998c6b5d022b61a895c021eba369cf02eb93` |

Stock rc reported normal library reordering and then reached rc.firsttime. Its
stock fw_update attempted firmware retrieval and FAILED because the isolated guest
could not resolve firmware.openbsd.org. No NIC or guest egress was present; no
firmware-update success or firmware qualification is claimed. This failure remains
in the original console. After the observation script requested halt during
rc.firsttime, init reported abnormal rc termination and a single-user transition
before the final synchronized halt. These observations do not establish successful
completion of startup, background KARL, login readiness or stability. No failure
was filtered from the raw receipt or converted into broader acceptance.

The observation checklist and operating-system halt completed. Second owner lifetime
was 219.928480625s. Both independent owners
returned 0, QEMU returned -9 under intentional SIGKILL/sole reap, process-group absence
was verified, expiry=false and kill_error=null. Candidate/source, QEMU, firmware,
read-only media and original sealed source-disk checks passed. Aggregate time through
both teardowns and post-run drift checks was 665.185537500s;
the original 1700-second guard also passed before and after final disk hashing/sealing.
Final patched/reboot-observed input disk SHA256
`576a9b34d82e3a8585d52ac7200bfe2e96275b420de32ce43a70bdf2d0f01e60`, 8 GiB, sealed mode 0400. Disks, generated fixture keys and raw
logs stay ignored; none is a native factory or a reusable authority object.

Focused race checks passed on this exact implementation. Two-worker, 15-second
archive fuzzing passed 516,404 executions and signature/manifest fuzzing passed
821,464. Publication descendants may change documentation only; they do not rebind
this exact original native candidate or turn observed hashes into authentication.
Both original failed chains above and earlier construction/audit failures remain
unchanged. Complete installed source/Go/include/tool/account/writer/entry closure,
current-kernel/source/ABI agreement, retained images and native factory/profile/
clock/permit authority, real quarantine/replay/probe qualification and all broader
#177/#55/#22/#53/DNS/stability/release/personal-use acceptance remain unfinished.
`native_admission=false` throughout this scoped input-artifact result.

| Exact original artifact | SHA256 |
| --- | --- |
| `report.json` | `6ff6f93081478939d99dfb2a821532e9d154a1fb2b5fb68335abb3892670ce61` |
| `console.log` | `e6012da9a46dddf664b27225d37c3cb1ff92a9a188cbe2887cca59f52e847eab` |
| `teardown.json` | `21fa5583ca6ca9d6dbff35911e5d5d8f62b41ee5fb2722d95d107caa53657249` |
| `verify.log` | `65719504f004e7fa54e8f89895b61cc5f59277c2c8fca9c45f07e6201a650106` |
| `media.json` | `5b00dd0d155ecd0550de08ea3a3b6d8687648962db753b2b1d2b7d1a22e2b020` |
| `boot-chain/report.json` | `78f694f77652f63bd2c5aaa1f50a7232575c39618cf3bd47e2cba0b797c4860c` |
| `boot-chain/console.log` | `19fe3411248a2b86bcda04db1959c9a78798dd6f31b8a643227dac09b9318114` |
| `boot-chain/teardown.json` | `64da76e8ba74327aa1dad576502a95db1a43494fb262983a75a3a01624d473dc` |
| `boot-chain/media.json` | `820bb7fde06b625444541b682871aec79272218299a79f4bd6c75107b0a1b9ee` |
| `image-boot-race-40e777b.log` | `8f87046e59894bf204fd8b6fe5eebf4054198c1870537e53c340cd13b627c6bd` |
| `image-boot-fuzz-archive-40e777b.log` | `1ad7b52a0b809879fa2416c3db1168ef90a69b0f9571ec2a44e41789ba186b22` |
| `image-boot-fuzz-signify-40e777b.log` | `f8644a5e47a4b18be1916ab224028409bf20a495c97a136c639353e0a64a0af6` |
