# Matched native diagnostic resolver compilation

Scope: [#111](https://github.com/gonz0w/nomvium/issues/111), BUILD-01/BUILD-02
in the [Test Design](../milestones/M1/NATIVE-BUILD-CONTROL-TDD.md), PROBE-01
component identity and scoped PROBE-08 cleanup. The candidate-specific native
compilation repeat passed on 2026-10-11, as recorded below.
Startup/shutdown and actual emission/serving acceptance remain #55/#56/#57.

## Fixture and admission

From a clean signed/DCO candidate after `make verify`, relevant supervisor/copy
race and bounded patch fuzz checks, run:

```sh
.tools/venv/bin/python3 tools/dns-lab.py --diagnostic-build
```

The restricted disposable OpenBSD 7.9 AMD64 guest repeats its independent 27 stock
protocol/security cases, installed-key source authentication/tamper checks, complete
source reconstruction and unchanged private compilation. It then admits the existing
cumulative callback patch through the owned adapter. Independent full-tree pins
require 413 original files/9,589,459 bytes and 413 candidate files/9,624,821 bytes;
all modes and 407 untargeted files remain unchanged. The [source audit](../research/unbound-probe-build-readiness.md)
records content/mode and six pre/post identities. Every earlier patch/core remains
unchanged; normalized portable context files and shims are never native inputs.

The builder's explicit `--diagnostic` mode uses `diagnostic`, `diagnostic-objects`
and `diagnostic-tmp` under the owned source capability, preserving original source
and control objects. Wrapper/configure, base compiler, flags and options remain
unchanged. Before/after every command, bounded descriptor/namespace reads recheck
both original and candidate content/modes and observed metadata. This is exclusive
fixture observation, not a locking or source authentication API.

Both builds retain their conservative header/static/rule input inventories,
generated configuration, five binaries, compiler/linker/tool identities, versions
and resolved libraries. A separate native preprocessor command observes installed
`sys/ktrace.h` payload/label limits without modifying resolver inputs. The resolver
itself must compile the embedded core with default clock/utrace hooks. Header-limit
observations do not qualify actual resolver emissions or native syscall paths.

## Evidence and failure rules

The host parser requires complete ordered source/build/cleanup results, exact
typed copy receipts, matched input/config.h identities, actual diagnostic command
paths, nine diagnostic and eight unchanged command-group disappearance receipts,
all five artifacts/features/library closure, full original/release/control postchecks
and native tool/stock/helper identities after diagnostic compilation. It rejects
failed/skipped/duplicate/missing evidence and malformed limits/receipts.

Only the known diagnostic source/object/temp layout differences are normalized
through the existing strict compilation checker, after actual paths are checked.
Original artifact hashes and actual layout/profile remain separate retained fields;
normalized check paths are not actual native observations or modified raw logs.

Copy limits remain 2,000 entries/16 MiB per file/32 MiB per tree. Each independent
object root retains 20,000 entries/512 MiB total/64 MiB per artifact, 8 MiB command
logs, 30-second metadata and 3,600-second build deadlines. The outer source/build
operation is bounded at 10,800 seconds and transport at 128 MiB; native export
stops below 120 MiB. No build deadline or compiler flags are relaxed. Native owned
sessions are cleaned before leader reaping; partial source/build logs are framed
before rejection. Failed diagnostic compilation still performs original/release/
control/tool postchecks before owned path removal. Unknown state stays failed.

Portable regressions qualify tree verification/admission, source/candidate independence,
untargeted drift, layout separation, budgets/supervision and fail-closed host analysis.
The full public-source fixture is explicitly selected separately from `make verify`;
its default skip is not passing source admission. Existing native interruption
receipts and portable failure tests do not become new native fault-injection coverage.
The fixture tears down its private paths and independently verifies VM PID/group
disappearance; logs and fixture credentials remain ignored.

## Candidate-specific native compilation evidence

Fresh disposable run `e34a1c43-8aa7-452f-a16d-ec88ab980aa4` executed signed clean candidate
`9db905b101176f6a4a40fef95ea095e21e7bc517`, tree `eb3270a24a128a7dd31346e402c084979b7c6137`, based on
`296e590c4389e28a5343109803681acdb76f5d39`. It began `2026-10-11T20:22:57.305762+00:00` and finished `2026-10-11T21:02:24.699892+00:00`.
The command was `.tools/venv/bin/python3 tools/dns-lab.py --diagnostic-build`.
Later documentation records this executed candidate without rebinding its source
identity. All recorded execution inputs remain byte-identical.

The patched OpenBSD 7.9 AMD64 guest used 2 CPUs, 2 GiB RAM and TCG, with offline
installed-key verification of official patches 001–034 and a verified new boot.
All 11 stock protocol and 16 stock security cases passed independently. Native
installed-key authentication and both signature-tamper rejections passed; full
release reconstruction and official source patch 023 checks passed.

Both fresh builds completed all five executables with base clang/LLD 19.1.7,
the unchanged BSD wrapper, `-O2 -pipe`, shipped configure and default native hooks.
The exact cumulative candidate was admitted with complete original/candidate
content/mode identities. Eight unchanged and nine diagnostic command groups were
cleaned while their leaders remained unreaped; disappearance was observed after
reaping without another signal. Both conservative native input inventories
contained 4667 entries and matched before/after;
their generated `config.h` matched. All compiler diagnostics remain in raw logs.
Actual diagnostic source/object/temp paths are retained separately from normalized
checker paths. Neither build's binary digest is claimed reproducible.

Native header limits were `KTR_USER_MAXLEN=2048`
and `KTR_USER_MAXIDLEN=20`. The resolver
compiled its embedded default implementation without portable headers or shims;
the separate preprocessor observation establishes installed limits only. Version
metadata matched Unbound 1.26.1, dns64/respip/validator/iterator, libevent
1.4.15-stable and LibreSSL 4.3.0. Stock, unchanged and diagnostic resolver/checkconf/
control library paths and digests matched. This is compilation identity, not
active modules, daemon startup or successful resolver emission.

Complete original/release inventories, all five unchanged-control artifacts,
stock programs and native helper/build-tool identities matched after diagnostic
compilation. Owned input/source/candidate/object paths were removed. Host source
and base image stayed unchanged (image SHA-256
`84bd3eb636fdcfbb10f710ffd9b65cd056f31bc0b3560cd9ae4630074f86b062`). VM PID/group 37791 were independently
absent after verified teardown with return code zero.

| Binary | Unchanged bytes / SHA-256 | Diagnostic bytes / SHA-256 |
| --- | --- | --- |
| `unbound` | 1433432 / `a7c1a7e98c693203d2a11e9da2f66bb2a5157569dbdb4aeb18e17d9366a3b695` | 1455864 / `dc4b29e4565c453b675acb8f44bc93dd477fe8b6ae4b3f48314fa1845a595761` |
| `unbound-checkconf` | 1269904 / `fc00161ba00565f3093c0cf0e5efb1f396d786899f9ae039f64edc1793d4d25c` | 1292648 / `34c00c693c3283e23767ef31f8c198a4c06751e9e290335da3072005b15beb0f` |
| `unbound-control` | 1274624 / `b9d59b2cfbfa1f2a8b3f11c56a9ed778378ebe29b6af90935b7098a0186e8ffa` | 1297216 / `6999420cef784353d77dbccf7efe21ec72e51d48102b43a018aefc491c1d7c08` |
| `unbound-host` | 1296600 / `7828f4feb22ee1f63ac6c9aecc8ebc6629544c86903cba178b1b5979866bd410` | 1318744 / `fc582b656b6f509a9837126c9a630e59fd54e324eb3cf50402e6c333cf565b8d` |
| `unbound-anchor` | 1325600 / `580aec0d971f99bb0ab5434bd8e4e299bacafe360edaeb3573b0a76625ab14e1` | 1347672 / `4241d9ceb78f109e07460c6cd784889352004c2dd16ace24a047d6d68c994503` |

| Resolved library | Matched SHA-256 |
| --- | --- |
| `/usr/lib/libc.so.103.0` | `716592c4fa1f5e9299939103d07199cd29dab9a99b19b87466747237d4672bfe` |
| `/usr/lib/libcrypto.so.57.2` | `e26e898d81c1d439eb7770b7f9b125dd529fe9deccb95df20247ec173e324395` |
| `/usr/lib/libevent.so.4.1` | `2412e8ad01cf653519b6e7e0f14a8c2794b4ef0d87da682ad6274fccd78545f4` |
| `/usr/lib/libssl.so.60.2` | `aa66e677f3f2711ba9f48fa96139d02b6ccdaf475ef59160f3497b774eeccec9` |
| `/usr/libexec/ld.so` | `d7e52428ef55cd299489e06ee6d7ceacc54641c333ed9f8390223ccdfd1f1e64` |

Raw logs, generated configurations, input inventory and helper binaries remain in
the ignored run directory of the isolated `unbound-native-controls` worktree.
Fixture credentials remain ignored and are not shared. The following hashes bind
the original report and native evidence; no failed report was rewritten.

| Retained artifact | Bytes | SHA-256 |
| --- | --- | --- |
| `report.json` | 42960 | `44662312113e1528bb5bdfead92fb9c2e10e969e3bb7567e4daaf36970ed7475` |
| `teardown.json` | 79 | `b9569d379b1f16415389e23db45f1da07c6716431a59ef14c2ce995f119e169f` |
| `native.log` | 2401 | `f24ca9b5df3eb16cac5674d158ce6ae0086611d25aa61d5ed77d376456bdc303` |
| `security.log` | 9523 | `d78813bb1e0712218e3b4e32d38ffea967ceea2a881cf444d9b7f285117dc85d` |
| `diagnostic-build.log` | 3898736 | `4b302b99d0d3c860758fc98fdbb20c2fe052b50bc35b74cc7f1cdd91e516627f` |
| `unbound-build` | 5305692 | `cbdf8efffdb188e5d8531d95973e8f8951355aa9f08b24dd5519fe59e6417503` |
| `unbound-source` | 5020124 | `2c8ba4cafb5aa6e48e130bcd332ef3337de4859245fe9aadbff2f9f0db8a2bcc` |
| `unbound-source-input.tar` | 217128960 | `a4d070f9806e918e3a330aacdcc5638fce3090591dcb6c7896f742133ee1ec01` |
| `diagnostic-build-evidence/Makefile` | 138355 | `6a2c2ee8001b5be126bb09cc586bc04184823c26fecbb332f949070c3031df0d` |
| `diagnostic-build-evidence/authenticate.log` | 79 | `cf723306c3900340d82bbcef61f6169d0abf28b09745d9c35c656af51488240d` |
| `diagnostic-build-evidence/build-artifacts.tsv` | 435 | `fb99cf14ee6000c4b7c3029e09ed4fa1261f62e91ef98a7777da38962398241d` |
| `diagnostic-build-evidence/build-driver.log` | 207 | `470d8e3f87c9ba153cbc5cbc79b6bfa30de46ce35432dcb2316425b97da72576` |
| `diagnostic-build-evidence/build-flags.log` | 459 | `5115ea91335144c10d776814b3da6c4362a2054acc1ca426f2dae042fc272057` |
| `diagnostic-build-evidence/build-inputs.json` | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| `diagnostic-build-evidence/build-libraries.tsv` | 956 | `6c35eaf9c6544bd3b2447920c0d066cefadfa9b6752d1df4affa6960070982d3` |
| `diagnostic-build-evidence/build-profile.tsv` | 1785 | `b206767e66c49bdf234bf040dd21c77e49c04f0f6a1b25f464b538f57626b2f3` |
| `diagnostic-build-evidence/build.log` | 69066 | `39e70e008e25ec2c1b6dc931b6f5efc4122db35360b3b58313e848f20c8ef266` |
| `diagnostic-build-evidence/compiler.log` | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| `diagnostic-build-evidence/config.h` | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| `diagnostic-build-evidence/config.log` | 365288 | `0fb61d1f3b345783b17c7c962ab6618348cdbee7a956f4b53db0a9bbcfdeae4b` |
| `diagnostic-build-evidence/config.status` | 64240 | `0f42c7df0315605e9dc17e2acec173954820b2a158854265781db2a463d1309f` |
| `diagnostic-build-evidence/diagnostic-Makefile` | 138327 | `7f146fdc39616f6e6379272a392ed248ac5f2b5ce361f46b9e5666031ee43250` |
| `diagnostic-build-evidence/diagnostic-build-artifacts.tsv` | 435 | `16cbb24ee96004a497e6f188cb42f3b0fe96a0a19ca9d6c7145f6393b6ca2331` |
| `diagnostic-build-evidence/diagnostic-build-driver.log` | 639 | `345223b2e0029b531338452b5b1dada64638bf8e2e22be62ea416b37f6acec7a` |
| `diagnostic-build-evidence/diagnostic-build-flags.log` | 456 | `034d298fc259846c0a375305b7cedeb63e6ca678889fad577c5abb24363b48ed` |
| `diagnostic-build-evidence/diagnostic-build-inputs.json` | 654730 | `368b62809ae94afb10ac8d6d80dca2f180a6fdf1110fa3669791bc151ad867eb` |
| `diagnostic-build-evidence/diagnostic-build-libraries.tsv` | 956 | `6c35eaf9c6544bd3b2447920c0d066cefadfa9b6752d1df4affa6960070982d3` |
| `diagnostic-build-evidence/diagnostic-build-profile.tsv` | 1818 | `913c49002891f83b3ddc3ae1581a1e6ac0b17ed56cf556a10040b835be3ba5ea` |
| `diagnostic-build-evidence/diagnostic-build.log` | 60957 | `e59beb10505e83212cb2fef6a2f9176ba35d78d2e1b0033cb5539224e4fbf22c` |
| `diagnostic-build-evidence/diagnostic-compiler.log` | 105 | `3e1b0c72b1bd6d38130819611daa2586dd64b74789b4e3216d05344515e137f7` |
| `diagnostic-build-evidence/diagnostic-config.h` | 49826 | `3655e2cf38b6c679703b42c47f9d32283df927b9dccbdfecfbff74acdea77dad` |
| `diagnostic-build-evidence/diagnostic-config.log` | 361771 | `264ab1bd4025abd679eabc0cd337b9d3e51adfc9ec73362e7df05bd7da38549f` |
| `diagnostic-build-evidence/diagnostic-config.status` | 64181 | `adaed77f5a75083200a624e94d35536800d4da53a6f569baef1c07e27f9d3917` |
| `diagnostic-build-evidence/diagnostic-control-after.tsv` | 435 | `fb99cf14ee6000c4b7c3029e09ed4fa1261f62e91ef98a7777da38962398241d` |
| `diagnostic-build-evidence/diagnostic-header-limits.log` | 27325 | `6e9b52a414759ae7ec7cb06e2d47cce01b8d0f0d5b12b0a5fb87deb60efb53f7` |
| `diagnostic-build-evidence/diagnostic-libtool` | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| `diagnostic-build-evidence/diagnostic-linker.log` | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| `diagnostic-build-evidence/diagnostic-patched-after.log` | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| `diagnostic-build-evidence/diagnostic-rebuilt-ldd.log` | 1941 | `9755308e3814889c17bb1384b3add6e73b6f088ad04e7249acf5450f712c5a50` |
| `diagnostic-build-evidence/diagnostic-rebuilt-version.log` | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| `diagnostic-build-evidence/diagnostic-release-after.log` | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `diagnostic-build-evidence/diagnostic-stock-ldd.log` | 1713 | `e56c9abb9628b9589bde6ebbf4f7f9152bb787b4ea5cff92f2a3d37dad35da21` |
| `diagnostic-build-evidence/diagnostic-stock-version.log` | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| `diagnostic-build-evidence/diagnostic-tools-after.tsv` | 1482 | `e60edda2efdd8daae77a0db5f7a20502b35909bf6f9c2d777050212456ad139a` |
| `diagnostic-build-evidence/extract-patched.log` | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `diagnostic-build-evidence/guard.log` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `diagnostic-build-evidence/libtool` | 352070 | `51e5627a0e6b4ca4d83120169cc56b2e85759cf33ce776a542a943b17ac95159` |
| `diagnostic-build-evidence/linker.log` | 41 | `0c2636b6e7917e995c4ca8dadf6741ab7ee6bc6615bd4f183ce232ba6f22ac77` |
| `diagnostic-build-evidence/patch-apply.log` | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| `diagnostic-build-evidence/patch-check.log` | 234692 | `a198cfbdef8be8a8499542512d9d403b8cf79b2721236114e77f61b439c0a081` |
| `diagnostic-build-evidence/patched-after.log` | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| `diagnostic-build-evidence/patched.log` | 316 | `6d7a25a52722e141a7f59cf0738ccc76da1699b006079fb3c1e3c4ff883f5e07` |
| `diagnostic-build-evidence/profile.tsv` | 1066 | `5ec57d83d67c8fe4f6f22a55ed3bf026fa92706932b0e7992200e80946ed2e26` |
| `diagnostic-build-evidence/rebuilt-ldd.log` | 1875 | `dc9644b2860c4685e34500b031c32a0af5655e7e4e8526fa3090b580ba8899e5` |
| `diagnostic-build-evidence/rebuilt-version.log` | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| `diagnostic-build-evidence/release-after.log` | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `diagnostic-build-evidence/release.log` | 316 | `dbb5107dad51a9e36ec45a9eb57a387765104ec471da26f9d9feb5dc1400ccfc` |
| `diagnostic-build-evidence/stock-ldd.log` | 1713 | `74ad7ce2ecac50f34e6adbdd2095dc73d8fb4e71e7caf1fc0257a26fd4d90364` |
| `diagnostic-build-evidence/stock-version.log` | 644 | `a648108ea2ae472febd31215f07710a35c9da4f55840ce73d8439686210a7e18` |
| `diagnostic-build-evidence/tamper-manifest.log` | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| `diagnostic-build-evidence/tamper-patch.log` | 39 | `d7e45910795e5b65eb709a9853675b47e207a9b82b7cebd5c49b61be7d11656e` |
| `diagnostic-build-evidence/targets.log` | 36 | `12e6f5c0a7a87ee809df4622cbb7ff494841f7321c875841ea0e4ca2a651a9f2` |

The supplemental receipt index has SHA-256
`3f08cd2f73cd338c38daf623a7a3be94f41ef9c85d59d6ee8f237688c0ecbbf8`.

Before this run, one launch correctly rejected a symlinked patch-cache root before
creating a guest; it supplied no native result. The corrected launch uses real
verified cache directories. Its retained pre-VM rejection log has SHA-256
`d41044f2c95f189907231a7cb36b11f5b76efa1b075ef30df140bec77e9f8b2a`.

Clean-candidate `make verify` passed 281 Python regressions, Go behavioral tests/vet,
ShellCheck, repository/link/license policy, secrets scanning and OpenBSD cross-builds.
The explicit full-public-source admission test passed without a skip; independent
full-tree audits and both package race checks passed. Three-second bounded
`FuzzPatch` testing completed 199,443 executions without failure. SSH signatures
and matching author DCO trailers were verified separately. The source admission
fixture's default skip remains a skip when the explicit fixture is not selected.

| Executed-code check | Raw log SHA-256 |
| --- | --- |
| `signature-9db905b101176f6a4a40fef95ea095e21e7bc517` | `2468d55df8b2246797d490c93726c770cd0e07e51fbe383e1aabbd12d2f45844` |
| `DCO` | `d8131b63d1ce6fe7c920f51c239ff5f993b999fa60d5b9848376867583c2c3ab` |
| `make verify` | `02388a3a1ef7bda40ae003eb69e64d01bd973f80347ebdfcc38831363efeea21` |
| `source audit` | `0b2a37b0e7f7738d668681230db33a74cfd552c08d6527f2f5015d02b987ef03` |
| `explicit source admission` | `67c5957a6cfdaa4a597777f75447fe857e94494a5a7bdaaf7ac024cada273063` |
| `race` | `9835d7859166fd055e8ba3cef87ed0ac1a61e95e6c185f3510a067152de2c2a0` |
| `patch fuzz` | `67f04b9aca14bb82cc1824fcffbfb4e653afb8b1140f1551f1d76844dd304d79` |

## Remaining acceptance

Compilation runs only version/linker metadata commands, never a diagnostic DNS
server. No startup/mode rejection, native summary write, daemon confinement,
USER/packet/client flow, serving matrix, trace collector interruption or full PROBE
gate is established. Preserve historical EOF/25/460 SERVFAIL and earlier failed
build/copy reports. M1 backend/recovery/load/soak and personal-use acceptance remain
open. No `make install`, base replacement, service enablement, dependency or live
network change occurs.
